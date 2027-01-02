package app.vigil.security.screening

import app.vigil.security.core.Severity
import app.vigil.security.ml.Proof
import app.vigil.security.ml.PrizeRequests
import app.vigil.security.ml.ScamJudge
import app.vigil.security.ml.ScamReasoner
import app.vigil.security.ml.ScamWorld
import app.vigil.security.ml.ScamWorld.Cue
import app.vigil.security.ml.TextVerdict

/**
 * An ordered, local-only check. Keep just the digest of the conversation key,
 * elapsed time and setup categories. Raw messages never enter this cache.
 * Each arrival is read once, before asynchronous link resolution or AI work.
 */
internal class ConversationWindow {
    private data class Entry(val at: Long, val cues: Set<Cue>)
    private val recent = object : LinkedHashMap<String, ArrayDeque<Entry>>(64, 0.75f, true) {
        override fun removeEldestEntry(eldest: MutableMap.MutableEntry<String, ArrayDeque<Entry>>?) = size > 100
    }

    private fun key(channel: String, pkg: String, sender: String, ids: List<String>, thread: String, group: Boolean): String? {
        if (channel == "SMS") return sender.takeIf { it.isNotBlank() }?.let { ScamJudge.key(it, "SMS", false) }
        if (pkg.isBlank() || group && thread.isBlank()) return null
        val people = NoticePreview.identities(ids).sorted()
        // A shared group shortcut is not a sender. A display name alone is never a chat ID.
        val person = when {
            people.isNotEmpty() -> people
            group -> return null
            thread.isNotBlank() && sender.isNotBlank() -> listOf("name", sender)
            sender.none(Char::isLetter) -> NoticePreview.identities(listOf("tel:$sender"))
            else -> emptyList()
        }
        if (person.isEmpty()) return null
        return ScamJudge.key(pkg, "message", group, listOf(thread) + person)
    }

    fun arrive(channel: String, pkg: String, sender: String, ids: List<String>, thread: String, group: Boolean,
               body: String, elapsed: Long): Proof? {
        val key = key(channel, pkg, sender, ids, thread, group) ?: return null
        val cues = ScamWorld.cues(body)
        synchronized(recent) {
            val iter = recent.entries.iterator()
            while (iter.hasNext()) {
                val queue = iter.next().value
                while (queue.isNotEmpty() && elapsed - queue.first().at >= 600_000L) queue.removeFirst()
                if (queue.isEmpty()) iter.remove()
            }
            val queue = recent.getOrPut(key) { ArrayDeque() }
            if (queue.isNotEmpty() && elapsed < queue.last().at) return null
            val proof = queue.asReversed().firstNotNullOfOrNull { match(it.cues, cues) }
            // A safety warning, quoted history or completed sequence ends that context.
            if (Cue.BOUNDARY in cues || proof != null) queue.clear()
            queue.addLast(Entry(elapsed, cues.filterTo(mutableSetOf()) { it.setup }))
            while (queue.size > 4) queue.removeFirst()
            return proof
        }
    }

    private fun match(before: Set<Cue>, now: Set<Cue>): Proof? = when {
        Cue.PRIZE in before && Cue.PRIZE_FEE in now -> PrizeRequests.chargeProof()
        (Cue.PRIZE in before || Cue.SCRATCH in before) && Cue.CARD_SECRET in now ->
            PrizeRequests.revealProof(Cue.PRIZE in before)
        Cue.WALLET_CREDIT in before && Cue.APPROVE in now ->
            Proof("walletprompt", "A wallet credit claim was followed by an approval request. Check your wallet before approving.", true)
        Cue.WALLET_ERROR in before && Cue.RETURN in now ->
            Proof("reversal", "A claimed wallet mistake was followed by a refund request. Check your balance directly.", true)
        Cue.NEW_NUMBER in before && Cue.PAY in now ->
            Proof("family", "A phone change was followed by a payment request. Call the old number first.", true)
        Cue.NEW_NUMBER in before && Cue.POSSIBLE_PAYMENT in now ->
            Proof("socialrequest", "Money came up after a phone change. Confirm the number independently.", false)
        Cue.AGENCY in before && Cue.DEBT in now ->
            Proof("gov", "An agency claim was followed by a payment demand. Contact the agency independently.", true)
        Cue.SUPPORT in before && Cue.HAND_OVER in now ->
            Proof("code", "A support claim was followed by a request for a private code. Keep the code private.", true)
        Cue.WORK in before && Cue.UPFRONT in now ->
            Proof("socialrequest", "A work offer was followed by an upfront fee. Verify the employer before paying.", false)
        Cue.SECRECY in before && Cue.PAY in now ->
            Proof("socialrequest", "A request for secrecy came before a request for money. Get an independent opinion.", false)
        else -> null
    }

    companion object {
        // Never put prior message text, sender data or model output into the privileged prompt.
        fun facts(verdict: TextVerdict): List<String> {
            val earlier = if (verdict.verdictStage == "conversation") when (verdict.proofIds.firstOrNull()) {
                "walletprompt" -> "A wallet credit was mentioned earlier."
                "reversal" -> "A wallet error was mentioned earlier."
                "family" -> "A phone change was mentioned earlier."
                "gov" -> "An agency was mentioned earlier."
                "prizecharge", "prizecode" -> "A prize or card was mentioned earlier."
                "code" -> "Support was mentioned earlier."
                else -> "An earlier message may be related."
            } else return emptyList()
            return listOf("$earlier Identity is unconfirmed. Quote only the current request.")
        }

        fun apply(base: TextVerdict, proof: Proof?): TextVerdict {
            if (proof == null || base.severity >= Severity.HIGH || proof.id in base.proofIds && !proof.strong) return base
            val proofs = listOf(proof) + base.proofs.filterNot { it.id == proof.id }
            return base.copy(
                severity = if (proof.strong) Severity.HIGH else Severity.MEDIUM,
                score = maxOf(base.score, if (proof.strong) 0.8f else 0.5f),
                confidence = maxOf(base.confidence, if (proof.strong) 0.85f else 0.5f),
                verdictStage = "conversation", lookTwice = false, summary = proof.text,
                proofs = proofs, evidence = proofs.map { it.text },
                proofIds = listOf(proof.id) + base.proofIds.filterNot { it == proof.id },
                overridesSender = base.overridesSender || proof.strong && proof.id in ScamReasoner.OVERRIDES_SENDER
            )
        }
    }
}
