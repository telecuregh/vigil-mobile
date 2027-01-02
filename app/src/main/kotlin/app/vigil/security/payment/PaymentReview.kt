package app.vigil.security.payment

import app.vigil.security.ml.Canon
import app.vigil.security.ml.ScamWorld
import kotlinx.serialization.Serializable

/** Self-reported outcomes only. Never read the call log or store a full callback number. */
@Serializable
data class CallbackReceipt(
    val at: Long,
    val result: String,
    val phoneEnd: String = "",
    val method: String = "Independent contact",
    val remembered: Boolean = false,
    val endings: List<String> = emptyList()
)

data class AccountReview(val explanation: String, val caseId: String? = null)

internal object PaymentReview {
    val channels = listOf("Invoice", "Email", "Text", "Chat", "Phone")
    val banks = setOf(DestType.BANK_ACCOUNT, DestType.IBAN)

    fun account(input: String, phones: PhoneNormalizer): Destination? {
        if (input.length !in 6..6000) return null
        val raw = input.trim()
        Destinations.parse(DestType.BANK_ACCOUNT, raw, phones)?.let { return it }
        if (raw.matches(Regex("[A-Za-z]{2}[0-9]{2}[a-zA-Z0-9 -]+")))
            return Destinations.parse(DestType.IBAN, raw, phones)
        return Destinations.find(raw, phones, true).destinations.filter { it.type in banks }
            .distinctBy { it.type to it.normalized }.singleOrNull()
    }

    /** Only store fixed explanations. No raw conversation text goes into manual checks. */
    private val contactSwitch = Regex("""(?i)\b(?:number|num|sim|line|contact|new|different|temporary|borrowed|save this|delete my old)\b""")
    fun tactics(input: String): List<String> {
        if (input.length !in 8..6000) return emptyList()
        return (requestTactics(input) + listOfNotNull(SmsPriority.review(input)) + ConversationReview.review(input)).distinct()
    }

    /** The same payment and pressure checks run without opening a screen. */
    fun requestTactics(input: String): List<String> {
        if (input.length !in 8..6000) return emptyList()
        val requests = input.split(Regex("""[.!?;\n]+""")).filterNot {
            Regex("""(?i)\b(?:never (?:pay|send|share|transfer)|do not (?:pay|send|transfer|share)|beware of|scammers? (?:often|may|will)|do not call (?:the |a )?(?:number|link) (?:in|from))\b""").containsMatchIn(it)
        }.joinToString(". ")
        val x = PayeeRules.extract(requests)
        val proof = app.vigil.security.ml.MessageContext.evidence(requests) ?: Canon.plain(input).let {
            ScamWorld.walletProofs(it).firstOrNull()
        }
        if (proof == null && (x.notice || (x.ask == null && x.accountChange == null && x.numberChange == null))) return emptyList()
        return buildList {
            when (proof?.id) {
                "code" -> add("Private code request. Never read a verification code to another person.")
                "remote" -> add("Remote access request. Do not share your screen to receive a refund.")
                "qrlogin" -> add("Unexpected QR sign-in. Open the service independently.")
                "walletprompt" -> add("A debit takes money out. Check the wallet directly before approving.")
                "reversal", "walletgoods", "walletfee" -> add(proof.text)
                "advancefee" -> add("Advance payment request. Check the offer independently.")
                "bankchange" -> add("Payment redirection. Compare the account with a trusted record.")
                "giftpay" -> add("Gift cards are hard to recover. Verify through a trusted contact.")
            }
            if (x.urgency != null) add("Time pressure. Pause before acting on a deadline.")
            if (x.secrecy != null) add("Secrecy. Check with someone independent before paying.")
            if (x.callAvoidance != null) add("The sender discourages a call. Use a trusted number anyway.")
            if (x.numberChange != null && (x.ask != null || x.accountChange != null || x.secrecy != null ||
                    x.callAvoidance != null || contactSwitch.containsMatchIn(requests)))
                add("The sender mentions a phone problem or contact change. Verify through a number you already trust.")
            if (x.giftCodes) add("Gift card codes can be spent immediately. Keep them private.")
        }
    }

    /** Compare only cases explicitly tied to one payee. No contact identity inferred from a display name. */
    fun changes(history: List<VerificationCase>, payeeId: String, now: Long): List<String> {
        val recent = history.filter { it.payeeId == payeeId && now - it.updatedAt in 0..CASE_KEEP_MS }
        val active = recent.filter { it.open }
        if (active.isEmpty()) return emptyList()
        val channels = recent.flatMap { it.channels.ifEmpty { listOf(it.channel) } }.filter { it.isNotBlank() }.distinct()
        val asks = active.sumOf { it.asks }
        val destinations = recent.flatMap { it.destinations }.filter { it.fp.isNotEmpty() }
        val prior = recent.filter { it.status == CaseStatus.VERIFIED.name }
        return buildList {
            if (channels.size > 1) add("Requests appeared across " + channels.take(4).joinToString() + ". Check that they came from the same person.")
            if (asks > 1) add("$asks requests are waiting for confirmation.")
            if (destinations.map { it.fp }.distinct().size > 1) add("Different payment destinations appeared in recent requests.")
            if (destinations.map { it.type }.distinct().size > 1) add("The way you were asked to pay changed.")
            if (active.any { it.numberChange }) add("A sender reported a number change.")
            if (prior.isNotEmpty() && active.any { current ->
                    current.senderKey.isNotBlank() && !current.manual &&
                        prior.any { !it.manual && it.senderKey.isNotBlank() } &&
                        prior.none { it.senderKey == current.senderKey }
                }) add("This sender differs from the one you previously confirmed.")
        }
    }
}
