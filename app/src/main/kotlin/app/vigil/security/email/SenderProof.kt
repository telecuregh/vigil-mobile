package app.vigil.security.email

import android.content.Context
import app.vigil.security.core.CrashReporter
import app.vigil.security.core.Severity
import app.vigil.security.ml.ScamJudge
import app.vigil.security.ml.UrlFeaturizer
import java.util.Locale

/**
 * What Vigil's AI may add to an email the rules did not flag. Measured on real newsletters whose sender was confirmed, the
 * AI on the phone called about half of them scams, so its opinion of an email is never enough by itself: it counts only
 * together with something that can be checked. The rules' own findings are never touched here. Pure Kotlin, unit-tested.
 */
internal object SenderProof {
    fun weigh(r: EmailReport, ai: ScamJudge.Verdict?, d: ScamJudge.Decision): ScamJudge.Decision {
        if (d.outcome == ScamJudge.Outcome.NONE || d.injected) return d
        // Existing technical alerts are independent of this second opinion.
        if (r.severity >= Severity.HIGH && r.evidence.isNotEmpty()) return d
        // A quoted subject, receipt or balance is not a request, even when the model calls it one.
        val text = r.source?.text ?: (r.subject + "\n" + r.bodyPreview)
        val ask = ai?.ask.orEmpty()
        val actionable = MailIntent.actionableQuote(ask, text)
        val highRiskLink = r.links.any { it.severity >= Severity.HIGH }
        if (actionable && (highRiskLink || MailIntent.consequential(ask)) &&
            (highRiskLink || r.senderCheck == SenderCheck.FORGED.name || concrete(r))) return d

        // Keep a failed sender check visible. Never turn it into a scam accusation on wording alone.
        if (r.senderCheck == SenderCheck.FORGED.name)
            return d.copy(outcome = ScamJudge.Outcome.CHECK, evidence = "Verify the sender independently before replying or using links.")
        if (!actionable) {
            return if (poses(r, ai)) d.copy(outcome = ScamJudge.Outcome.CHECK,
                evidence = "The claimed brand and sender address may differ. Check the sender independently.")
            else d.copy(outcome = ScamJudge.Outcome.NONE, evidence = "")
        }
        // The quoted words ask for what no company asks for by email: a code, gift cards, crypto, a bank login.
        val secret = ScamJudge.neverAsked(ai?.ask.orEmpty())
        val proven = r.vouched || r.senderCheck == SenderCheck.VERIFIED.name && (r.domainDays ?: 0) >= EmailScanner.ESTABLISHED_DAYS
        return when {
            // The AI and one request are not enough to raise an alarm: the message itself has to show two separate signs.
            secret && !proven && app.vigil.security.ml.Signs.read(r.source?.text ?: r.bodyPreview, r.links).size < 2 -> d.copy(outcome = ScamJudge.Outcome.CHECK)
            secret -> if (proven) d.copy(outcome = ScamJudge.Outcome.CHECK) else d
            // It speaks for a company and comes from somewhere else.
            !proven && (poses(r, ai) || r.findings.any { it.startsWith("Asks you to act on an account but does not say") }) -> d.copy(outcome = ScamJudge.Outcome.CHECK)
            else -> d.copy(outcome = ScamJudge.Outcome.NONE)
        }
    }

    /** More than the way it sounds: the AI hears the same tone, so its agreeing with that is no second opinion. */
    private fun concrete(r: EmailReport): Boolean { val p = r.source?.proofs.orEmpty(); return r.evidence.any { e -> p.none { it.text == e } } || r.evidence.isNotEmpty() && !Mismatch.toneOnly(p, false) }

    /** The sender says it is a company Vigil knows, and its address is not that company's. Needs the address. */
    private fun poses(r: EmailReport, ai: ScamJudge.Verdict?): Boolean {
        val domain = r.from.substringAfterLast('@', "").trimEnd('>', ' ').lowercase(Locale.ROOT)
        if (domain.isEmpty()) return false
        val said = (r.from.substringBefore('<') + " " + ai?.claim.orEmpty()).lowercase(Locale.ROOT).split(Regex("[^a-z0-9]+")).toSet()
        return UrlFeaturizer.BRANDS.any { it.length >= 4 && it in said && it !in domain.replace("-", "") }
    }
}

/**
 * The original of an email that Vigil only sees on the screen or in a notification, where the real sender address and the
 * mail server's checks are not shown. When a mailbox is connected, the same email is looked up there and checked with its
 * own headers. Read-only; it stays between the phone and the person's mail provider.
 */
internal object MailOriginal {
    fun possible(ctx: Context): Boolean = runCatching {
        ImapMail.isConnected(ctx) || EmailOAuthManager.Provider.entries.any { EmailOAuthManager.isConnected(ctx, it) }
    }.getOrDefault(false)

    /** [shown]: everything on show around the email (sender, subject). Blocking. Null when the original could not be found. */
    fun find(ctx: Context, shown: String, body: String, account: String = ""): EmailReport? = try {
        val subjects = subjects(shown)
        if (subjects.isEmpty()) null
        else {
            val found = ImapMail.lookup(ctx, subjects, 5) + EmailFetcher.lookup(ctx, subjects, 5).map { it to it.bodyPreview }
            pick(found.filter { account.isBlank() || account.equals(it.first.source?.mailbox, true) }, shown, body)
        }
    } catch (t: Throwable) { CrashReporter.recordCaught("MailOriginal", t); null }

    /** Lines that could be the subject. */
    fun subjects(shown: String): List<String> = shown.lines().map { it.trim() }
        .filter { it.length in 6..200 && !EMAIL.matches(it) && it.count { c -> c.isLetter() } >= 4 }.distinct().take(4)

    /**
     * The original among [found]: same subject and the same text. A scam can copy a real email's subject and most of its
     * words, so when several fit, the one with the worst rating is taken.
     */
    fun pick(found: List<Pair<EmailReport, String>>, shown: String, body: String): EmailReport? {
        val lines = shown.lines().map(::plain).toSet()
        val seen = words(body)
        if (seen.size < 5) return null
        val same = found.filter { (r, text) ->
            val other = words(text)
            plain(r.subject) in lines && (seen.take(40).count { it in other }.toDouble() / seen.take(40).size) >= 0.7
        }.map { it.first }
        return same.maxWithOrNull(compareBy({ it.severity }, { if (it.senderCheck == SenderCheck.VERIFIED.name) 0 else 1 }, { it.score }))
    }

    private val EMAIL = Regex("\\S+@\\S+")
    private fun plain(s: String) = s.lowercase(Locale.ROOT).replace(Regex("[^\\p{L}\\p{N}]+"), " ").trim()
    private fun words(s: String): LinkedHashSet<String> = plain(s.replace(Regex("(?i)https?://\\S+|<[^>]+>"), " ")).split(' ').filterTo(LinkedHashSet()) { it.length >= 3 }
}
