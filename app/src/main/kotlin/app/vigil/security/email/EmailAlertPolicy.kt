package app.vigil.security.email

import app.vigil.security.gateway.VerdictGuard
import app.vigil.security.ml.ScamJudge.Outcome

/**
 * Email-specific escalation gate. Weak indicators remain visible in local review.
 *
 * It also holds the rule for what Vigil's AI may do with an email the rules want to alert about. An email is written by
 * its sender, so its words can be aimed at the AI. The AI therefore has no say in the alert: it goes out and is logged
 * at once, before any AI is asked. When the AI is asked afterwards ([worthASecondRead]) and does not agree, that is
 * written under the alert that already went out ([dissent]), and the alert keeps its severity.
 *
 * Pure Kotlin (no Android calls), so it is unit-tested directly.
 */
internal object EmailAlertPolicy {
    val directProofs = setOf("reroute", "advancefee", "walletprompt", "code", "giftpay", "remote", "blackmail", "safeacct", "cashcourier", "kidnap", "hitman", "verifyreal", "fakecheck", "jobfee", "prizefee", "bankchange", "payroll", "bankinfo", "task", "callback", "wording", "devicecode", "qrlogin", Mismatch.ID)
    /** Requests no real company makes in an email, whatever its domain: these count from any sender. */
    val neverFromCompanies = setOf("reroute", "advancefee", "code", "giftpay", "remote", "blackmail", "safeacct", "cashcourier", "kidnap", "hitman", "verifyreal", "fakecheck", "bankinfo", "ssn", "seed", "payroll", "bankchange", "digitalarrest", "ussdpin", "walletprompt", "devicecode", Mismatch.ID)
    private val payment = Regex("""\b(?:pay\s+now|pay\s+(?:your|the)\s+(?:overdue\s+)?invoice|submit\s+(?:your\s+)?payment)\b""", RegexOption.IGNORE_CASE)
    private val credential = Regex("""\b(?:verify|confirm|enter|submit|provide|send)\s+(?:us\s+)?(?:your|the)\s+(?:account\s+)?password\b""", RegexOption.IGNORE_CASE)
    fun combinedRisk(text: String, roleFreemail: Boolean, shortenedLink: Boolean, youngSender: Boolean, genericGreeting: Boolean): Boolean =
        (roleFreemail && shortenedLink && payment.containsMatchIn(text)) ||
        (youngSender && genericGreeting && credential.containsMatchIn(text))
    fun score(raw: Float, technical: Boolean, directRequest: Boolean, corroborated: Boolean): Float =
        if (technical || directRequest || corroborated) raw else minOf(raw, 0.65f)

    // ---- What the AI may add to a rule alert ----

    /** The scanner's own findings about a failed sender check: SPF, DKIM or DMARC. */
    private val SENDER_CHECK_FAILED = listOf("SPF check failed", "DKIM signature failed", "DMARC failed")

    /**
     * Proof that comes from the mail server and from where links really go, not from the words of the email. No reading of
     * the text, by a person or an AI, can explain it away, so no AI is asked about it: the scanner's technical-evidence
     * stage (link text that hides its real target, a misspelled sender domain, a dangerous link), a sender check that
     * came back FORGED, or any failed sender-authentication finding.
     */
    fun hardProof(verdictStage: String, senderCheck: String, findings: List<String>): Boolean =
        verdictStage == "email-technical-evidence" || senderCheck == "FORGED" ||
            findings.any { f -> SENDER_CHECK_FAILED.any { f.startsWith(it) } }

    /**
     * True when an AI's opinion about an email that has already been alerted could tell the person something: the alert
     * rests on wording alone. Hard proof and a CRITICAL rating leave nothing to add, and an email that talks to an AI
     * checker ([injected]) would only get back the answer its sender asked for.
     */
    fun worthASecondRead(critical: Boolean, hardProof: Boolean, injected: Boolean): Boolean = !critical && !hardProof && !injected

    /** What to write under an alert that already went out: a line for its detail, and tags for the event. */
    data class Dissent(val note: String, val tags: List<String>)

    /**
     * The AI read the email as safe and the rules did not. Null for any other answer, or none. The model's own sentence
     * is left out: the sender's text could have steered it, and it would sit inside a warning.
     */
    fun dissent(aiLabel: String?): Dissent? {
        val label = aiLabel?.trim()?.lowercase() ?: return null
        val g = VerdictGuard.merge(rule = Outcome.ALERT, ai = VerdictGuard.AiAnswer(label, VerdictGuard.outcomeOf(label)))
        if (!g.held || label != "safe") return null
        return Dissent(
            "Vigil's AI also read this email and did not see a scam in its wording. The warning stands: an AI can be wrong, " +
                "and an email can be written to mislead one. Check with the sender another way before you act on it.",
            g.tags)
    }
}
