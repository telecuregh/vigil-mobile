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
    val directProofs = setOf(app.vigil.security.ml.DirectedRequest.SECRET, "prizecode", "prizecharge", "reroute", "advancefee", "walletprompt", "bec", "mailsecret", "jobidentity", "code", "giftpay", "remote", "blackmail", "safeacct", "cashcourier", "kidnap", "hitman", "verifyreal", "fakecheck", "jobfee", "prizefee", "bankchange", "payroll", "bankinfo", "task", "callback", "wording", "devicecode", "qrlogin", Mismatch.ID)
    /** Requests no real company makes in an email, whatever its domain: these count from any sender. */
    val neverFromCompanies = setOf(app.vigil.security.ml.DirectedRequest.SECRET, "prizecode", "prizecharge", "reroute", "advancefee", "code", "giftpay", "remote", "blackmail", "safeacct", "cashcourier", "kidnap", "hitman", "verifyreal", "fakecheck", "bankinfo", "ssn", "seed", "payroll", "bankchange", "digitalarrest", "ussdpin", "walletprompt", "bec", "mailsecret", "jobidentity", "devicecode", Mismatch.ID)
    private val payment = Regex("""\b(?:pay\s+now|pay\s+(?:your|the)\s+(?:overdue\s+)?invoice|submit\s+(?:your\s+)?payment)\b""", RegexOption.IGNORE_CASE)
    private val credential = Regex("""\b(?:verify|confirm|enter|submit|provide|send)\s+(?:us\s+)?(?:your|the)\s+(?:account\s+)?password\b""", RegexOption.IGNORE_CASE)
    fun combinedRisk(text: String, roleFreemail: Boolean, shortenedLink: Boolean, youngSender: Boolean, genericGreeting: Boolean): Boolean =
        (roleFreemail && shortenedLink && payment.containsMatchIn(text)) ||
        (youngSender && genericGreeting && credential.containsMatchIn(text))
    fun score(raw: Float, technical: Boolean, directRequest: Boolean, corroborated: Boolean): Float =
        if (technical || directRequest || corroborated) raw else minOf(raw, 0.65f)

    // A compound host name and a spelling-model match are two readings of the
    // same name. Retain the URL finding for review. Require independent evidence
    // before interrupting someone over a completed transaction or routine notice.
    private val routine = Regex("""\b(?:received (?:your |the |a )?(?:payment|transfer)|payment (?:to [\p{L}\p{N} .&-]{1,50} |of .{1,32} )?(?:has been |was |is )?(?:received|processed|posted|successful|confirmed|completed)|paid in full|receipt for|thank you for (?:your |the )?payment|(?:upcoming|scheduled|automatic) renewal|(?:subscription|membership|plan|service) (?:to [\p{L}\p{N} .&-]{1,45} )?(?:is |will |automatically |due to |set to ){0,3}renew\w*|renewal (?:date|notice|reminder)|(?:schedule|arrange|book|set up) (?:a |our |the )?(?:short |quick |brief )?(?:meeting|call|appointment)|(?:quick|brief|short|phone) call|your availability|(?:find|schedule|book) \d{1,3} minutes|(?:available|meet) (?:this|next) week|welcome (?:to|aboard)|(?:security (?:awareness )?|awareness |staff |compliance )training)\b""")
    private val demand = Regex("""\b(?:urgent\w*|immediately|right away|within \d+ (?:hours?|minutes?)|avoid|suspend\w*|blocked|locked|expir\w*|overdue|declined|failed|unauthori[sz]ed|refund|reverse|dispute|cancel\w*|unrecogni[sz]ed|not (?:you|yours)|if you (?:did not|didn't)|sign[ -]?in|log[ -]?in|authenticate|password|credentials?|otp|one.time|verification code|pin|bank(?:ing)?|wallet|deposit|crypto|bitcoin|gift cards?|pay now|pay (?:the|your)|wire|transfer (?:the|your)|submit|provide|send (?:me|us|your)|verify|validat\w*|update (?:your|the)|download|install|scan|qr|whatsapp|telegram|contact (?:me|us)|call (?:me|us|now|immediately)|claim|won|prize)\b""")
    private val web = Regex("""(?i)\b(?:https?://|www\.)\S+""")

    // A sign-in, encoded destination or payment path is independent of the host's spelling.
    private val routed = Regex("""(?i)(?:@|%[0-9a-f]{2}|https?:|password|login|log[-_]?in|sign[-_]?in|verify|reset|payment|checkout|confirm|auth|redirect|token|/pay\b)""")
    fun routineReference(raw: String, urls: Collection<app.vigil.security.ml.UrlVerdict>, proofs: List<app.vigil.security.ml.Proof>): Boolean {
        if (raw.length !in 12..2400 || urls.size > 1 || proofs.isEmpty()) return false
        if (proofs.any { it.id !in setOf("wording", "link", "riskylink", "sign-link", "sign-want", "sign-story", "sign-who") &&
                !(it.id == "callback" && !it.strong) }) return false
        if (urls.isEmpty()) {
            // The explicitly optional call was already classified as weak. Do not count the
            // words "call" and "cancel" in that same offer as a second, independent demand.
            if (proofs.none { it.id == "callback" && !it.strong }) return false
            val rest = app.vigil.security.ml.ScamReasoner.optionalRenewalRemainder(raw) ?: return false
            return !demand.containsMatchIn(rest)
        }
        val text = web.replace(raw.lowercase().replace('’','\''), " ")
        if (!routine.containsMatchIn(text) || demand.containsMatchIn(text)) return false
        val url = urls.single()
        if (url.basis != app.vigil.security.core.WarningBasis.LINK || url.reportedDomain ||
            url.hosts.size != 1 || url.openHost != url.displayHost || url.finalUrl != url.url ||
            url.host in app.vigil.security.ml.UrlFeaturizer.SHORTENERS || app.vigil.security.ml.UrlFeaturizer.sharedHost(url.host)) return false
        if (url.reasons.none { it.startsWith("A well-known brand name appears") } ||
            url.reasons.any { !it.startsWith("A well-known brand name appears") && !it.startsWith("The domain's spelling and structure resemble") }) return false
        val tokens = url.host.substringBeforeLast('.').split('.', '-')
        // The brand in the host produced the URL finding. Only a second mention
        // outside that address is independent evidence. Keep the link visible for review.
        // A bare, non-interactive reference stays visible at review level,
        // including insecure HTTP. Never lower the URL's own risk rating.
        val parsed = runCatching { java.net.URI(url.url) }.getOrNull() ?: return false
        if (parsed.scheme?.lowercase() !in setOf("https", "http") || !parsed.host.equals(url.host, true) ||
            parsed.rawUserInfo != null || parsed.port != -1 || parsed.rawQuery != null || parsed.rawFragment != null ||
            url.host.contains("xn--", true) || routed.containsMatchIn(url.url.substringAfter("://"))) return false
        return app.vigil.security.ml.UrlFeaturizer.BRANDS.none { brand ->
            brand.length >= 3 && brand in tokens && brand in text
        }
    }

    /** Only combine different sources of evidence. Forecasts never feed back into a verdict. */
    fun nextRisk(report: EmailReport): app.vigil.security.incident.NextRisk.Path? {
        if (report.severity < app.vigil.security.core.Severity.MEDIUM) return null
        val source = report.source ?: return null
        val reasons = source.proofs.filter { it.strong }.map { it.id }
        val destination = report.links.any { it.severity >= app.vigil.security.core.Severity.HIGH &&
            it.host in report.riskySites }
        val mismatch = report.senderCheck == SenderCheck.FORGED.name || source.identity ||
            source.hard.any { it.startsWith("Link text shows") || it.startsWith("Replies go to") }
        if (!mismatch && !destination) return null
        val risks = app.vigil.security.incident.NextRisk
        return risks.path(risks.tags(reasons))
            ?: app.vigil.security.incident.NextRisk.Path.SITE.takeIf { destination && report.request.isNotBlank() }
    }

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
            "ShieldLark's AI also read this email and did not see a scam in its wording. The warning stands: an AI can be wrong, " +
                "and an email can be written to mislead one. Check with the sender another way before you act on it.",
            g.tags)
    }
}
