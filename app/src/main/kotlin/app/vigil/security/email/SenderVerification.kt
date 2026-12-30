package app.vigil.security.email

import app.vigil.security.core.Severity
import app.vigil.security.email.memory.MailRow
import app.vigil.security.ml.BrandList
import app.vigil.security.ml.UrlFeaturizer
import app.vigil.security.proof.Row

/** A domain result describes the delivery. It cannot authorize a payment or establish personal identity. */
internal object SenderVerification {
    private val change = Regex("""(?i)\b(?:(?:new|revised|updated|changed|different) (?:bank(?:ing)?|wire|payment|remittance|beneficiary) (?:account|details|information|instructions|coordinates)|(?:bank(?:ing)?|payment|remittance) (?:account|details|instructions) (?:have |has |were |are )?(?:been )?(?:changed|updated)|(?:send|wire|transfer|pay) (?:the |your )?(?:money|funds|payment|balance|invoice) to (?:a |this |the )?(?:new|different) account)\b""")
    private val secret = Regex("""(?i)\b(?:reply with|send (?:us|me)|share|provide|confirm|enter|tell (?:us|me)) (?:your |the |a )?(?:one[ -]time (?:password|code)|verification code|login code|password|pin|security code|otp|recovery phrase)\b""")
    private val reply = Regex("""(?i)^\s*(?:re|fw|fwd|aw|rv)\s*:""")
    private val history = Regex("""(?i)^(?:on .{1,180} wrote:|[- ]*original message[- ]*)$""")
    private val boundary = Regex("""(?i)[.!?;]+|\b(?:but|however|instead|yet|except)\b""")
    private val space = Regex("""\s+""")
    private val disclaimer = Regex("""(?i)\b(?:never|do not|don['’]t|will not|will never|haven't|have not|beware of|avoid)\b""")

    /** Read current paragraphs, including inline answers after a quoted line. */
    fun currentText(body: String): String = body.lineSequence().map { it.trim() }
        .takeWhile { !history.matches(it) }.filterNot { it.startsWith(">") }.joinToString("\n")

    fun sensitive(subject:String, body:String): String {
        if (subject.length + body.length <= 240 && app.vigil.security.ml.RoutineNotice.signupOnly("$subject. $body")) return ""
        val fresh = currentText(body)
        var asksSecret = false
        // Scope a warning to its own clause. A later instruction can contradict it.
        for (part in boundary.splitToSequence("$subject. $fresh")) {
            val line = space.replace(part, " ").trim()
            if (line.isEmpty()) continue
            if (!change.containsMatchIn(line) && !secret.containsMatchIn(line)) continue
            val active = app.vigil.security.ml.Advice.without(line)
            fun requested(pattern: Regex) = pattern.findAll(active).any { hit ->
                val prefix = active.substring(maxOf(0, hit.range.first - 65), hit.range.first).substringAfterLast(',')
                !disclaimer.containsMatchIn(prefix)
            }
            if (requested(change)) return if (reply.containsMatchIn(subject))
                "Payment details changed in a reply. Check for a possible conversation takeover."
                else "This message mentions new payment details. Verify them independently."
            if (requested(secret)) asksSecret = true
        }
        return if (asksSecret) "The message requests a password or code. Do not share it." else ""
    }

    fun next(report: EmailReport): String = when {
        report.request.startsWith("Payment") || report.request.startsWith("This message mentions") ->
            "Pause payment. Call the supplier on a number saved before this email and confirm the account details."
        report.request.startsWith("The message requests a password") -> "Keep passwords and codes private. Open the official app yourself to check your account."
        else -> "Open the official app or use a saved contact to confirm unexpected requests. A real account can be compromised."
    }

    fun authRows(r: EmailReport): List<Row> {
        val s = r.source
        val clauses = if (s?.providerAuth == true) AuthResults.clauses(s.auth) else emptyList()
        return listOf("spf" to "Sending server", "dkim" to "Domain signature", "dmarc" to "From domain alignment").map { (id,label) ->
            val outcomes = clauses.mapNotNull { Regex("^$id=(pass|fail|softfail|neutral|none|temperror|permerror|policy)(?:\\s|$)").find(it)?.groupValues?.get(1) }.distinct()
            val failed = outcomes.any { it == "fail" || it == "softfail" }
            Row(id.uppercase() + " · " + label, outcomes.joinToString(" / ").ifEmpty { "Unavailable" },
                bad = failed, good = outcomes == listOf("pass"))
        }
    }

    fun rows(r: EmailReport): List<Row> = buildList {
        val s = r.source
        val address = MailRow.clean(EmailScanner.addrOf(r.from)).take(254)
        val domain = address.substringAfter('@',"").lowercase()
        val name = MailRow.clean(EmailScanner.nameOf(r.from)).take(100)
        val brand = BrandList.named(name) ?: BrandList.claimed(s?.text.orEmpty())
        val replyAddress = MailRow.clean(EmailScanner.addrOf(r.replyTo)).take(254)
        val mismatch = replyAddress.contains('@') && address.contains('@') && !address.equals(replyAddress,true)
        val brandConflict = brand != null && domain.isNotBlank() && !brand.owns(domain)
        val risky = r.severity >= Severity.MEDIUM || r.request.isNotEmpty() || r.aiTargeting.isNotEmpty() || brandConflict
        add(Row("Assessment", when {
            r.request.isNotEmpty() -> r.request
            r.aiTargeting.isNotEmpty() -> "Text tries to influence automated checks. Review the email independently."
            brandConflict -> "The From domain differs from the known brand domains. Confirm who sent this."
            risky -> r.summary
            else -> "Identity and intent still need separate checks."
        }, next(r), bad = risky))
        if (r.followUp.isNotBlank()) add(Row("How it fits your history",r.followUp))
        addAll(MailIntent.explain(r).rows())
        add(Row("Displayed name", name.ifBlank { "Unavailable" }))
        add(Row("From address", address.takeIf { '@' in it } ?: "Unavailable"))
        add(Row("Received in", MailRow.clean(s?.mailbox.orEmpty()).ifBlank { "Mailbox unavailable" }))
        if (brand != null && domain.isNotEmpty()) {
            val match = brand.owns(domain)
            add(Row("Brand comparison · ${brand.label}", if (match) "Listed domain · $domain" else "$domain is outside the known domains",
                "Known example: ${brand.domains.firstOrNull().orEmpty()}. Third-party mail services can use other domains.",bad = !match))
        }
        add(Row("Domain authentication", when {
            s?.providerAuth != true -> "No trusted provider result. Copied headers cannot verify a sender."
            r.senderCheck == "VERIFIED" -> "An aligned check passed for $domain. This does not identify the person."
            r.senderCheck == "FORGED" -> "Authentication failed. Check independently."
            else -> "No aligned pass reported for the From domain."
        },bad = s?.providerAuth == true && r.senderCheck == "FORGED"))
        addAll(authRows(r))
        add(Row("S/MIME",r.signature.ifBlank { "No verified personal signature available" },bad = r.signature == MailFileChecks.UNKNOWN))
        add(Row("Domain history",when {
            s?.familiar == true -> "Previously seen on this device. A familiar domain can still send risky mail."
            s?.familiar == false -> "No established history on this device"
            else -> "Unavailable"
        }))
        if (replyAddress.contains('@')) add(Row("Replies go to",replyAddress, if (mismatch) "Different from the From address. Confirm before replying." else "",
            bad = mismatch && UrlFeaturizer.siteOf(domain) != UrlFeaturizer.siteOf(replyAddress.substringAfter('@'))))
        val links = r.links.flatMap { it.hosts + it.host }.filter(String::isNotBlank).distinct()
        val outside = links.filter { brand != null && !brand.owns(it) }
        add(Row("Link destinations", when {
            outside.isNotEmpty() -> "Outside ${brand?.label} domains · " + outside.take(3).joinToString()
            links.isEmpty() -> "No web destinations extracted"
            else -> links.take(3).joinToString()
        },bad = r.links.any { it.severity >= Severity.MEDIUM }))
        add(Row("Attachments",if (r.attachments.isEmpty()) "No filenames available" else "${r.attachments.size} filenames checked. File contents may still be unsafe.",
            bad = r.findings.any { it.startsWith("Risky attachment") || it.startsWith("Locked archive") }))
        add(Row("QR images",r.qr.ifBlank { "No image available for a local QR check" },bad = r.qr.contains("detected")))
        if (r.aiTargeting.isNotEmpty()) add(Row("AI manipulation","Instructions aimed at the assistant were detected.",bad=true))
    }
}
