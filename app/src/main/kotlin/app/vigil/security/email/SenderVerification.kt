package app.vigil.security.email

import app.vigil.security.core.Severity
import app.vigil.security.email.memory.MailRow
import app.vigil.security.ml.BrandList
import app.vigil.security.ml.UrlFeaturizer
import app.vigil.security.proof.Row

/** A domain result describes the delivery. It cannot authorize a payment or establish personal identity. */
internal object SenderVerification {
    internal fun alignedResult(domain: String) = "An aligned check passed for $domain. This does not identify the person."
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

    /** Display only destinations the full message check retained. Never include tracking tokens here. */
    fun flaggedLinks(r: EmailReport): List<Row> = r.links.asSequence()
        .filter { it.severity >= Severity.MEDIUM && it.host in r.riskySites }
        .sortedByDescending { it.severity }
        .distinctBy { it.host to it.basis }
        .take(3)
        .map { link ->
            val host = link.host.takeIf { it.length in 1..253 && it.all { c -> c.isLetterOrDigit() || c in ".-:" } }
            Row(link.basis.label, host ?: "Destination unavailable", link.basis.guidance, bad = true)
        }.toList()

    fun rows(r: EmailReport): List<Row> = buildList {
        val s = r.source
        val address = MailRow.clean(EmailScanner.addrOf(r.from)).take(254)
        val domain = address.substringAfter('@',"").lowercase()
        val name = MailRow.clean(EmailScanner.nameOf(r.from)).take(100)
        val brand = BrandMail.named(name) ?: BrandList.claimed(s?.text.orEmpty())
        val replyAddress = MailRow.clean(EmailScanner.addrOf(r.replyTo)).take(254)
        val mismatch = replyAddress.contains('@') && address.contains('@') && !address.equals(replyAddress,true)
        val brandConflict = brand != null && domain.isNotBlank() && !BrandMail.represents(brand,domain)
        val risky = r.severity >= Severity.MEDIUM || r.request.isNotEmpty() || r.aiTargeting.isNotEmpty() || brandConflict
        add(Row("Assessment", when {
            r.request.isNotEmpty() -> r.request
            r.aiTargeting.isNotEmpty() -> "Text tries to influence automated checks. Review the email independently."
            brandConflict -> "The From domain differs from the known brand domains. Confirm who sent this."
            risky -> r.summary
            else -> "Identity and intent still need separate checks."
        }, next(r), bad = risky))
        add(Row("From address", address.takeIf { '@' in it } ?: "Unavailable"))
        if (r.mailFormat.isNotBlank()) {
            add(Row("Message format", r.mailFormat, when (r.mailFormat) {
                "Recurring payment wording", "Receipts", "Renewals" -> "Check the provider directly. This email cannot confirm a charge."
                "Mailing list or newsletter" -> "A footer does not verify an unsubscribe link."
                else -> "The format does not verify the sender."
            }))
        }
        val known = BrandMail.find(r.from, address)
        if (known != null && r.government == null && r.publicContext.isEmpty()) {
            val status = when {
                s?.providerAuth != true -> "Domain recognized. Sender authentication is unavailable."
                r.senderCheck == "VERIFIED" -> "The domain passed authentication. Check the request separately."
                r.senderCheck == "FORGED" -> "The domain is familiar but authentication failed. Verify separately."
                else -> "Domain recognized. Sender authentication is unavailable."
            }
            add(Row(if (known.source.isEmpty()) "Known brand domain" else "Published sender domain",
                known.company + " · " + known.domain, status))
            if (known.source.isNotEmpty()) add(Row("Brand source", known.source))
        }
        r.government?.let { entry ->
            val result = when {
                s?.providerAuth != true -> "Sender unverified. The registry identifies the domain only."
                r.senderCheck == "VERIFIED" -> "Domain authentication passed. The individual sender is unverified."
                r.senderCheck == "FORGED" -> "Domain authentication failed. Verify through a separate channel."
                else -> "Sender unverified. The registry identifies the domain only."
            }
            add(Row(if (entry.contact) "Listed government contact" else "U.S. government domain",
                entry.organization + " · " + entry.domain, result))
            add(Row("Registry source", "CISA · 2026-12-31 · github.com/cisagov/dotgov-data"))
        }
        r.domainReports.forEach { site ->
            add(Row("Public phishing report", site, "Phishing.Database lists this domain. This single report is unconfirmed.", bad = true))
        }
        r.findings.filter { it.startsWith("Sender domain ·") || it.startsWith("Reply-to domain ·") }.forEach {
            add(Row("Threat reports", it, "This report concerns a domain. It does not identify the person who sent the message.", bad = it in r.evidence))
        }
        r.community.forEach { (site, count) ->
            add(Row("ShieldLark website reports", site + " · " + count, "Moderator-reviewed site reports. Counts reflect reports, not unique people."))
        }
        addAll(r.publicContext)
        if (r.comparison.isNotEmpty()) add(Row(ReportComparison.LABEL, r.comparison))
        if (r.followUp.isNotBlank()) add(Row("How it fits your history",r.followUp))
        addAll(MailIntent.explain(r).rows())
        add(Row("Displayed name", name.ifBlank { "Unavailable" }))
        r.domainLookups.forEach { (site, days) ->
            add(Row("Domain registration", site, when {
                days == null -> "No matching record returned in time. This carries no risk by itself."
                days < 30 -> "Registered within the past 30 days. Verify separately."
                else -> "Registration found. This does not verify the sender or the request."
            }))
        }
        addAll(flaggedLinks(r))
        add(Row("Received in", MailRow.clean(s?.mailbox.orEmpty()).ifBlank { "Mailbox unavailable" }))
        if (brand != null && domain.isNotEmpty()) {
            val match = BrandMail.represents(brand,domain)
            add(Row("Brand comparison · ${brand.label}", if (match) "Listed domain · $domain" else "$domain is outside the known domains",
                "Known example: ${brand.domains.firstOrNull().orEmpty()}. Third-party mail services can use other domains.",bad = !match))
        }
        add(Row("Domain authentication", when {
            s?.providerAuth != true -> "No trusted provider result. Copied headers cannot verify a sender."
            r.senderCheck == "VERIFIED" -> alignedResult(domain)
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
        }))
        add(Row("Attachments",r.fileInspection.ifBlank {
            if (r.attachments.isEmpty()) "No filenames available" else "${r.attachments.size} filenames checked. File contents may still be unsafe."
        },
            bad = r.findings.any { it.startsWith("Risky attachment") || it.startsWith("Locked archive") }))
        add(Row("QR images",r.qr.ifBlank { "No image available for a local QR check" },bad = r.findings.any { it.startsWith("Risky link in QR") || it.startsWith("Link in QR code") }))
        if (r.aiTargeting.isNotEmpty()) add(Row("AI manipulation","Instructions aimed at the assistant were detected.",bad=true))
    }
}
