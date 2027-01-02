package app.vigil.security.email

import app.vigil.security.proof.ProofStore
import app.vigil.security.proof.Proofs
import app.vigil.security.core.AlertDedup
import app.vigil.security.core.ScreenDedup
import android.content.Context
import app.vigil.security.core.WarningBasis
import android.util.Base64
import app.vigil.security.core.EventKind
import app.vigil.security.core.EventLog
import app.vigil.security.core.Notifier
import app.vigil.security.core.Severity
import app.vigil.security.core.Feedback
import app.vigil.security.gateway.InjectionHit
import app.vigil.security.gateway.InjectionScreen
import app.vigil.security.gateway.VerdictGuard
import app.vigil.security.ml.ScamAnalyzer
import app.vigil.security.payment.PaymentGuard
import app.vigil.security.ml.ScamJudge
import app.vigil.security.ai.AiScamCheck
import app.vigil.security.ml.UrlAnalyzer
import app.vigil.security.ml.UrlFeaturizer
import app.vigil.security.ml.UrlRedirects
import app.vigil.security.ml.UrlVerdict
import java.util.Locale

data class EmailReport(
    val subject: String, val from: String, val replyTo: String, val severity: Severity, val score: Float,
    val findings: List<String>, val links: List<UrlVerdict>, val attachments: List<String>, val bodyPreview: String, val summary: String,
    val confidence: Float = 1.0f,       // NEW: 0..1 verdict confidence
    val senderTier: String = "UNKNOWN", // NEW: TRUSTED / KNOWN / UNKNOWN
    val verdictStage: String = "",      // NEW: which pipeline stage drove the verdict
    /** What Vigil actually found (forged sender, risky link, call-back number...). Empty = wording only. */
    val evidence: List<String> = emptyList(),
    /** The sender check, done before the content is read: VERIFIED, FORGED or UNCHECKED (no mail-server result to read). */
    val senderCheck: String = "UNCHECKED",
    /** The sender check in plain words, for the screen and the alert. */
    val senderNote: String = "",
    /** Text in the email that talks to an AI checker instead of the reader (see InjectionScreen). Empty for ordinary mail. */
    val aiTargeting: List<InjectionHit> = emptyList(),
    /** The mail server confirmed the sender, and it is a company Vigil knows or one that has written here before without trouble. */
    val vouched: Boolean = false,
    /** Days since the sender's domain was registered, or null when it was not looked up or could not be found. */
    val domainDays: Int? = null,
    /** What the checks were made on, so that it can be shown ([Proofs.mail]). */
    val source: MailSource? = null,
    val riskySites: List<String> = emptyList(),
    /** It reads like a scam almost for certain, and nothing in it could be proven. Listed, never an alarm, and never called fine. */
    val lookTwice: Boolean = false,
    val request: String = "",
    val signature: String = "",
    val qr: String = "",
    val followUp: String = "",
    val basis: WarningBasis? = null,
    val intent: app.vigil.security.ml.IntentCue = app.vigil.security.ml.IntentCue.UNCLEAR,
    val government: app.vigil.security.ml.GovernmentDomain? = null,
    val domainLookups: Map<String, Int?> = emptyMap(),
    val domainReports: List<String> = emptyList(),
    val community: Map<String, Int> = emptyMap(),
    val publicContext: List<app.vigil.security.proof.Row> = emptyList(),
    val comparison: String = "",
    /** Genre information only. Never used to suppress risks or confirm a subscription. */
    val mailFormat: String = "",
    /** Local file coverage on imported messages. Blank for filename-only provider results. */
    val fileInspection: String = "",
) {
    // Keep the destination only. Paths, tokens and fragments stay out of incident keys.
    val eventTags: List<String> get() = findings +
        app.vigil.security.incident.NextRisk.tags(source?.proofs.orEmpty().filter { it.strong }.map { it.id }) +
        riskySites.asSequence()
        .mapNotNull { app.vigil.security.incident.RiskLinks.key(it) }
        .distinct().take(8).toList()
}

/** [text]: subject and words as they were read. [hard]: findings that are a sign by themselves. [identity]: it was proven to pose as someone. */
data class MailSource(val text: String, val proofs: List<app.vigil.security.ml.Proof>, val hard: Set<String>, val identity: Boolean, val senderDomain: String?, val senderTrusted: Boolean,
                      val mailbox: String = "", val auth: String = "", val spf: String = "", val returnPath: String = "",
                      /** The email with its lines and paragraphs, for showing it. When it was sent, 0 when that is not known. */
                      val written: String = "", val sent: Long = 0,
                      /** The computer it was sent from and the like, and the things about it that do not fit. */
                      val trail: MailTrail = MailTrail(), val gaps: List<String> = emptyList(),
                      val providerAuth: Boolean = false, val familiar: Boolean? = null,
                      val buttons: List<Pair<String,String>> = emptyList(), val requestPassage: String = "")

/** What the receiving mail server found when it checked who really sent an email (SPF, DKIM, DMARC). */
enum class SenderCheck { VERIFIED, FORGED, UNCHECKED }

/**
 * Feature 4. Three integration paths, all local:
 *  1. Share an email (or .eml) to Vigil from any mail client  -> scanRaw / scanEml
 *  2. Mail-app notifications are screened automatically        -> scanNotification
 *  3. The accessibility service scans links visible on screen  -> see overlay/VigilAccessibilityService
 *
 * Enterprise pipeline:
 *  Stage 1: Sender reputation check
 *  Stage 2: Structural analysis (SPF/DKIM/DMARC, reply-to mismatch)
 *  Stage 3: Content analysis (ScamAnalyzer with sender-tier context)
 *  Stage 4: Link analysis
 *  Stage 5: Verdict fusion with confidence scoring
 */
object EmailScanner {
    internal val deliveries = MailDeliveries()
    internal const val GENERAL_REVIEW = "Review the sender and links."
    // The address with or without quotes around it: mail apps open both.
    private val TAG = Regex("<[^>]+>")
    private val ADDR = Regex("<([^>]+)>")


    /** [account]: the mailbox, when the mail app names it in its notification. */
    fun scanNotification(ctx: Context, app: String, title: String, text: String, account: String = "", noticeId: String = "", arrived: Long = 0) {
        // A sender the person marked "not a scam" (the notification title is the sender's name) is left alone.
        // Display names are not authenticated identities; do not bypass scanning.
        // For notifications we have no sender domain; use content-only analysis
        val first = scanRaw(ctx, title, "", text, lookupSites = true).let { r -> if (account.isBlank()) r else r.copy(source = r.source?.copy(mailbox = account)) }
        if ((first.severity >= Severity.MEDIUM || first.verdictStage == TONE || first.verdictStage == REFERENCE) && first.evidence.isNotEmpty() && !EmailAlertPolicy.hardProof(first.verdictStage, first.senderCheck, first.findings) && MailOriginal.possible(ctx)) {
            // Wording alone, and the original can be read: check who really sent it before saying anything.
            PaymentGuard.screen(ctx, "Email", title, text, senderIsSavedContact = false, scope = AlertDedup.mailbox(account, noticeId))
            AiScamCheck.later(urgent = first.severity >= Severity.MEDIUM) { noticed(ctx, app, title, text, MailOriginal.find(ctx, "$title\n$text", text, account) ?: first, noticeId, arrived) }
            return
        }
        val r = first
        // Trusted payees: an email preview that says "our bank details changed" gets a call-back check too. It runs first,
        // so when both checks would notify about the same email the one notification is the one with the call button.
        PaymentGuard.screen(ctx, "Email", title, text, senderIsSavedContact = false, scope = AlertDedup.mailbox(account, noticeId))
        noticed(ctx, app, title, text, r, noticeId, arrived)
    }

    private fun noticed(ctx: Context, app: String, title: String, text: String, found: EmailReport, noticeId: String, arrived: Long) {
        // Only the tone, no address to check, no mailbox to look the original up in and no AI to ask: then it is at least listed.
        val r = if (found.verdictStage == TONE && found.from.isBlank() && found.source?.proofs.orEmpty().count { it.id.startsWith("sign-") } >= 2 && !MailOriginal.possible(ctx) && !AiScamCheck.available(ctx))
            found.copy(severity = maxOf(found.severity, Severity.MEDIUM), score = maxOf(found.score, 0.55f)) else found
        // Enterprise-grade alerting: require HIGH confidence + HIGH severity for alerts.
        // LOW confidence results are logged silently for review, never pushed as alerts.
        val flagged = r.evidence.isNotEmpty() && r.severity >= Severity.HIGH && r.confidence >= 0.6f
        if (flagged) {
            confirm(ctx, r, app, text) {
                val update = deliveries.record(r, "$app: " + r.summary, title, text, noticeId = noticeId, arrived = arrived)
                    ?: return@confirm null
                val e = update.event
                if (update.fresh && AlertDedup.firstMessage("Email", title, text, AlertDedup.mailbox(r.source?.mailbox.orEmpty(), noticeId)))
                    Notifier.alert(ctx, warning(r), notice(r, app, title), r.severity, route = ProofStore.route(e))
                e
            }
        } else {
            quietly(ctx, r, app, text, title)
        }
    }

    /**
     * What Vigil's AI is given to read: who it says it is from, the subject and the whole body. A long one is read in parts, each
     * with the first two lines (see ScamJudge.parts). Nothing in it is Vigil's own finding: it all sits inside the fence with
     * the sender's words, where the sender could write a line that looks the same.
     */
    private fun aiText(r: EmailReport, body: String?) = buildString {
        senderLabel(r.from).takeIf { it.isNotBlank() }?.let { append("From: ").append(it.take(160)).append('\n') }
        if (r.subject.isNotBlank()) append("Subject: ").append(r.subject.take(200).replace('\n', ' ')).append('\n')
        // Words only: long tracking links filled the AI's view and made ordinary newsletters look like scams to it.
        // Not the short preview: what stands further down has to be read too.
        append(app.vigil.security.email.memory.MailText.plain(body ?: r.source?.written?.takeIf { it.isNotBlank() } ?: r.bodyPreview))
    }.trim()

    /**
     * What Vigil's own checks of the headers, the addresses, the links and the attachments found, for the AI to weigh with the
     * words. Fixed sentences only: a finding can quote the sender's text, so none is passed on as it stands.
     */
    internal fun headerFacts(r: EmailReport): List<String> = buildList {
        fun found(vararg starts: String) = r.findings.any { f -> starts.any { f.startsWith(it) } }
        if (r.vouched) add("The mail server confirmed this email really came from the well-known sender it names.")
        else if (r.senderCheck == SenderCheck.VERIFIED.name) add("The mail server confirmed the domain in the sender's address.")
        r.domainDays?.let { d -> if (d >= ESTABLISHED_DAYS) add("That domain was registered ${d / 365} years ago.") else if (d < NEW_DOMAIN_DAYS) add("That domain was registered only ${days(d)} ago.") }
        if (r.senderCheck == SenderCheck.FORGED.name) add("The sender failed authentication. Verify through a known contact before replying or using links.")
        if (found("SPF", "DKIM", "DMARC")) add("It failed the sender checks (SPF, DKIM or DMARC).")
        if (found("Display name says")) add("The sender's name is a company's, but the address is not that company's.")
        if (found("Display name contains")) add("The sender's name shows a different email address than the real one.")
        if (found("Replies go to")) add("Replies go to a different address than the sender's.")
        if (found("Link text shows")) add("A link shows one site but opens another.")
        val risky = r.links.count { it.severity >= Severity.MEDIUM }
        if (risky > 0) add("$risky of its ${r.links.size} links look risky.")
        if (r.attachments.any { MailAttachments.riskyName(it) }) add("It has an attachment of a kind that can carry malware.")
    }

    /**
     * Text aimed at an AI checker, looked for in both places it can be: the email as it was sent, and the text the AI is
     * really shown. They differ. The raw scan reads the source and only its beginning and end, so a long hidden tag can
     * push a note out of its reach that then stands in plain view in the text the AI gets.
     */
    private fun aimedAtAi(r: EmailReport, shown: String): List<InjectionHit> =
        (r.aiTargeting + ScamJudge.aimed(shown)).distinctBy { it.category to it.snippet }

    /**
     * The rules want to alert about this email, so it is alerted and logged now, before anything else. An email is
     * written by its sender, so no AI gets to switch the alert off, delay it or lower it.
     *
     * When the alert rests on wording alone, Vigil's AI then reads the email in the background. If it reads it as safe,
     * that is added to the event as a note (tag "ai-held"); the severity and the notification stay as they were.
     * [fromScreen]: the text was read through accessibility. Vigil promises that such text never leaves the phone, so
     * only the AI on this phone may read it, also when the backup on the server is on.
     */
    @Suppress("UNUSED_PARAMETER")   // [where] is part of every caller's call; the caller's own alert names the mailbox
    fun confirm(ctx: Context, r: EmailReport, where: String, body: String? = null, fromScreen: Boolean = false, alert: () -> app.vigil.security.core.SecurityEvent?) {
        if (r.severity < Severity.HIGH || r.evidence.isEmpty()) return
        val text = aiText(r, body)
        val hits = aimedAtAi(r, text)
        val event = alert() ?: return
        val logged = setOf(event.id)
        ProofStore.keep(ctx, event) { Proofs.mail(ctx, r) }
        if (hits.isNotEmpty()) annotate(logged, VerdictGuard.injectionNote(hits), listOf("ai-injection"), first = true)
        val hard = EmailAlertPolicy.hardProof(r.verdictStage, r.senderCheck, r.findings)
        if (!EmailAlertPolicy.worthASecondRead(r.severity >= Severity.CRITICAL, hard, hits.isNotEmpty()) || !AiScamCheck.available(ctx)) return
        AiScamCheck.later(urgent = true) {
            val answer = AiScamCheck.ask(ctx, text, "email", false, ruleVerdict = "scam", phoneOnly = fromScreen, facts = headerFacts(r))?.takeIf { it.answered }?.verdict
            EmailAlertPolicy.dissent(answer?.label)?.let { annotate(logged, it.note, it.tags) }
        }
    }

    /** An email that is no alarm: listed to check when something concrete was found, without a sound, and then read by Vigil's AI. */
    fun quietly(ctx: Context, r: EmailReport, app: String, body: String?, title: String = r.from) {
        if (r.severity >= Severity.MEDIUM && r.evidence.isNotEmpty() && r.severity < Severity.HIGH) {
            val key = ScamJudge.key(body ?: r.bodyPreview, "email-check", false, listOf(r.source?.mailbox.orEmpty(), title, r.from, r.subject))
            if (!ScreenDedup.seenRecently(key)) {
                ScreenDedup.mark(key)
                ProofStore.keep(ctx, EventLog.add(EventKind.EMAIL, Severity.MEDIUM, "Check this email in $app: ${r.evidence.first()}", r.findings.joinToString("\n"), title, r.score, r.eventTags, r.basis)) { Proofs.mail(ctx, r) }
            }
        }
        if (r.lookTwice) {
            val key = ScamJudge.key(body ?: r.bodyPreview, "email-twice", false, listOf(r.source?.mailbox.orEmpty(), title, r.from, r.subject))
            if (!ScreenDedup.seenRecently(key)) {
                ScreenDedup.mark(key)
                EventLog.add(EventKind.EMAIL, Severity.INFO, "Look twice at this email in $app", r.summary, title, r.score, r.eventTags + ScamAnalyzer.TAG_TWICE)
            }
        }
        aiLook(ctx, r, app, body)
    }

    /** Nothing but the tone speaks against it. When the sender's address was not known, the original is looked up. */
    internal const val TONE = "tone-only"
    private const val REFERENCE = "reference-only"
    fun warning(report: EmailReport) = (report.basis ?: WarningBasis.MAIL).label

    /**
     * What a warning says: who sent it, in which mailbox it is, and each separate reason. [who]: the sender's name as the mail app
     * showed it, when the address is not known.
     */
    internal fun notice(r: EmailReport, where: String, who: String = "", more: List<String> = emptyList()): String {
        val t = { s: String -> app.vigil.security.i18n.tr(s) }
        val address = addrOf(r.from); val name = nameOf(r.from)
        val from = when { address.contains('@') && name.isNotBlank() && !name.equals(address, true) -> "$name <$address>"; address.contains('@') -> address; else -> r.from.ifBlank { who }.take(80) }
        val box = r.source?.mailbox.orEmpty()
        // What can be checked first, how it reads last.
        val why = (more + r.evidence).distinct().sortedBy { it.startsWith("Its wording") || it.startsWith("Some of its wording") }
        return buildList {
            if (from.isNotBlank()) add(t("From:") + " " + from + if (address.contains('@')) "" else " (" + t("the address is not shown in the notification") + ")")
            add(t("Received in:") + " " + if (box.isBlank()) where else if (where == "Mail" || where.isBlank()) box else "$box ($where)")
            if (r.subject.isNotBlank() && r.subject != who) add(t("Subject:") + " " + r.subject.take(90))
            SenderVerification.flaggedLinks(r).firstOrNull()?.let { add(t(it.label) + " · " + it.value) }
            val intent = MailIntent.explain(r)
            add(intent.action)
            if (intent.pressure.isNotEmpty()) add(intent.pressure)
            if (r.request.isNotBlank()) add(SenderVerification.next(r))
            else if (intent.verify.isNotBlank()) add(intent.verify)
            if (r.followUp.isNotBlank()) add(r.followUp)
            if (why.isNotEmpty()) add(t("Why:"))
            why.take(2).forEachIndexed { i, w -> add("${i + 1}. " + t(w)) }
            add(t("Tap to see the whole email with the words marked. Don't click links or call numbers in it."))
        }.joinToString("\n")
    }

    /** What to say in one line, for a notification. */
    internal fun reason(r: EmailReport) = Proofs.short(r.source?.text ?: r.bodyPreview, r.evidence, r.links)

    /** Adds [note] and [tags] to events already in the history. Their severity and title are never touched here. */
    private fun annotate(ids: Set<Long>, note: String, tags: List<String>, first: Boolean = false) {
        if (ids.isEmpty()) return
        EventLog.relabel({ it.id in ids }) {
            it.copy(detail = if (first) (note + "\n" + it.detail).take(4000) else it.detail.take(3999 - note.length) + "\n" + note, tags = (it.tags + tags).distinct())
        }
    }

    /**
     * Vigil's AI reads every email the rules didn't flag, automatically (see ScamJudge): it alerts only when it can quote
     * the scam words that are really in the email. Here the AI can only add: the rules found nothing to alert about, so
     * there is nothing for it to lower. An email that carries instructions aimed at an AI checker is listed to check
     * whatever the AI answered. Runs on its own thread, so mail screening never waits for it.
     */
    fun aiLook(ctx: Context, r: EmailReport, where: String, body: String? = null, phoneOnly: Boolean = false, resolved: Boolean = false, then: (ScamJudge.Decision) -> Unit = {}) {
        if (!AiScamCheck.available(ctx)) return
        val text = aiText(r, body)
        val extraReview = app.vigil.security.ai.VigilAutoReview.signals(text).isNotEmpty()
        if (!AiScamCheck.worth(ctx, text, fromContact = r.senderTier == "TRUSTED" || r.senderTier == "KNOWN") &&
            !(extraReview && app.vigil.security.ai.LocalLlm.canJudge(ctx))) return
        // Mail apps re-post the same notification as they update it: read each email once.
        val reviewKey = ScamJudge.key(text, "mail-review", phoneOnly,
            listOf(r.source?.mailbox.orEmpty(), r.from, r.senderCheck) + headerFacts(r))
        if (ScreenDedup.seenRecently(reviewKey)) return
        ScreenDedup.mark(reviewKey)
        val urgent = extraReview || r.severity >= Severity.MEDIUM
        // Before the AI may say anything about an email whose sender was never confirmed, its original is looked up.
        if (r.senderCheck == SenderCheck.UNCHECKED.name && !resolved && MailOriginal.possible(ctx)) {
            AiScamCheck.later(urgent) {
                val o = MailOriginal.find(ctx, r.from + "\n" + r.subject + "\n" + (body ?: r.bodyPreview), body ?: r.bodyPreview, r.source?.mailbox.orEmpty())
                judge(ctx, o ?: r, where, body, text, phoneOnly, extraReview, then)
            }
            return
        }
        AiScamCheck.later(urgent) { judge(ctx, r, where, body, text, phoneOnly, extraReview, then) }
    }

    /** The AI's read of one email, weighed with what is proven about its sender. Runs on the AI's own thread. */
    private fun judge(ctx: Context, r: EmailReport, where: String, body: String?, text: String, fromScreen: Boolean, extraReview: Boolean, then: (ScamJudge.Decision) -> Unit) {
        val trusted = r.vouched
        val hits = aimedAtAi(r, text)
        // What the rules already made of it, for the server backup: listed to check, or nothing.
        val ruleVerdict = if (r.severity >= Severity.MEDIUM && r.evidence.isNotEmpty()) "suspicious" else "safe"
        val ai = AiScamCheck.ask(ctx, text, "email", trusted, ruleVerdict, fromScreen || extraReview, headerFacts(r))
        val d = SenderProof.weigh(r, ai?.verdict, if (ai != null) ScamJudge.decide(ai.verdict, text, trusted, hits = hits) else ScamJudge.withoutAi(text, hits = hits))
        val tags = r.eventTags + (if (ai?.answered == true) listOf("ai") else emptyList()) + d.tags + (if (fromScreen) listOf(EventLog.TAG_READ_ON_SCREEN) else emptyList())
        when (d.outcome) {
            ScamJudge.Outcome.ALERT -> {
                // The AI could quote the scam in the email. From a sender Vigil knows it is only listed to check.
                val level = if (trusted) Severity.MEDIUM else Severity.HIGH
                val e = EventLog.add(EventKind.EMAIL, level, "$where: AI suggests email review", d.evidence, r.from, r.score, tags)
                ProofStore.keep(ctx, e) { Proofs.mail(ctx, r, d.evidence) }
                if (!trusted && AlertDedup.firstMessage("Email", r.from.ifBlank { r.subject }, text, AlertDedup.mailbox(r.source?.mailbox.orEmpty(), r.source?.sent.toString()))) app.vigil.security.core.Notifier.alert(ctx, WarningBasis.AI.label,
                    notice(r, where, more = listOf(d.evidence)), level, route = ProofStore.route(e))
            }
            // Already listed by the rules: once is enough.
            ScamJudge.Outcome.CHECK -> if (ruleVerdict == "suspicious" && !d.injected) Unit else ProofStore.keep(ctx, EventLog.add(EventKind.EMAIL, Severity.MEDIUM,
                if (d.injected) "Check this email in $where: it contains instructions aimed at an AI checker" else "Check this email in $where: ${d.evidence}",
                d.evidence, r.from, r.score, tags)) { Proofs.mail(ctx, r, d.evidence) }
            ScamJudge.Outcome.NONE -> {}
        }
        then(d)
    }

    /** "IRS Refunds (irs-gov.help)": the sender's name and domain, without the full address. */
    private fun senderLabel(from: String): String {
        if (from.isBlank()) return ""
        val addr = ADDR.find(from)?.groupValues?.get(1) ?: from
        val name = from.substringBefore('<').trim().trim('"')
        val domain = addr.substringAfter('@', "").trim().trimEnd('>')
        return listOf(name.takeIf { it.isNotBlank() && '@' !in it }, domain.takeIf { it.isNotBlank() }?.let { "($it)" }).filterNotNull().joinToString(" ")
    }

    private const val MAX_RAW = 4_000_000
    /** Each one is judged. A page of good links in front must not keep the last one from being looked at. */
    private const val MAX_LINKS = 150

    /** Full RFC-822 message (.eml). Never throws: odd/binary/truncated input degrades to a plain-text scan. */
    fun scanEml(ctx: Context?, rawIn: String): EmailReport =
        try { scanEmlInner(ctx, rawIn.take(MAX_RAW), rawIn.length > MAX_RAW) }
        catch (e: Throwable) {
            if (e is OutOfMemoryError) throw e
            runCatching { app.vigil.security.core.CrashReporter.recordCaught("EmailScanner.scanEml", e) }
            scanRaw(ctx, rawIn.lineSequence().firstOrNull { it.startsWith("Subject:", true) }?.substringAfter(':')?.trim() ?: "", "", rawIn.take(200_000))
                .copy(fileInspection = "Message format unreadable. Attachments and QR images could not be checked.")
        }

    private fun scanEmlInner(ctx: Context?, raw: String, truncated: Boolean): EmailReport {
        val (headers, bodyRaw) = splitHeaders(raw)
        val subject = decodeHeader(headers["subject"] ?: "")
        // Duplicate fields stay separated by a newline after unfolding.
        val author = headers["from"].orEmpty()
        val from = if ('\n' in author) "" else ProviderSender.forScreening(listOf(decodeHeader(author)))
        val replyTo = decodeHeader(headers["reply-to"] ?: "")
        val returnPath = headers["return-path"] ?: ""
        val auth = (headers["authentication-results"] ?: "") + " " + (headers["received-spf"] ?: "")
        val ctype = headers["content-type"] ?: "text/plain"
        val files = MailAttachments(truncated)
        val (text, html, attachments) = extractParts(ctype, headers["content-transfer-encoding"] ?: "", bodyRaw, files, headers["content-disposition"].orEmpty())
        val signature = MailFileChecks.signature(ctype,param(ctype,"boundary"),raw)

        // The sender is checked first, from the headers, before any of the content is read.
        val sc = checkFile(from, (headers["authentication-results"] ?: "").substringBefore('\n'), headers["received-spf"] ?: "", returnPath)
        val more = MailHeaders(headers["received"].orEmpty().lines(), headers["message-id"].orEmpty().substringBefore('\n'), headers["x-mailer"].orEmpty(), headers["x-originating-ip"].orEmpty(), "list-unsubscribe" in headers)
        val report = scanRaw(ctx, subject, from, MailBody.seen(text ?: "", html ?: ""), replyTo, attachments, sc.second, html, sc.first,
            trail = MailTrail.read(more, headers["authentication-results"].orEmpty().substringBefore('\n'), headers["received-spf"].orEmpty()))
            .withHeaders(headers["authentication-results"].orEmpty(), headers["received-spf"].orEmpty(), returnPath)
        files.inlineHtml(html)
        return files.finish(report).copy(signature = signature)
    }

    /** Only the top result is kept: lower ones can be planted by the sender. */
    private fun EmailReport.withHeaders(auth: String, spf: String, returnPath: String, provider: Boolean = false) =
        copy(source = source?.copy(providerAuth = provider && auth.isNotBlank(), auth = auth.substringBefore('\n').take(1_000).ifBlank { spf.trim().takeWhile { it.isLetter() }.let { if (it.isBlank()) "" else "spf=$it" } }, spf = spf.take(300), returnPath = returnPath.take(300)))

    /**
     * Step one of every email check: is the sender who it says it is? Reads the verdict the receiving mail server wrote into
     * the headers. VERIFIED = SPF, DKIM or DMARC passed for the very domain in the From line. FORGED = a check failed and
     * nothing passed for that domain. UNCHECKED = no result to read (a notification, pasted text).
     * [auth] must be the top Authentication-Results header only: that one is written by the person's own mail server,
     * lower ones can be planted by the sender.
     */
    fun checkSender(from: String, auth: String, receivedSpf: String = "", returnPath: String = ""): Pair<SenderCheck, List<String>> {
        val author = ProviderSender.single(from)
        val fromDom = author?.let { addrOf(it).substringAfter('@', "").lowercase(Locale.ROOT) }.orEmpty()
        val fromSite = if (fromDom.isNotEmpty()) UrlFeaturizer.siteOf(fromDom) else ""
        val clauses = AuthResults.clauses(auth)
        fun dom(c: String, key: String) = Regex("(?:^|\\s)" + Regex.escape(key) +
            "=(?:[^\\s;@]*@)?([a-z0-9.-]+\\.[a-z]{2,})(?=\\s|$)").find(c)?.groupValues?.get(1)
        fun same(d: String?) = d != null && fromSite.isNotEmpty() && UrlFeaturizer.siteOf(d) == fromSite
        fun result(c: String) = c.takeWhile { !it.isWhitespace() && it != '(' }
        val passed = clauses.any { c ->
            when (result(c)) {
                "dmarc=pass" -> same(dom(c, "header.from"))
                "dkim=pass" -> same(dom(c, "header.d") ?: dom(c, "header.i"))
                "spf=pass" -> same(dom(c, "smtp.mailfrom"))
                else -> false
            }
        }
        val results = clauses.map(::result)
        // A receiver can require exact alignment. Our site comparison cannot override
        // its explicit DMARC failure, even if a related domain passed SPF or DKIM.
        if (passed && "dmarc=fail" !in results) return SenderCheck.VERIFIED to emptyList()
        val flags = ArrayList<String>()
        val spf = result(receivedSpf.trim().lowercase(Locale.ROOT))
        if ("spf=fail" in results || "spf=softfail" in results || spf in setOf("fail", "softfail", "spf=fail", "spf=softfail"))
            flags += "SPF check failed on the sending server"
        if ("dkim=fail" in results) flags += "DKIM signature failed -- message may have been altered or forged"
        if ("dmarc=fail" in results) flags += "DMARC failed. The displayed sender domain could not be verified. Forwarding or mail setup can also cause this."
        val forged = flags.isNotEmpty()
        val rpDom = ADDR.find(returnPath)?.groupValues?.get(1)?.substringAfter('@')?.lowercase(Locale.ROOT) ?: ""
        if (rpDom.isNotEmpty() && fromDom.isNotEmpty() && rpDom != fromDom && !rpDom.endsWith(".$fromDom")) {
            flags += "Bounce address domain ($rpDom) differs from From domain ($fromDom)"
        }
        return (if (forged) SenderCheck.FORGED else SenderCheck.UNCHECKED) to flags
    }

    /**
     * The same for an email in a file or pasted as text. Whoever sent or saved it could have written the "passed" line, so here a pass
     * proves nothing. A failure still counts.
     */
    internal fun checkFile(from: String, auth: String, receivedSpf: String, returnPath: String): Pair<SenderCheck, List<String>> =
        checkSender(from, auth, receivedSpf, returnPath).let { if (it.first == SenderCheck.VERIFIED) SenderCheck.UNCHECKED to it.second else it }

    /** One email from a connected mailbox: the sender is checked from the headers first, then the content is read. */
    fun scanMail(
        ctx: Context?, subject: String, from: String, body: String, replyTo: String = "", attachments: List<String> = emptyList(),
        html: String? = null, auth: String = "", receivedSpf: String = "", returnPath: String = "",
        /** Used when there is no [ctx]: looks a domain up without any other side effect. */
        lookup: ((String) -> Int?)? = null,
        /** The address of the mailbox it arrived in. */
        mailbox: String = "",
        /** When it was sent or received. */
        sent: Long = 0,
        more: MailHeaders = MailHeaders(),
    ): EmailReport {
        val parsedAuthor = ProviderSender.single(from)
        @Suppress("NAME_SHADOWING") val from = parsedAuthor ?: ProviderSender.forScreening(listOf(from))
        val sc = checkSender(from, auth, receivedSpf, returnPath)
        val originalHtml = html ?: body.takeIf(MailBody::looksHtml)
        @Suppress("NAME_SHADOWING") val body = if (html == null && originalHtml != null) MailBody.text(body) else body
        // A short link is judged by the address behind it. The age of the sites is asked further down.
        if (ctx != null) app.vigil.security.screening.LinkFollowUp.look(ctx, body.take(60_000), ages = false)
        // Connected mailboxes are read on a background thread, so the registration date of an unfamiliar domain can be looked up.
        return scanRaw(ctx, subject, from, body, replyTo, attachments, sc.second, originalHtml, sc.first, if (ctx == null) lookup else { d -> DomainAge.days(ctx, d) }, mailbox, MailTrail.read(more, auth.substringBefore('\n'), receivedSpf), arrived = sent).withHeaders(auth, receivedSpf, returnPath, provider = parsedAuthor != null).let {
            val known = if (ctx == null || parsedAuthor == null) "" else runCatching { SenderContext.directory(ctx,addrOf(from)) }.getOrDefault("")
            val history = if (ctx == null || parsedAuthor == null) "" else runCatching {
                app.vigil.security.email.memory.MailFollowUp.forAlert(ctx, mailbox, addrOf(from), sent, subject, body,sc.first == SenderCheck.FORGED)
            }.getOrDefault("")
            val context = listOf(known,history).filter { text -> text.isNotBlank() }.joinToString(" ")
            val caution = if (sc.first == SenderCheck.FORGED) "Sender verification failed. Verify separately." else "Address matches do not prove identity."
            it.copy(source = it.source?.copy(sent = sent), followUp = if (context.isBlank()) "" else "$context $caution")
        }.also { report ->
            if (ctx != null && parsedAuthor != null && attachments.isEmpty() && sc.first != SenderCheck.FORGED && report.severity < Severity.HIGH)
                app.vigil.security.ai.Subscriptions.observe(ctx, "$subject ${body.take(20000)}", "Connected email",
                    sender = from, mailbox = mailbox, risky = report.severity >= Severity.MEDIUM && report.evidence.isNotEmpty())
        }
    }

    fun scanRaw(
        ctx: Context?, subject: String, from: String, bodyIn: String,
        replyTo: String = "", attachments: List<String> = emptyList(),
        extraFindings: List<String> = emptyList(), htmlIn: String? = null,
        senderCheck: SenderCheck = SenderCheck.UNCHECKED,
        /** Days since a domain was registered, or null when unknown. Only asked about domains Vigil doesn't already know. */
        domainAge: ((String) -> Int?)? = null,
        mailbox: String = "",
        trail: MailTrail = MailTrail(),
        lookupSites: Boolean = false,
        arrived: Long = 0,
    ): EmailReport {
        val body = bodyIn.take(MAX_RAW)
        val html = htmlIn?.take(MAX_RAW) ?: body.takeIf(MailBody::looksHtml)
        val written = html?.let(MailIntent::anchors).orEmpty()
        val findings = ArrayList<String>(extraFindings)
        // Some mailbox providers supply only a failed sender verdict without per-protocol details.
        if (senderCheck == SenderCheck.FORGED && !EmailAlertPolicy.hardProof("", "", extraFindings))
            findings += "Sender check failed. The mail server could not confirm the sender."
        val fromAddr = addrOf(from); val fromName = nameOf(from)
        val fromDom = fromAddr.substringAfter('@', "").lowercase(Locale.ROOT)

        // =====================================================================
        // STAGE 1: SENDER REPUTATION
        // =====================================================================
        val fromReg = if (fromDom.isNotEmpty()) UrlFeaturizer.registeredDomain(fromDom) else ""
        // A free mailbox (gmail.com, outlook.com...) or a bulk-mail service anyone can sign up for never vouches for a sender.
        val openSender = fromReg in FREEMAIL || fromReg in SHARED_SENDERS || UrlFeaturizer.sharedHost(fromDom)
        val mailBrand = BrandMail.find(from, fromAddr)
        val publicContext = PublicSenderContext.rows(from)
        val senderReports = SenderContext.reports(fromAddr, addrOf(replyTo))
        val government = app.vigil.security.ml.GovernmentDirectory.sender(ctx, from, fromAddr)
        // One optional, time-bounded request before judging the sender, content or links.
        // Never send drafts, message text, inbox addresses, URL paths or parameters.
        val results = if (ctx != null && (domainAge != null || lookupSites)) {
            val senders = listOfNotNull(fromAddr.takeUnless { openSender || government != null }, addrOf(replyTo))
            DomainAge.before(ctx, DomainAge.hosts(body, senders, written))
        } else emptyMap()
        val community = results.filterValues { it.community > 0 }.mapValues { it.value.community }
        val reports = results.filterValues { it.reported == true }.keys
        val visibleBody = if (MailBody.looksHtml(body)) MailBody.text(body) else body
        val comparison = ReportComparison.mail(publicContext, "$subject\n$visibleBody".trim(), written,
            reports + community.keys + senderReports.map { it.second.value })
        fun registration(domain: String) = if (ctx == null) domainAge?.invoke(domain) else results[domain]?.days
        // Email identity only. Never extend this recognition to links or other subdomains.
        val metaMail = senderCheck == SenderCheck.VERIFIED && fromDom == "global.metamail.com"
        val claimedTier = when {
            metaMail -> UrlFeaturizer.ReputationTier.KNOWN
            fromReg.isEmpty() || openSender -> UrlFeaturizer.ReputationTier.UNKNOWN
            fromReg in UrlFeaturizer.TRUSTED_DOMAINS || fromDom in TRUSTED_EMAIL_DOMAINS -> UrlFeaturizer.ReputationTier.TRUSTED
            fromReg in UrlFeaturizer.KNOWN_DOMAINS -> UrlFeaturizer.ReputationTier.KNOWN
            else -> UrlFeaturizer.ReputationTier.UNKNOWN
        }
        // Anyone can write a famous address into the From line. Its good name counts only when the mail server confirmed it.
        val unproven = senderCheck == SenderCheck.UNCHECKED && claimedTier != UrlFeaturizer.ReputationTier.UNKNOWN
        val senderTier = if (unproven) UrlFeaturizer.ReputationTier.UNKNOWN else claimedTier
        // The part of the address one owner has: "a.go.ke" and not "go.ke". What is remembered about a sender goes by this.
        val fromSite = if (fromDom.isNotEmpty()) UrlFeaturizer.siteOf(fromDom) else ""
        val isTrusted = senderTier == UrlFeaturizer.ReputationTier.TRUSTED
        val isKnown = senderTier == UrlFeaturizer.ReputationTier.KNOWN

        // =====================================================================
        // STAGE 2: STRUCTURAL ANALYSIS (sender identity checks)
        // =====================================================================
        // Structural flags were already passed in from scanEml or built here.

        // Display name vs domain mismatch -- but skip for trusted senders
        // (LinkedIn might send from "LinkedIn <noreply@linkedin.com>")
        if (!isTrusted && fromName.isNotEmpty() && fromAddr.isNotEmpty()) {
            val nameLow = fromName.lowercase(Locale.ROOT)
            // The name must read like the company itself ("PayPal Support", "Chase Bank", "Amazon.com"), not merely
            // contain a brand-like word ("Apple Valley Church", "John at Target Field").
            val tokens = nameLow.split(Regex("[^a-z0-9]+")).filter { it.isNotBlank() }
            val brand = UrlFeaturizer.BRANDS.firstOrNull { b -> b.length >= 3 && (b in tokens || tokens.joinToString("") == b) }
            val brandLike = brand != null && tokens.all { t -> t == brand || t in BRAND_NAME_WORDS || brand.startsWith(t) || t.length <= 2 }
            val publishedName = mailBrand?.let { match ->
                val said = BrandMail.named(fromName)
                said != null && BrandMail.represents(said, match.domain)
            } == true
            if (brandLike && !publishedName && brand!! !in fromDom.replace("-", "")) {
                findings += "Display name says \"$fromName\" but address is @$fromDom" + if (openSender) " (a free email address anyone can open)" else ""
            }
            if ("@" in fromName && fromName.substringAfter('@').lowercase(Locale.ROOT) != fromDom) {
                findings += "Display name contains a different email address than the real sender"
            }
        }

        // Domain reputation checks -- only for UNKNOWN senders
        if (fromDom.isNotEmpty() && !isTrusted && !isKnown) {
            val reg = UrlFeaturizer.registeredDomain(fromDom)
            val label = reg.substringBefore('.')
            if (reg !in UrlFeaturizer.KNOWN_GOOD && government == null && mailBrand == null) {
                // One rule for links and senders: "paypa1" and "arnazon", and not every word two letters away ("canada", "well").
                val near = if (app.vigil.security.ml.BrandNames.misspelled(label)) label else app.vigil.security.ml.BrandNames.misspelledPart(label)
                if (near != null) UrlFeaturizer.BRANDS.minByOrNull { UrlFeaturizer.lev(near, it) }
                    ?.let { findings += "Sender domain $reg looks like a misspelling of $it" }
            }
            if (fromDom.substringAfterLast('.') in UrlFeaturizer.BAD_TLDS) {
                findings += "Sender domain uses a high-abuse TLD (.${fromDom.substringAfterLast('.')})"
            }
            // The brand must be a whole word of the address (paypal.secure-login.com), not letters inside another word (plumb-ing).
            // The registry suffix is not a sender-selected brand. Keep every label to its left.
            // In loc.gov.example.org the "gov" label is still part of the claimed name.
            val domWords = fromDom.removeSuffix("." + reg.substringAfter('.')).split('.', '-')
            if (reg !in UrlFeaturizer.KNOWN_GOOD && mailBrand == null && UrlFeaturizer.BRANDS.any { it.length >= 3 && it in domWords && it != label }) {
                findings += "Brand name used as a subdomain/prefix of an unrelated domain ($reg)"
            }
        }

        // Reply-to mismatch is structural evidence that applies even to trusted senders
        val rtAddr = addrOf(replyTo)
        if (rtAddr.isNotEmpty() && fromAddr.isNotEmpty() && replyLooksOff(fromReg, rtAddr.substringAfter('@').lowercase(Locale.ROOT))) {
            findings += "Replies go to a different domain (${rtAddr.substringAfter('@')}) than the sender"
        }

        // A sender domain registered days ago: real companies write from domains that are years old.
        fun young(reg: String): Int? = if (domainAge == null || reg.isBlank() || reg in UrlFeaturizer.KNOWN_GOOD || reg in FREEMAIL || reg in SHARED_SENDERS ||
            FamiliarSenders.known(ctx, if (reg == fromReg) fromSite else reg)) null else runCatching { registration(reg) }.getOrNull()?.takeIf { it in 0 until NEW_DOMAIN_DAYS }
        // Asked once here; the answer is remembered, so the check below costs nothing more.
        val age = if (domainAge == null || fromReg.isBlank() || openSender || fromReg in UrlFeaturizer.KNOWN_GOOD) null else runCatching { registration(fromReg) }.getOrNull()
        val established = age != null && age >= ESTABLISHED_DAYS && results[fromReg]?.reported != true && fromReg !in community
        val youngSender = young(fromReg)?.let { "Sender domain $fromReg was registered only ${days(it)} ago" }
        youngSender?.let { findings += it }

        // Who it says it is against who sent it. Not for a proven company or someone this mailbox normally hears from.
        val provenKnown = senderCheck == SenderCheck.VERIFIED && !openSender && (isTrusted || isKnown || fromReg in UrlFeaturizer.KNOWN_GOOD || FamiliarSenders.known(ctx, fromSite))
        val identity = EmailIdentity.check(subject, fromName, fromAddr, app.vigil.security.email.memory.MailText.plain(body.take(60_000)), mailbox, senderCheck, provenKnown,
            linkDomains = ((html?.let { written.take(MAX_LINKS).map { it.first } }.orEmpty()) + ScamAnalyzer.extractUrls(TAG.replace(body.take(60_000), " ")).take(MAX_LINKS))
                .map { UrlFeaturizer.registeredDomain(UrlFeaturizer.parse(it).host) }.filter { it.isNotBlank() }.toSet(),
            raw = body)
        // A generic department name is weak evidence. It does not make a
        // low-risk link to the authenticated sender's own site external.
        val alignedDestination = senderCheck == SenderCheck.VERIFIED && !openSender &&
            findings.isEmpty() && identity.none { it.strong }
        identity.forEach { findings += it.text }

        // The sender verdict, settled before any content is read. "Clean" = the mail server confirmed the From domain and
        // nothing about the name, the domain or the reply address looks forged. "Vouched" = clean and a sender Vigil knows:
        // a well-known company, or one that has written to this mailbox before without trouble.
        val senderClean = senderCheck == SenderCheck.VERIFIED && !openSender && findings.isEmpty()
        // (also a domain on Vigil's list of real sites, once the mail server has confirmed the email really came from it)
        val familiar = senderClean && !isTrusted && !isKnown && (fromReg in UrlFeaturizer.KNOWN_GOOD || FamiliarSenders.known(ctx, fromSite))
        val vouched = senderClean && (isTrusted || isKnown || familiar)
        val senderNote = when {
            senderCheck == SenderCheck.FORGED -> "failed. The mail server could not confirm this email came from ${fromDom.ifBlank { "the sender it names" }}"
            senderCheck == SenderCheck.VERIFIED && findings.isNotEmpty() -> "a check passed for $fromDom, but other details need review"
            senderCheck == SenderCheck.VERIFIED && openSender -> "a check passed for $fromDom, a mailbox service anyone can use"
            vouched -> "an aligned check passed for $fromDom, a sender ShieldLark knows"
            senderClean -> "an aligned check passed for $fromDom"
            unproven -> "could not confirm. Nothing here shows that this email really came from $fromDom"
            else -> ""
        }

        // Attachments
        // An archive extension alone tells us nothing about its contents.
        val archives = attachments.filter { a -> ARCHIVES.any { MailAttachments.clean(a).endsWith(it, true) } }
        val archivePassword = archives.isNotEmpty() && ARCHIVE_PASSWORD.containsMatchIn(plainOf(body))
        attachments.filter { MailAttachments.riskyName(it) || (archivePassword && it in archives) }
            .forEach { findings += "Risky attachment type: ${MailAttachments.clean(it).takeLast(256)}" }

        // =====================================================================
        // STAGE 4: LINK ANALYSIS
        // =====================================================================
        val links = LinkedHashMap<String, UrlVerdict>()
        val detours = ArrayList<String>()
        val senderSite = UrlFeaturizer.linkSite(fromDom)
        for ((href, textIn) in written) {
            if (!href.startsWith("http", true)) continue
            if (links.size >= MAX_LINKS) break
            val v = UrlAnalyzer.analyze(ctx, href)
            links[href] = v
            val shown = ScamAnalyzer.extractUrls(textIn).firstOrNull()?.let { UrlFeaturizer.parse(UrlRedirects.canonical(it)).host } ?: continue
            val opens = UrlRedirects.expand(href).addresses.first().host.orEmpty()
            when (LinkText.judge(shown, opens, href, v.safe, senderClean, vouched, senderSite)) {
                LinkText.Verdict.SAME -> Unit
                LinkText.Verdict.DETOUR -> detours += "A link shows $shown but opens $opens first"
                LinkText.Verdict.MISMATCH -> findings += "Link text shows $shown but actually goes to ${v.host.takeIf { it != shown } ?: opens}"
            }
        }
        for (u in ScamAnalyzer.mailUrls(TAG.replace(body, " "))) {
            if (links.size >= MAX_LINKS) break
            if (u !in links) links[u] = UrlAnalyzer.analyze(ctx, u)
        }
        // Weak clues: each is common in scams and also seen in honest mail, so one alone is only noted. Together, or next to
        // a request for money, a password or a code, they count as proof (see the verdict below).
        val weak = ArrayList<String>(detours.distinct().take(2))
        // A link that bounces through a big site's redirect page: check where it really lands.
        for (u in links.keys.toList()) {
            val target = EMBEDDED_URL.find(u)?.groupValues?.get(1)?.let { runCatching { java.net.URLDecoder.decode(it, "UTF-8") }.getOrNull() } ?: continue
            val host = UrlFeaturizer.parse(u).host; val tHost = UrlFeaturizer.parse(target).host
            val reg = UrlFeaturizer.registeredDomain(host); val tReg = UrlFeaturizer.registeredDomain(tHost)
            if (tReg.isBlank() || tReg == reg) continue
            if (target !in links) links[target] = UrlAnalyzer.analyze(ctx, target)
            if (reg in OPEN_REDIRECTORS && tReg !in UrlFeaturizer.KNOWN_GOOD) weak += "Link bounces through $host to $tHost, hiding where it really goes"
        }
        links.values.flatMap { it.hosts }.filter { it in UrlFeaturizer.SHORTENERS }.distinct()
            .forEach { weak += "Shortened link ($it) hides where it really goes" }
        links.entries.firstOrNull { (u, v) -> FREE_HOSTING.any { v.host == it || v.host.endsWith(".$it") } && LOGIN_WORDS.containsMatchIn(u.lowercase(Locale.ROOT)) }
            ?.let { weak += "Sign-in page kept on free hosting anyone can use (${it.value.host}), not on a company's own site" }
        youngSender?.let { weak += it }
        links.values.flatMap { it.hosts }.map { UrlFeaturizer.registeredDomain(it) }.filter { it.isNotBlank() && it != fromReg }.distinct().take(2).forEach { reg ->
            young(reg)?.let { weak += "Link goes to a site ($reg) that was registered only ${days(it)} ago" }
        }
        val nameWords = fromName.lowercase(Locale.ROOT).split(Regex("[^a-z]+")).filter { it.isNotBlank() }
        if (fromReg in FREEMAIL && nameWords.any { it in ROLE_WORDS } && findings.none { it.startsWith("Display name says") }) {
            weak += "The name says \"$fromName\" but it was sent from a free mailbox (@$fromDom), not a company address"
        }
        if (archivePassword) {
            weak += "Archive attached and a password mentioned. Encrypted contents may be unreadable."
        }
        // An empty email from a random free mailbox with an "order" in a picture or a PDF: the phone number to call is in the picture,
        // where a text check does not see it.
        if (fromReg in FREEMAIL && attachments.isNotEmpty() && ORDER_SUBJECT.containsMatchIn(subject) && plainOf(body).split(' ').count { it.length > 1 } < 25 &&
            nameWords.filter { it.length >= 3 }.let { n -> n.isNotEmpty() && n.none { it.take(4) in fromAddr.substringBefore('@').lowercase(Locale.ROOT) } }) {
            weak += "An order or invoice from a free mailbox whose address does not fit the sender's name"
            weak += "The email is empty and everything is in the attachment"
        }
        if (attachments.any { it.lowercase(Locale.ROOT).endsWith(".ics") } && !vouched) weak += "Calendar invitation from a sender ShieldLark does not know"
        plainOf("$subject. $body").let { t ->
            GENERIC_GREETING.find(t.take(400))?.let { weak += "Generic greeting (\"${it.value.trim()}\") instead of your name" }
            CHANNEL_SHIFT.find(t)?.let { weak += "Asks you to move the conversation to ${it.groupValues[1].replaceFirstChar { c -> c.uppercase() }}, away from email" }
        }
        findings += weak

        // Every link counts, whoever sent it: a sharing service passes on what a stranger typed, and a known mailbox can be taken over.
        // Only an address a confirmed sender writes about is no link it sends you to: a security report naming the scam site it
        // blocked. It stands in quotation marks, or, from a sender Vigil knows, in a report that asks for nothing ([reported]).
        val anchored = written.map { it.first }.toSet()
        val plainText = TAG.replace(body, " ")
        val mentioned: Set<String> = if (!senderClean) emptySet() else links.filter { (url, v) -> url !in anchored && v.severity >= Severity.MEDIUM &&
            (isQuoted(plainText, url) && !invites(plainText, url) || vouched && reported(plainText, url)) }.keys
        mentioned.forEach { findings += "Mentions a risky web address (${links[it]!!.displayHost}) without linking to it" }
        val doubted = links.filter { it.key !in mentioned }.values.filter { it.severity >= Severity.MEDIUM }
        // Only a list of known bad sites, or a trick in the address, outweighs a sender the mail server confirmed. Otherwise a
        // link to the sender's own site, or one odd link among many in a newsletter, is not what makes an email a scam.
        fun listed(v: UrlVerdict) = v.reasons.any { r -> LISTED.containsMatchIn(r) }
        // A raw number instead of a name, or a name made to look like another one, is no slip among many good links.
        fun trick(v: UrlVerdict) = v.severity >= Severity.MEDIUM && v.reasons.any { r -> TRICK.containsMatchIn(r) }
        val few = links.size >= 6 && doubted.size * 3 < links.size
        val own = { v: UrlVerdict -> senderSite.isNotEmpty() && v.hosts.all { UrlFeaturizer.linkSite(it) == senderSite } }
        val badLinks = when {
            youngSender != null || senderCheck != SenderCheck.VERIFIED || identity.isNotEmpty() -> doubted
            senderClean -> doubted.filter { v -> listed(v) || !own(v) && (trick(v) || !few || v.severity >= Severity.HIGH && EmailIdentity.lure(subject, plainText)) }
            // An unusual ending (.work, .shop) is no crime for a site that writes about nothing alarming.
            else -> doubted.filter { v -> listed(v) || !own(v) || EmailIdentity.lure(subject, plainText) }
        }
        (doubted - badLinks.toSet()).forEach { findings += "Has a link ShieldLark does not know (${it.displayHost})" }
        badLinks.forEach { findings += "Risky link ${it.displayHost}: ${it.reasons.first()}" }

        // =====================================================================
        // STAGE 3 + 5: CONTENT ANALYSIS + VERDICT FUSION
        // (ScamAnalyzer now handles sender-tier-aware scoring internally)
        // =====================================================================
        var plain = TAG.replace(body, " ").replace(Regex("\\s+"), " ").trim()
        for (u in mentioned) plain = plain.replace(u, "[web address]")

        // Separate structural findings from content findings for the pipeline
        val structuralFindings = findings.filter { f ->
            f.startsWith("Sender check failed") || f.startsWith("SPF") || f.startsWith("DKIM") || f.startsWith("DMARC") ||
            f.startsWith("Replies go to") ||   // (a bounce address elsewhere is how every mailing list and mailing service works)
            f.startsWith("Link text shows") || f.startsWith("Display name says") ||
            f.startsWith("Display name contains") || f.startsWith("Risky link") ||
            f.startsWith("Risky attachment") || identity.any { it.strong && it.text == f } || (f.startsWith("Sender domain") && "misspelling" in f)
        }

        // Pass sender domain and structural flags to ScamAnalyzer for tier-aware scoring
        val words = ScamAnalyzer.analyze(
            ctx = ctx,
            rawText = "$subject. $plain",
            asRead = "Subject: $subject\n$plain",
            // The same words mean more from a sender the mail server could not confirm (see docs/RELEASE-2.15.0.md for the measurements).
            wordingAt = when { senderCheck != SenderCheck.VERIFIED -> 0.60f; established -> 0.97f; else -> 0.85f },
            senderDomain = fromReg.takeIf { it.isNotBlank() && !openSender && !unproven },
            structuralFlags = structuralFindings,
            tierFloor = if (familiar) UrlFeaturizer.ReputationTier.KNOWN else null,
            senderName = fromName,
            currentMessage = "$subject\n$visibleBody".trim(),
            confirmedPlainMail = senderClean && html == null && attachments.isEmpty() &&
                links.isEmpty() && identity.isEmpty() && youngSender == null && bodyIn.length == body.length,
        )
        // What it asks to be sent, held against everything known about the sender. Not for a sender that is proven and known.
        val gaps = if (vouched || senderClean && established || isTrusted && senderCheck != SenderCheck.FORGED) Mismatch.Found(emptyList(), emptyList()) else Mismatch.look(subject, visibleBody, links.filter { it.key !in mentioned }.values.toList(), fromName, fromDom, fromReg,
            { it in FREEMAIL }, rtAddr, senderCheck, age, trail, mailbox)
        val read = app.vigil.security.ml.MessageModel.score(ctx, "Subject: $subject\n$plain")
        // Asking for something is not a sign by itself. When the mail server confirmed the sender, everything about it fits and it does
        // not read like a scam, a request stays what it is: a request.
        val quiet = senderCheck == SenderCheck.VERIFIED && gaps.gaps.isEmpty() && structuralFindings.isEmpty() && read != null && read < 0.5f && words.urls.none { it.severity >= Severity.MEDIUM }
        val calm = if (!quiet || words.proofs.none { it.id in Mismatch.REQUESTS }) words else words.proofs.filter { it.id !in Mismatch.REQUESTS && !it.id.startsWith("sign-") }.let { left ->
            if (left.any { it.strong }) words else words.copy(proofs = left, evidence = left.map { it.text }, proofIds = left.map { it.id }, overridesSender = false, score = minOf(words.score, if (left.isEmpty()) 0.3f else 0.55f), severity = minOf(words.severity, if (left.isEmpty()) Severity.LOW else Severity.MEDIUM)) }
        val assessed = Mismatch.proof(gaps, read)?.let { p ->
            calm.copy(proofs = calm.proofs + p, evidence = calm.evidence + p.text, proofIds = calm.proofIds + p.id,
                score = if (p.strong) maxOf(calm.score, 0.85f) else maxOf(calm.score, 0.5f), severity = if (p.strong) maxOf(calm.severity, Severity.HIGH) else maxOf(calm.severity, Severity.MEDIUM), confidence = if (p.strong) maxOf(calm.confidence, 0.85f) else calm.confidence)
        } ?: calm
        val business = BusinessMail.proof(subject, visibleBody, fromName,
            replyChanged = findings.any { it.startsWith("Replies go to") },
            familiar = vouched || (senderClean && established))
        val action = MailAction.check(subject, visibleBody, links.filterKeys { it !in mentioned },
            written, alignedDestination, senderSite)
        // Use current, explicit requests even when the sending domain is authentic.
        // Keep unrelated technical evidence. A single request cannot corroborate itself.
        val demand = business ?: action?.takeIf { it.strong }
        val tv = if (demand == null) assessed else {
            val unique = listOf(demand) + assessed.proofs.filterNot { it.id == demand.id }
            assessed.copy(proofs = unique, evidence = unique.map { it.text }.distinct(),
                proofIds = (assessed.proofIds + demand.id).distinct(), overridesSender = true,
                score = maxOf(assessed.score, 0.80f), severity = maxOf(assessed.severity, Severity.HIGH),
                confidence = maxOf(assessed.confidence, 0.85f))
        }
        tv.patterns.forEach { findings += it.label }

        var score = tv.score
        var confidence = tv.confidence
        var verdictStage = tv.verdictStage
        // Really sent from a domain that is years old, linking nowhere bad, and its words ask for nothing a company never
        // asks for: a newsletter or a shop with an order line, not a scam. A new or unknown domain gets no such benefit.
        val settled = senderClean && established && !vouched && structuralFindings.isEmpty() && badLinks.none { it.severity >= Severity.HIGH } &&
            tv.proofIds.none { it in EmailAlertPolicy.neverFromCompanies }

        // =====================================================================
        // FINAL VERDICT ADJUSTMENTS (email-specific)
        // =====================================================================
        when {
            // TRUSTED sender with NO structural issues: aggressively cap -- unless the content holds proof no real company produces
            // (a scammer's call-back number inside a real PayPal invoice note, a request for a code, a government demand).
            isTrusted && structuralFindings.isEmpty() && !tv.overridesSender -> {
                score = minOf(score, 0.15f) // Never above LOW for clean trusted senders
                confidence = 0.95f
                verdictStage = "trusted-sender-clean"
            }
            // TRUSTED sender WITH structural issues: suspicious, investigate
            isTrusted && structuralFindings.isNotEmpty() -> {
                // Structural evidence from a trusted domain is itself suspicious
                // (could be spoofing, compromised account, or misconfigured server)
                score = maxOf(score, if (identity.any { it.strong }) 0.8f else structuralFindings.size * 0.25f)
                confidence = 0.6f  // moderate confidence -- could be server misconfiguration
                verdictStage = "trusted-sender-structural-issue"
            }
            // KNOWN sender with no structural issues: moderate cap
            (isKnown || familiar) && structuralFindings.isEmpty() && !tv.overridesSender -> {
                score = minOf(score, 0.35f) // Cap at LOW
                confidence = 0.8f
                verdictStage = "known-sender-clean"
            }
            settled -> { score = minOf(score, 0.35f); confidence = 0.8f; verdictStage = "established-sender-clean" }
            // UNKNOWN sender: apply escalation rules
            !isTrusted && !isKnown && !familiar -> {
                if (structuralFindings.size >= 2) score = maxOf(score, 0.7f)
                if (structuralFindings.size + tv.evidence.size >= 3) score = maxOf(score, 0.7f)
                if (badLinks.any { it.severity >= Severity.HIGH }) score = maxOf(score, 0.85f)
                if (identity.any { it.strong }) score = maxOf(score, 0.8f)
                // An address in look-alike letters has no innocent reading.
                if (identity.any { it.text.startsWith("The sender's address is a misspelling") }) score = maxOf(score, 0.95f)
                if (findings.any { it.startsWith("DMARC") || it.startsWith("Link text shows") || it.startsWith("Display name says") }) {
                    score = maxOf(score, 0.8f)
                }
                // Cross-reference: unknown sender + credential/payment patterns + risky URL = very likely phishing
                if (tv.patterns.any { it.id in setOf("credential", "payment") } && badLinks.isNotEmpty()) {
                    score = maxOf(score, 0.9f)
                    confidence = 0.9f
                    verdictStage = "unknown-sender-action-plus-url"
                }
            }
        }

        // Weak clues count as proof only together, or beside a request for money, a password, a code or a risky file.
        val weakAsk = tv.patterns.any { it.id in WEAK_ASKS } || findings.any { it.startsWith("Risky attachment") }
        val weakProof = !settled && !vouched && !isTrusted && !isKnown && weak.isNotEmpty() && (weakAsk || weak.size >= 2)
        val weakStrong = (weakAsk && weak.size >= 2) || weak.size >= 3
        if (!settled && !vouched && !isTrusted && !isKnown && weak.isNotEmpty()) {
            score = maxOf(score, when { weakStrong -> 0.75f; weakProof -> 0.6f; else -> 0.3f })
        }

        // Investigate before alerting: without concrete proof (spoofed sender, failed authentication, a risky link,
        // a call-back number about a charge, a request for a code or gift cards) an email is never more than
        // "Suspicious". Real receipts and account emails use scam-like words every day.
        val combinedRisk = !settled && !vouched && !isTrusted && !isKnown && EmailAlertPolicy.combinedRisk(
            plain, weak.any { "free mailbox" in it },
            links.any { (url, result) -> url !in mentioned && result.host in UrlFeaturizer.SHORTENERS },
            youngSender != null, weak.any { it.startsWith("Generic greeting") })
        val evidence = (structuralFindings + tv.evidence + badLinks.filter { it.severity >= Severity.HIGH }
            .map { "Link goes to a dangerous site (${it.displayHost})" } + (if (weakProof || combinedRisk) weak else emptyList())).distinct()
        if (evidence.isEmpty()) { score = minOf(score, 0.55f); if (verdictStage.isEmpty() || score == 0.55f) verdictStage = "no-evidence-capped" }
        // One weak clue is never "Likely phishing": that needs strong proof in the text, a failed sender check, or a dangerous link.
        val strongProof = tv.severity >= Severity.HIGH || structuralFindings.isNotEmpty() || badLinks.any { it.severity >= Severity.HIGH } ||
            (weakProof && weakStrong)
        if (!strongProof && score >= 0.7f) { score = 0.65f; verdictStage = "weak-clue-capped" }
        // The person marked this sender (or this kind of email) "not a scam": stay quiet unless the sender check itself failed.
        val markedSafe = structuralFindings.isEmpty() && Feedback.override(from, "$subject. $plain") == 0
        // Trusted payees: a full email (connected mailbox, opened email, pasted email) with a known "From".
        if (ctx != null && from.isNotBlank())
            PaymentGuard.screen(ctx, "Email", from, "$subject\n$plain", senderIsSavedContact = false, userSaid = Feedback.override(from, "$subject. $plain"), scope = AlertDedup.mailbox(mailbox, arrived.toString()))
        if (markedSafe && tv.proofIds.isEmpty() && badLinks.none { it.severity >= Severity.HIGH }) { score = minOf(score, 0.2f); verdictStage = "marked-safe" }

        val technical = identity.any { it.strong } || structuralFindings.any { it.startsWith("Link text shows") || (it.startsWith("Sender domain") && "misspelling" in it) } ||
            badLinks.any { it.severity >= Severity.HIGH }
        // A file-sharing service can host both legitimate sign-ins and scams.
        // The reader's tone score and the fact it saw a shared link describe
        // the same request. A technical finding or a specific demand still counts.
        val sharedOnly = links.isNotEmpty() && links.values.all {
            it.safe && it.hosts.isNotEmpty() && it.hosts.all(UrlFeaturizer::sharedHost)
        } && tv.proofs.all { it.id == ScamAnalyzer.WORDING || it.id.startsWith("sign-") }
        val directRequest = !sharedOnly && tv.severity >= Severity.HIGH && tv.proofIds.any { it in EmailAlertPolicy.directProofs }
        val corroborated = tv.proofIds.any { it in EmailAlertPolicy.directProofs } &&
            structuralFindings.any { it.startsWith("DMARC") || it.startsWith("Display name says") || it.startsWith("Replies go to") }
        if (combinedRisk) score = maxOf(score, 0.75f)
        score = EmailAlertPolicy.score(score, technical, directRequest, corroborated || combinedRisk)
        if (settled) score = minOf(score, 0.35f)
        if (technical && score >= 0.7f) verdictStage = "email-technical-evidence"
        else if (score < 0.7f && evidence.isNotEmpty()) verdictStage = "email-review-only"

        // Words alone are only worth a look when they ask for what no company asks for. News, shops and lists write about the
        // FBI, prizes and blocked accounts every day; a long newsletter even more so.
        val wordsOnly = structuralFindings.isEmpty() && badLinks.none { it.severity >= Severity.HIGH } && tv.proofIds.none { it in EmailAlertPolicy.neverFromCompanies } && !combinedRisk
        val newsletter = plain.length > 3500 && NEWSLETTER.containsMatchIn(plain) && !(senderCheck != SenderCheck.VERIFIED && ScamAnalyzer.WORDING in tv.proofIds)
        // Sounding closely like a scam, with nothing to back it up, is listed to check and read by the AI. It makes no noise.
        val sounds = fromAddr.isBlank() && tv.proofs.any { it.id == ScamAnalyzer.WORDING && it.text.startsWith("Its wording closely") }
        if (wordsOnly && (score < 0.7f && (senderClean || fromAddr.isBlank() && !sounds) || newsletter)) { score = minOf(score, 0.45f); verdictStage = "words-only" }

        // Two separate signs, or one that settles it alone: a listed site, an address in look-alike letters, a forged sender.
        val settles = badLinks.any { listed(it) || it.severity >= Severity.CRITICAL } || senderCheck == SenderCheck.FORGED ||
            findings.any { it.startsWith("The sender's address is a misspelling") || it.startsWith("Link text shows") || (it.startsWith("Sender domain") && "misspelling" in it) }
        val separate = listOf(structuralFindings.any { !it.startsWith("Risky link") && !it.startsWith("Risky attachment") }, badLinks.isNotEmpty(), structuralFindings.any { it.startsWith("Risky attachment") }).count { it } + minOf(weak.size, 2) +
            tv.proofs.filter { it.id !in setOf("link", "riskylink", "secret") }.distinctBy { it.id }.sumOf { (if (it.strong && !ScamAnalyzer.vague(it, plain.length > 900)) 2 else 1).toInt() }
        if (score >= 0.7f && !settles && separate < 2) { score = 0.65f; verdictStage = "one-sign" }

        // Tone is one sign, however many words it has. It counts together with something about the sender that does not fit.
        val ownRisk = senderCheck == SenderCheck.VERIFIED && !openSender && doubted.isNotEmpty() && doubted.all { own(it) && !listed(it) }
        if (Mismatch.toneOnly(tv.proofs, ownRisk) && (doubted.isEmpty() || ownRisk) && identity.none { it.strong } && structuralFindings.all { ownRisk && it.startsWith("Risky link") } && senderCheck != SenderCheck.FORGED) {
            val off = gaps.gaps.size + weak.count { !it.startsWith("Generic greeting") }
            val loud = (read ?: 0f) >= 0.93f && tv.proofs.count { it.id.startsWith("sign-") } >= 2
            val most = when {
                fromAddr.isBlank() -> if (off >= 2 && loud) 1f else if (off >= 1 && loud) 0.6f else 0.45f
                senderCheck == SenderCheck.VERIFIED -> if (off >= 2 || off == 1 && loud) 1f else if (off == 1) 0.6f else 0.45f
                // An address nobody confirmed is itself something that does not fit.
                else -> if (off >= 1 || loud) 1f else 0.6f
            }
            if (score > most) { score = most; verdictStage = TONE }
        }

        if (senderCheck == SenderCheck.FORGED && score < 0.5f) {
            score = 0.55f
            verdictStage = "email-review-only"
        }
        val extended = LongMail.request(visibleBody)
        val request = SenderVerification.sensitive(subject, visibleBody).ifEmpty {
            business?.text ?: extended?.reason ?: action?.takeIf { it.strong || !markedSafe }?.text.orEmpty()
        }
        // A missing sender in a preview cannot establish that its ordinary external
        // reference is a mismatch. Still consult the original mail when available.
        if (verdictStage == TONE && score < 0.7f && request.isEmpty() && fromAddr.isBlank() &&
            senderCheck == SenderCheck.UNCHECKED && gaps.gaps.size == 1 && gaps.asks.isEmpty() &&
            structuralFindings.isEmpty() && identity.isEmpty() && weak.isEmpty() && !combinedRisk &&
            attachments.isEmpty() && !tv.unread && tv.proofs.all { it.id == ScamAnalyzer.WORDING || it.id.startsWith("sign-") } &&
            MailIntent.referenceOnly("$subject\n$visibleBody", links.values) && !InjectionScreen.hit("$subject\n$body")) {
            score = minOf(score, 0.45f)
            verdictStage = REFERENCE
        }
        // A supplied destination tied to a sensitive action warrants a quiet review
        // even when the sender's address was not included in a preview.
        if (app.vigil.security.ml.DirectedRequest.ACCESS in tv.proofIds && score < 0.5f &&
            !markedSafe && !vouched && !settled && !senderClean) {
            score = 0.55f
            verdictStage = "email-review-only"
        }
        if (request.isNotEmpty()) {
            findings += request
            if (score < 0.5f) {
                score = 0.55f
                verdictStage = "email-review-only"
            }
        }
        val registration = senderClean && fromReg.isNotBlank() && request.isEmpty() &&
            structuralFindings.isEmpty() && badLinks.isEmpty() && attachments.isEmpty() &&
            !combinedRisk && !weakProof && !settles && youngSender == null &&
            (gaps.gaps.isEmpty() || score < 0.25f && links.isEmpty() && gaps.gaps.all { it.startsWith("Nothing in it says who") }) &&
            identity.isEmpty() && links.values.all { it.safe && it.hosts.isNotEmpty() && own(it) } &&
            tv.proofs.all { !it.strong && (it.id == ScamAnalyzer.WORDING || it.id.startsWith("sign-")) } &&
            RegistrationAdvice.matches("$subject. $plain") && !InjectionScreen.hit("$from\n$subject\n$body")
        val promotion = !registration && request.isEmpty() && tv.verdictStage == app.vigil.security.ml.PromotionContext.STAGE &&
            evidence.isEmpty() && badLinks.isEmpty() && attachments.isEmpty() && extraFindings.isEmpty() &&
            identity.isEmpty() && gaps.gaps.isEmpty() && !combinedRisk && !settles && !weakProof &&
            senderCheck != SenderCheck.FORGED && youngSender == null && links.values.all { it.safe } &&
            !InjectionScreen.hit("$from\n$subject\n$body")
        if (registration) {
            score = minOf(score, 0.24f)
            verdictStage = RegistrationAdvice.STAGE
        } else if (promotion) {
            verdictStage = app.vigil.security.ml.PromotionContext.STAGE
            score = minOf(score, 0.24f)
        } else if (verdictStage == app.vigil.security.ml.PromotionContext.STAGE) verdictStage = "email-review"
        // Paired pressure signals warrant local review even with optional AI turned off.
        // They cannot make a phishing alert or override a routine message or user feedback.
        val pressure = if (!markedSafe && !promotion && !registration && !vouched && !settled)
            app.vigil.security.ai.VigilAutoReview.mailReview(visibleBody) else emptyList()
        if (pressure.isNotEmpty() && score < 0.5f) {
            score = 0.5f
            verdictStage = "email-review-only"
        }
        if (score >= 0.7f && !senderClean && senderCheck != SenderCheck.FORGED &&
            identity.isEmpty() && attachments.isEmpty() && extraFindings.isEmpty() && youngSender == null &&
            structuralFindings.all { it.startsWith("Risky link") } && weak.isEmpty() && !tv.unread &&
            !combinedRisk && !weakProof && !corroborated && request.isEmpty() && pressure.isEmpty() &&
            !InjectionScreen.hit("$subject\n$body") &&
            EmailAlertPolicy.routineReference("$subject\n$visibleBody", links.values, tv.proofs)) {
            score = 0.65f
            verdictStage = "email-review-only"
        }
        val sev = when {
            score >= 0.9f -> Severity.CRITICAL
            score >= 0.7f -> Severity.HIGH
            score >= 0.5f -> Severity.MEDIUM
            score >= 0.25f -> Severity.LOW
            else -> Severity.INFO
        }

        val look = !registration && words.lookTwice && !vouched && !settled
        // Style never feeds scoring, sender reputation or the decision to warn.
        val discussion = sev == Severity.INFO && !look && !words.unread && !unproven && !markedSafe &&
            !registration && !promotion && senderCheck != SenderCheck.FORGED && request.isEmpty() &&
            !directRequest && !combinedRisk && pressure.isEmpty() && evidence.isEmpty() && findings.isEmpty() &&
            identity.isEmpty() && gaps.gaps.isEmpty() && links.isEmpty() && attachments.isEmpty() &&
            extraFindings.isEmpty() && html == null && bodyIn.length == body.length &&
            app.vigil.security.ml.MailContextModel.discussionStyle(ctx, "$subject\n$visibleBody") &&
            !InjectionScreen.hit("$from\n$subject\n$body")
        if (discussion) verdictStage = "routine-discussion"
        // Report the failed check precisely. Preserve every risk score and independent danger signal.
        val authenticationOnly = senderCheck == SenderCheck.FORGED && !technical && !directRequest &&
            !combinedRisk && !corroborated && request.isEmpty() && badLinks.isEmpty() &&
            tv.proofs.none { it.strong } && structuralFindings.all { f ->
                f.startsWith("Sender check failed") || f.startsWith("SPF") || f.startsWith("DKIM") || f.startsWith("DMARC")
            }
        // Select the most actionable observation. Never infer a confirmed scam from a risk score.
        val basis = when {
            authenticationOnly -> WarningBasis.AUTH
            badLinks.isNotEmpty() -> app.vigil.security.proof.Proofs.linkBasis(badLinks)
            findings.any { it.startsWith("Risky attachment type:") || it.startsWith("Locked archive with") } -> WarningBasis.FILE
            request.isNotBlank() || directRequest -> WarningBasis.REQUEST
            senderCheck == SenderCheck.FORGED -> WarningBasis.AUTH
            else -> WarningBasis.MAIL
        }
        val summary = if (authenticationOnly) "Sender verification failed. Do not click or reply until you verify independently."
            else if (registration) RegistrationAdvice.ACTION else if (promotion) app.vigil.security.ml.PromotionContext.SUMMARY else when (sev) {
            Severity.CRITICAL, Severity.HIGH -> basis.label
            Severity.MEDIUM -> when {
                senderCheck == SenderCheck.FORGED -> "Sender verification failed. Verify separately."
                request.isNotEmpty() -> "Verify this request independently."
                else -> GENERAL_REVIEW
            }
            Severity.LOW, Severity.INFO -> when {
                // How it reads is no proof. It is no reason to call the email fine either.
                look -> LOOK_TWICE
                words.unread -> UNREAD
                unproven -> UNPROVEN
                discussion -> "Reads like a routine discussion."
                sev == Severity.LOW -> "Minor red flags"
                else -> "No phishing indicators"
            }
        }

        val previous = if (ctx != null && !openSender && fromSite.isNotBlank()) FamiliarSenders.known(ctx,fromSite) else null
        // A confirmed sender whose email raised nothing becomes familiar over time (see FamiliarSenders).
        if (senderClean && attachments.isEmpty() && sev < Severity.MEDIUM) FamiliarSenders.note(ctx, fromSite)

        // Text aimed at an AI checker, looked for in everything the sender wrote (name, subject, body). It does not change
        // the rating: it decides whether an AI opinion about this email is worth anything (see confirm and aiLook).
        val aiTargeting = InjectionScreen.scan("$from\n$subject\n$body")

        // No optional model or network is needed. Keep these explanations out of the risk score.
        val tactics = if (sev >= Severity.MEDIUM && request.isNotEmpty())
            (app.vigil.security.ai.VigilAutoReview.paymentSigns(visibleBody) + pressure).distinct() else pressure
        return EmailReport(
            subject, from, replyTo, sev, score,
            findings.distinct(), links.values.toList(), attachments,
            plain.take(400), summary,
            confidence, senderTier.name, verdictStage, (evidence + listOf(request).filter(String::isNotEmpty) + tactics).distinct(), senderCheck.name,
            if (senderClean && !vouched && established) "$senderNote, a domain registered ${age!! / 365} years ago" else senderNote,
            aiTargeting, vouched && structuralFindings.isEmpty() && request.isEmpty() && sev < Severity.MEDIUM, age,
            MailSource("$subject.\n$plain".take(20_000),
                if (action != null && !action.strong && action.text == request) tv.proofs + action else tv.proofs,
                structuralFindings.toSet() + badLinks.filter { it.severity >= Severity.HIGH }.map { "Link goes to a dangerous site (${it.displayHost})" },
                identity.any { it.strong }, fromReg.takeIf { it.isNotBlank() && !openSender }, senderTier != UrlFeaturizer.ReputationTier.UNKNOWN || familiar, mailbox,
                written = visibleBody.trim().take(40_000), requestPassage = extended?.passage.orEmpty(), trail = trail, gaps = gaps.gaps, familiar = previous, buttons = written.take(MAX_LINKS)),
            request = request, basis = basis, intent = tv.intent,
            government = government, domainLookups = results.mapValues { it.value.days },
            domainReports = reports.toList(), community = community, publicContext = publicContext, comparison = comparison,
            riskySites = badLinks.map { it.host }, lookTwice = look && !promotion && sev < Severity.MEDIUM,
            mailFormat = app.vigil.security.email.memory.EverydayMail.format(subject, visibleBody,
                app.vigil.security.ml.CampaignFormat.describe(ctx, subject, visibleBody)),
        ).let { SenderContext.applyReports(it, senderReports) }
    }

    /** True when [url] sits inside quotation marks in [text]: the email is repeating someone else's words. */
    internal fun isQuoted(text: String, url: String): Boolean {
        var i = text.indexOf(url)
        while (i >= 0) {
            val before = text.substring(maxOf(0, i - 300), i); val after = text.substring(i + url.length, minOf(text.length, i + url.length + 300))
            val open = before.indexOfLast { it in "\"\u201C\u2018" }.let { o -> if (o >= 0) o else Regex("(^|[\\s(:])'").findAll(before).lastOrNull()?.range?.last ?: -1 }
            if (open >= 0 && before.substring(open + 1).none { it in "\"\u201D" } && Regex("[\"\u201D\u2019]|'(?![a-z])").containsMatchIn(after)) return true
            i = text.indexOf(url, i + 1)
        }
        return false
    }

    private const val LOOK_TWICE = "Look twice: it reads very much like known scams, but ShieldLark could not prove it. Check with the sender another way"
    private const val UNREAD = "This email is too long for ShieldLark to read all of it. No warning signs in the parts it read"
    private const val UNPROVEN = "No warning signs, but ShieldLark could not confirm who sent it"

    /** The words around [url]: its own line, up to the ends of the sentences before and after. */
    private fun around(text: String, url: String): String {
        val i = text.indexOf(url); if (i < 0) return ""
        val before = text.substring(maxOf(0, i - 200), i); val after = text.substring(i + url.length, minOf(text.length, i + url.length + 120))
        return before.substring(before.lastIndexOfAny(charArrayOf('\n', '.', '!', '?')) + 1) + " " + after.split(Regex("[\\n!?]|\\.\\s"), 2)[0]
    }
    private val INVITES = Regex("(?i)\\b(?:click|tap|open|visit|go to|follow|sign ?in|log ?in|verify|confirm|keep|restore|unlock|pay|update|review|download|here|access|claim|respond|complete|renew|view|see)\\b")
    private val REPORTS = Regex("(?i)\\b(?:blocked|quarantined|detected|flagged|malicious|phishing|indicators?|iocs?|attack(?:er)?s?|requested|scam (?:site|url|link)|threat|spoof\\w*)\\b")
    /** Asks the reader to go there. */
    private fun invites(text: String, url: String) = INVITES.containsMatchIn(around(text, url).let { a -> Regex("['\"\u2018\u201C][^'\"\u2019\u201D]{0,200}['\"\u2019\u201D]?").replace(a, " ") })
    /** Written as a report: it says what was found and does not ask to open anything near the address. */
    private fun reported(text: String, url: String) = REPORTS.containsMatchIn(around(text, url)) && !INVITES.containsMatchIn(around(text, url))
    private val TRICK = Regex("(?i)raw IP address|alphabets|foreign letters|look-alike characters|swaps letters for digits|address begins like|spelled differently|after the @|tell which site")

    /** Anyone can open a mailbox here, so the address alone never vouches for a sender. */
    /**
     * Replies going somewhere other than the sender is normal: agencies and companies send through mailing services
     * (GovDelivery, Mailchimp, a ticketing system) and ask you to reply to their own address. It only counts as a sign
     * of a scam when the replies are steered to a place the sender has no reason to use: a personal free-mail address
     * (from a sender that isn't one), or a domain with a known-bad ending. A government or well-known domain never counts.
     */
    internal fun replyLooksOff(fromReg: String, replyDom: String): Boolean {
        val replyReg = UrlFeaturizer.registeredDomain(replyDom)
        if (replyReg.isBlank() || replyReg == fromReg) return false                 // same organization (any subdomain)
        if (app.vigil.security.ml.ScamReasoner.isGovHost(replyDom)) return false   // mass.gov, irs.gov, gov.uk...
        if (replyReg in FREEMAIL) return fromReg !in FREEMAIL
        if (UrlFeaturizer.reputationTier(replyReg) != UrlFeaturizer.ReputationTier.UNKNOWN || replyDom in TRUSTED_EMAIL_DOMAINS) return false
        return replyDom.substringAfterLast('.') in UrlFeaturizer.BAD_TLDS
    }

    internal fun publicMailbox(domain: String): Boolean {
        val reg = UrlFeaturizer.registeredDomain(domain)
        return reg in FREEMAIL || reg in SHARED_SENDERS || UrlFeaturizer.sharedHost(domain)
    }

    private val FREEMAIL = setOf("gmail.com", "googlemail.com", "yahoo.com", "ymail.com", "rocketmail.com", "outlook.com", "hotmail.com",
        "live.com", "msn.com", "icloud.com", "me.com", "mac.com", "aol.com", "proton.me", "protonmail.com", "pm.me", "gmx.com", "gmx.net",
        "gmx.de", "mail.com", "yandex.com", "yandex.ru", "zoho.com", "tutanota.com", "tuta.io", "mail.ru", "qq.com", "163.com", "126.com",
        "web.de", "hey.com", "fastmail.com")
    /** Bulk-mail and help-desk services anyone can sign up for: mail sent through them is judged by what it says and links to. */
    private val SHARED_SENDERS = setOf("amazonses.com", "sendgrid.net", "mandrillapp.com", "mailgun.org", "postmarkapp.com", "mailchimp.com",
        "mcsv.net", "constantcontact.com", "hubspotemail.net", "sparkpostmail.com", "mailjet.com", "sendinblue.com", "brevo.com",
        "zendesk.com", "intercom-mail.com", "freshdesk.com")
    /** Words a fake sender name puts next to the brand ("PayPal Security Team", "Chase Bank Alerts"). */
    private val NEWSLETTER = Regex("(?i)\\b(?:unsubscribe|newsletter|mailing list|email preferences|manage (?:your )?(?:subscription|preferences))\\b")
    /** How the link check words a hit on a list of real scam sites, as against a guess from how the address looks. */
    private val LISTED = Regex("(?i)phishing list|blocked by your|threat (?:list|intel|feed)|vigil.s list|indicator")
    private const val NEW_DOMAIN_DAYS = 30
    internal const val ESTABLISHED_DAYS = 730
    private fun days(n: Int) = if (n <= 1) "a day" else "$n days"
    private fun plainOf(body: String) = TAG.replace(body, " ").replace(Regex("\\s+"), " ")
    private val EMBEDDED_URL = Regex("[?&][A-Za-z_]{1,12}=(https?(?:://|%3A%2F%2F)[^&#\\s]+)", RegexOption.IGNORE_CASE)
    private val OPEN_REDIRECTORS = setOf("google.com", "youtube.com", "facebook.com", "linkedin.com", "bing.com", "vk.com")
    private val FREE_HOSTING = listOf("storage.googleapis.com", "firebasestorage.googleapis.com", "web.app", "firebaseapp.com", "blob.core.windows.net",
        "web.core.windows.net", "s3.amazonaws.com", "pages.dev", "workers.dev", "r2.dev", "github.io", "netlify.app", "vercel.app", "glitch.me",
        "herokuapp.com", "weebly.com", "wixsite.com", "webflow.io", "000webhostapp.com", "sites.google.com", "ipfs.io", "replit.app", "repl.co")
    private val LOGIN_WORDS = Regex("log-?in|sign-?in|verify|password|passwd|auth|secure|account|webmail|wallet|office365|outlook")
    private val ROLE_WORDS = setOf("billing", "support", "security", "helpdesk", "admin", "administrator", "hr", "payroll", "accounts", "accounting",
        "ceo", "cfo", "director", "department", "dept", "office", "service", "customer", "compliance", "legal", "fraud", "verification", "official",
        "invoice", "invoices", "finance", "treasury", "procurement", "recruitment", "recruiter", "desk")
    private val ORDER_SUBJECT = Regex("(?i)\\b(?:order|invoice|receipt|payment|purchase|renewal|subscription|transaction)\\b")
    private val ARCHIVES = listOf(".zip", ".rar", ".7z")
    private val ARCHIVE_PASSWORD = Regex("\\b(password|passcode|pwd)\\b\\s*(is|:|=|to open)", RegexOption.IGNORE_CASE)
    private val GENERIC_GREETING = Regex("\\bdear\\s+(valued\\s+|esteemed\\s+|loyal\\s+)?(customer|client|user|member|account\\s+holder|beneficiary|subscriber|email\\s+user|sir(\\s*/\\s*|\\s+or\\s+)madam)\\b", RegexOption.IGNORE_CASE)
    private val CHANNEL_SHIFT = Regex("\\b(?:message|contact|reach|add|text|chat|continue|talk|write|move|dm)\\b[^.!?\\n]{0,50}?\\b(whatsapp|telegram|wechat|google chat|hangouts|signal app|imo|viber)\\b", RegexOption.IGNORE_CASE)
    private val WEAK_ASKS = setOf("credential", "payment", "verify", "remote", "secrecy", "mobilemoney")

    private val BRAND_NAME_WORDS = setOf("support", "service", "services", "security", "team", "billing", "customer", "customers", "care",
        "account", "accounts", "alert", "alerts", "notice", "notification", "notifications", "help", "helpdesk", "center", "centre",
        "department", "dept", "official", "bank", "inc", "llc", "online", "noreply", "reply", "mail", "info", "admin", "verification",
        "fraud", "prevention", "protection", "payments", "payment", "refund", "refunds", "rewards", "prime", "pay", "store", "com", "usa")

    /** Domains whose emails should not be flagged on keyword patterns alone.
     *  This supplements the TRUSTED_DOMAINS list in UrlFeaturizer with email-specific domains
     *  (e.g. facebookmail.com is used for FB notifications but isn't a browseable website). */
    private val TRUSTED_EMAIL_DOMAINS = setOf(
        // Email-specific sending domains (not in the main TRUSTED_DOMAINS list)
        "facebookmail.com", "linkedin.com", "twitter.com", "x.com", "instagram.com",
        "accounts.google.com", "google.com", "youtube.com", "apple.com",
        "microsoft.com", "office365.com",
        "amazon.com", "ebay.com", "paypal.com", "stripe.com", "square.com",
        "github.com", "gitlab.com", "bitbucket.org", "atlassian.com", "jira.com",
        "slack.com", "zoom.us", "dropbox.com", "notion.so", "figma.com", "canva.com",
        "spotify.com", "netflix.com", "uber.com", "lyft.com", "airbnb.com", "booking.com",
        "chase.com", "bankofamerica.com", "wellsfargo.com", "citi.com", "capitalone.com",
        "americanexpress.com", "discover.com", "usaa.com",
        "fedex.com", "ups.com", "usps.com", "dhl.com",
        "indeed.com", "glassdoor.com", "monster.com", "ziprecruiter.com",
        "reddit.com", "pinterest.com", "tiktok.com", "snapchat.com", "discord.com",
        "twitch.tv", "steam.com", "steampowered.com", "epicgames.com",
        "doordash.com", "grubhub.com", "instacart.com", "shipt.com",
        "hubspot.com", "salesforce.com",
        "notify.twitter.com", "em.linkedin.com", "e.linkedin.com",
        "mail.instagram.com", "noreply-payments@google.com",
        // Additional banking / fintech notification domains
        "email.chase.com", "e.capitalone.com", "alerts.bankofamerica.com",
        "citi.com", "schwab.com", "fidelity.com", "vanguard.com",
        "sofi.com", "ally.com", "marcus.com", "monzo.com", "revolut.com",
    )

    // ---- RFC 822 helpers ----
    private fun splitHeaders(raw: String): Pair<Map<String, String>, String> {
        val norm = raw.replace("\r\n", "\n")
        val idx = norm.indexOf("\n\n")
        val head = if (idx < 0) norm else norm.substring(0, idx)
        val body = if (idx < 0) "" else norm.substring(idx + 2)
        val map = LinkedHashMap<String, String>()
        var key = ""; val sb = StringBuilder()
        fun flush() { if (key.isNotEmpty()) map[key] = (map[key]?.plus("\n") ?: "") + sb.toString().trim(); sb.clear() }
        for (line in head.lines()) {
            if (line.startsWith(" ") || line.startsWith("\t")) { sb.append(' ').append(line.trim()); continue }
            flush(); val c = line.indexOf(':'); if (c <= 0) { key = ""; continue }
            key = line.substring(0, c).trim().lowercase(Locale.ROOT); sb.append(line.substring(c + 1).trim())
        }
        flush()
        return map to body
    }

    private val ENCODED_WORD = Regex("=\\?([^?]+)\\?([BbQq])\\?([^?]*)\\?=")
    fun decodeHeader(h: String): String = ENCODED_WORD.replace(h) { m ->
        val cs = runCatching { charset(m.groupValues[1]) }.getOrDefault(Charsets.UTF_8)
        if (m.groupValues[2].equals("B", true)) runCatching { String(Base64.decode(m.groupValues[3], Base64.DEFAULT), cs) }.getOrDefault(m.value)
        else String(qp(m.groupValues[3].replace('_', ' ')), cs)
    }.trim()

    private fun qp(s: String): ByteArray {
        val out = java.io.ByteArrayOutputStream(); var i = 0
        while (i < s.length) {
            val c = s[i]
            if (c == '=' && i + 2 < s.length + 1) {
                if (i + 1 < s.length && s[i + 1] == '\n') { i += 2; continue }
                val hex = s.substring(i + 1, minOf(i + 3, s.length)); val v = hex.toIntOrNull(16)
                if (v != null && hex.length == 2) { out.write(v); i += 3; continue }
            }
            out.write(c.code and 0xFF); i++
        }
        return out.toByteArray()
    }

    private fun decodeBody(enc: String, body: String, charsetName: String): String {
        val cs = runCatching { charset(charsetName) }.getOrDefault(Charsets.UTF_8)
        return when (enc.lowercase(Locale.ROOT).trim()) {
            "base64" -> runCatching { String(Base64.decode(body.filter { !it.isWhitespace() }, Base64.DEFAULT), cs) }.getOrDefault(body)
            "quoted-printable" -> String(qp(body), cs)
            else -> body
        }
    }

    private fun param(ctype: String, name: String): String? = Regex("$name\\s*=\\s*\"?([^\";]+)\"?", RegexOption.IGNORE_CASE).find(ctype)?.groupValues?.get(1)?.trim()

    private data class Parts(val text: String?, val html: String?, val attachments: List<String>)

    private fun extractParts(ctype: String, cte: String, body: String, files: MailAttachments,
                             disposition: String, depth: Int = 0): Parts {
        if (depth > 12) {
            files.partial = true
            return Parts(null, null, emptyList())
        }
        val lower = ctype.substringBefore(';').trim().lowercase(Locale.ROOT)
        val name = MailAttachments.filename(disposition, ctype)
        val attached = disposition.startsWith("attachment", true) || name != null
        if (!lower.startsWith("multipart/") && !lower.endsWith("pkcs7-signature") && lower != "application/pgp-signature") {
            val image = lower.startsWith("image/")
            val document = attached || !image && !lower.startsWith("text/")
            if (image || document) {
                val label = name ?: files.nextName(lower)
                files.read(lower, cte, body, label)
                // A named inline HTML/text part may also contain the visible message.
                if (image || !lower.startsWith("text/") || disposition.startsWith("attachment", true))
                    return Parts(null, null, listOf(label))
            }
        }
        if (lower.startsWith("multipart/")) {
            val boundary = param(ctype, "boundary")?.takeIf { it.length in 1..70 }
            if (boundary == null) {
                files.partial = true
                return Parts(body, null, emptyList())
            }
            var text: String? = null
            var html: String? = null
            val atts = ArrayList<String>()
            // Iterate MIME delimiter lines. A boundary prefix in ordinary body
            // text is not a part. Stop before allocating an unbounded list.
            val delimiter = Regex("(?m)^--${Regex.escape(boundary)}(--)?[\\t ]*(?:\\n|$)")
            var start = -1
            var closed = false
            fun readPart(end: Int): Boolean {
                if (!files.permitPart()) return false
                val (h, b) = splitHeaders(body.substring(start, end).removeSuffix("\n"))
                val part = extractParts(h["content-type"] ?: "text/plain", h["content-transfer-encoding"].orEmpty(),
                    b, files, h["content-disposition"].orEmpty(), depth + 1)
                text = text ?: part.text
                html = html ?: part.html
                atts += part.attachments
                return true
            }
            for (match in delimiter.findAll(body)) {
                if (start >= 0 && !readPart(match.range.first)) return Parts(text, html, atts)
                if (match.groups[1] != null) { closed = true; break }
                start = match.range.last + 1
            }
            if (!closed || start < 0) {
                files.partial = true
                if (!closed && start >= 0) readPart(body.length)
            }
            return Parts(text, html, atts)
        }
        if (!lower.startsWith("text/")) return Parts(null, null, emptyList())
        val decoded = decodeBody(cte, body, param(ctype, "charset") ?: "utf-8")
        return if (lower == "text/html") Parts(null, decoded, listOfNotNull(name)) else Parts(decoded, null, listOfNotNull(name))
    }

    fun addrOf(h: String): String = ADDR.find(h)?.groupValues?.get(1)?.trim() ?: h.trim().takeIf { "@" in it } ?: ""
    fun nameOf(h: String): String = if (ADDR.containsMatchIn(h)) h.substringBefore('<').trim().trim('"') else ""
}

/**
 * Senders this mailbox knows: a domain becomes familiar after the mail server has confirmed it on at least three emails that
 * raised nothing, spread over a week or more. Familiar senders are treated like well-known companies: wording alone cannot
 * raise an alarm, only proof no real sender produces. Kept on the phone only.
 */
internal object FamiliarSenders {
    /** Tests set this instead of using the phone's storage. */
    @Volatile var forTest: Set<String>? = null
    private const val WEEK = 7 * 24 * 3_600_000L
    /** Lets checks without a context, which change nothing, still know who is familiar. */
    @Volatile var app: Context? = null

    /**
     * Learns from the person's own mailbox who writes to them: a domain with at least 3 emails over 30 days or more and
     * nothing risky in them, or one they have written to themselves. It only ever counts together with the mail server's
     * proof that an email really came from that domain. [mails]: (registered domain, time, written by the person, risky).
     */
    fun learned(mails: List<Learned>): Map<String, Pair<Long, Int>> = mails.groupBy { it.domain }.filterKeys { it.isNotBlank() }.mapNotNull { (d, l) ->
        val got = l.filter { !it.mine }
        val first = l.minOf { it.at }
        if (got.any { it.risky }) null
        else if (l.any { it.mine } || (got.size >= 3 && got.maxOf { it.at } - got.minOf { it.at } >= 30L * 24 * 3_600_000)) d to (first to maxOf(3, got.size)) else null
    }.toMap()
    class Learned(val domain: String, val at: Long, val mine: Boolean, val risky: Boolean)

    fun learn(ctx: Context, mails: List<Learned>) {
        app = ctx.applicationContext
        runCatching {
            val e = sp(ctx).edit()
            learned(mails).entries.sortedByDescending { it.value.second }.take(1500).forEach { (d, v) -> e.putString(d, "${v.first},${v.second.coerceAtMost(999)}") }
            e.apply()
        }
    }

    private fun sp(ctx: Context) = ctx.getSharedPreferences("familiar_senders", Context.MODE_PRIVATE)

    fun known(ctx: Context?, reg: String): Boolean {
        forTest?.let { return reg in it }
        val c = ctx ?: app ?: return false
        if (reg.isBlank()) return false
        val v = runCatching { sp(c).getString(reg, null) }.getOrNull()?.split(',') ?: return false
        val first = v.getOrNull(0)?.toLongOrNull() ?: return false
        return (v.getOrNull(1)?.toIntOrNull() ?: 0) >= 3 && System.currentTimeMillis() - first >= WEEK
    }

    fun note(ctx: Context?, reg: String) {
        if (ctx == null || reg.isBlank() || forTest != null) return
        runCatching {
            val p = sp(ctx); val v = p.getString(reg, null)?.split(',')
            if (v == null && p.all.size >= 2000) return
            val first = v?.getOrNull(0)?.toLongOrNull() ?: System.currentTimeMillis()
            p.edit().putString(reg, "$first,${((v?.getOrNull(1)?.toIntOrNull() ?: 0) + 1).coerceAtMost(999)}").apply()
        }
    }
}
