package app.vigil.security.ai

import app.vigil.security.i18n.shownDetail
import android.content.Context
import android.net.Uri
import app.vigil.security.behavioral.BehavioralEngine
import app.vigil.security.core.*
import app.vigil.security.core.FeatureHealth.State
import app.vigil.security.deepfakeshield.AiImageDetector
import app.vigil.security.deepfakeshield.AudioSpoofModel
import app.vigil.security.deepfakeshield.ImpersonationReview
import app.vigil.security.deepfakeshield.DeepfakeVideoAnalyzer
import app.vigil.security.driving.DriveMonitorService
import app.vigil.security.email.EmailScanner
import app.vigil.security.evidence.EvidenceRepository
import app.vigil.security.files.FileScanner
import app.vigil.security.incident.IncidentCorrelationEngine
import app.vigil.security.knowledge.FactsAnswer
import app.vigil.security.knowledge.PhoneFacts
import app.vigil.security.license.Licensing
import app.vigil.security.license.Licensing.Feature
import app.vigil.security.ml.ScamAnalyzer
import app.vigil.security.ml.UrlAnalyzer
import app.vigil.security.payment.PaymentGuard
import app.vigil.security.privacy.PermissionAuditor
import app.vigil.security.radar.BluetoothTracker
import app.vigil.security.radar.NetworkThreatDetector
import app.vigil.security.receipt.ReceiptVerifier
import app.vigil.security.scamintel.ScamIntelligence
import app.vigil.security.vpnguard.DnsBlocker
import kotlinx.coroutines.*
import java.text.DateFormat
import java.util.Date

/**
 * Generated text never supplies destinations, evidence or executable actions.
 * [card] is set when the answer is a knowledge card; [text] always holds the same content as plain text.
 */
internal data class Answer(
    val source: String, val text: String, val route: String? = null,
    val saveable: Boolean = false, val at: Long = System.currentTimeMillis(),
    val blockHost: String? = null, val undo: Boolean = false,
    val card: app.vigil.security.knowledge.AnswerCard? = null,
    /** Checked guides the model's answer is based on, by title. */
    val basedOn: List<String> = emptyList(),
    /** One line under the answer about how far to trust it. */
    val note: String = "",
    /** Text from someone else was part of this turn, so no tool may run in the turns after it either. */
    val quoted: Boolean = false,
    /** The person pressed Stop. */
    val stopped: Boolean = false,
    /** Opens another app or screen. Shown as a button with its app, recipient and text; [runNow] only when [app.vigil.security.ai.phone.ActionGate] allows. */
    val action: app.vigil.security.ai.phone.PhoneAction? = null,
    val runNow: Boolean = false,
    /** [text] is already in the person's language and may hold their own content: it is shown exactly, never translated. */
    val verbatim: Boolean = false,
    /** What may be said aloud instead of [text]. Never holds anything from an email or a message. */
    val spoken: String? = null,
    /** What Vigil did and thought first. Shown folded under the answer, never spoken or saved. */
    val thinking: Thinking = Thinking(),
    val guideProgress: ConversationReply.Guide? = null,
    val topic: FollowThrough.Topic? = null,
    val caseTurn: CaseDialogue.Turn? = null,
    val forecast: Forecast.Ask? = null,
    val guideKey: String? = null,
    val messageFocus: MessageReview.Focus? = null,
    val warning: WarningDialogue.Reason? = null,
    val askedExposure: Boolean = false,
    val lesson: LearningDialogue.Ask? = null,
    val mailView: app.vigil.security.email.memory.MailPresentation? = null,
    val senderChecks: List<app.vigil.security.proof.Row> = emptyList(),
)

internal enum class Attachment(val label: String, val mime: String, val feature: Feature) {
    FILE("Scan a file", "*/*", Feature.FILE_SCAN),
    IMAGE("Analyze a photo", "image/*", Feature.DEEPFAKE_MEDIA),
    AUDIO("Check a voice message", "audio/*", Feature.DEEPFAKE_MEDIA),
    VIDEO("Analyze a video", "video/*", Feature.DEEPFAKE_MEDIA),
    EMAIL("Inspect an email file", "message/rfc822", Feature.EMAIL),
    RECEIPT("Inspect a receipt image", "image/*", Feature.RECEIPT)
}

internal object PersonalAi {
    const val DAY = 86_400_000L
    val gaps = setOf(State.WARNING, State.BLOCKED, State.UNAVAILABLE, State.REQUIRES_PERMISSION)
    private val inspection = Regex("""(?i)^\s*(?:check|scan|inspect|analy[sz]e)\s+(?:this\s+)?(message|sms|link|url|payment|receipt|email|subscription)\s*:\s*""")
    private val plainUrl = Regex("""(?i)^https?://\S+$""")
    fun isInput(q: String) = inspection.containsMatchIn(q) || plainUrl.matches(q.trim()) ||
        Regex("""(?i)^\s*(?:is this a scam\??|scam check)\s*:""").containsMatchIn(q)

    fun time(ms: Long): String = DateFormat.getDateTimeInstance(DateFormat.SHORT, DateFormat.SHORT).format(Date(ms))
    fun label(state: State) = when (state) {
        State.AVAILABLE -> "On demand"
        State.REQUIRES_LICENSE -> "Plan required"
        State.REQUIRES_PERMISSION -> "Permission needed"
        State.NOT_VERIFIED -> "Unverified"
        else -> state.name.lowercase().replaceFirstChar { it.uppercase() }
    }

    fun health(ctx: Context) = FeatureHealth.snapshot(ctx).map { item ->
        if (item.state == State.REQUIRES_LICENSE) item else when (item.route) {
            "driving" -> if (DriveMonitorService.running.value)
                item.copy(state = State.MONITORING, detail = DriveMonitorService.status.value) else item
            "behavioral" -> if (BehavioralEngine.running.value)
                item.copy(state = State.MONITORING, detail = "Behavioral profile · ${BehavioralEngine.bestMatch.value.state}") else item
            "followed" -> if (BluetoothTracker.monitoring.value)
                item.copy(state = State.MONITORING, detail = "Bluetooth monitoring enabled") else
                item.copy(detail = "Background tracking is off. Open to check nearby trackers.")
            else -> item
        }
    }

    fun recent(events: List<SecurityEvent>, now: Long) = events.filter {
        it.ts in (now - DAY)..now && it.severity >= Severity.MEDIUM
    }.sortedWith(compareByDescending<SecurityEvent> { it.severity }.thenByDescending { it.ts })

    fun priority(items: List<FeatureHealth.Item>) = items.filter { it.state in gaps }
        .sortedBy { if (it.state == State.BLOCKED || it.state == State.WARNING) 0 else 1 }

    fun eventRoute(kind: EventKind): String = when (kind) {
        EventKind.CALL, EventKind.SMS, EventKind.MESSAGE -> "screening"
        EventKind.EMAIL -> "email"
        EventKind.LINK -> "links"
        EventKind.DEEPFAKE -> "deepfake_shield"
        EventKind.OVERLAY, EventKind.PERMISSION -> "privacy"
        EventKind.HONEYPOT -> "honeypot"
        EventKind.UPDATE -> if (app.vigil.security.edition.Edition.FULL) "updates" else "more"
        EventKind.VAULT -> "vault_manager"
        EventKind.RANSOMWARE -> "ransomware"
        EventKind.SOS -> "sos"
        EventKind.APPLOCK -> "applock"
        EventKind.FAMILY -> if (app.vigil.security.edition.Edition.FULL) "family_location" else "driving"
        EventKind.IDENTITY -> "identity"
        EventKind.NETWORK, EventKind.RADAR -> "threat_radar"
        EventKind.PARENTAL -> "parental"
        EventKind.BEHAVIORAL -> "behavioral"
        EventKind.SECURITY -> "incidents"
        EventKind.SYSTEM -> "log"
    }

    // Read the encrypted evidence only for a local display, never for a planner prompt.
    private fun emailOrigin(ctx: Context?, e: SecurityEvent): String {
        if (ctx == null || e.kind != EventKind.EMAIL) return ""
        val headers = app.vigil.security.proof.ProofStore.read(ctx, e.id)?.headers.orEmpty()
        fun header(label: String) = headers.firstOrNull { it.label == label }?.value.orEmpty()
        return origin(header("From"),header("Received in"))
    }

    private fun origin(sender: String, mailbox: String): String {
        val clean = app.vigil.security.email.memory.MailRow.Companion::clean
        return "\nFrom: " + clean(sender).ifBlank { "Sender unavailable" } +
            "\nReceived in: " + clean(mailbox).ifBlank { "Mailbox unavailable" }
    }

    fun explain(e: SecurityEvent, ctx: Context? = null): Answer {
        val next = when (e.kind) {
            EventKind.SMS, EventKind.CALL, EventKind.EMAIL, EventKind.MESSAGE, EventKind.LINK, EventKind.DEEPFAKE ->
                "Pause any transfer. Contact the person through a number you already trust."
            EventKind.RANSOMWARE -> "Review recent file changes before restoring anything. Keep your backups disconnected."
            EventKind.OVERLAY, EventKind.PERMISSION -> "Leave the affected app and review its access before entering secrets."
            EventKind.NETWORK -> "Review the active network before sending sensitive information."
            else -> "Review the original alert and the associated protection."
        }
        return Answer("Event log · ${time(e.ts)}", "${e.severity} · ${e.title.take(200)}${emailOrigin(ctx,e)}\n${shownDetail(e, e.detail.take(900))}\n\n$next", eventRoute(e.kind), true)
    }

    fun briefing(items: List<FeatureHealth.Item>, events: List<SecurityEvent>, now: Long, ctx: Context? = null): Answer {
        val alerts = recent(events, now)
        val issues = priority(items)
        val active = items.count { it.state == State.ACTIVE || it.state == State.MONITORING }
        return Answer("24-hour briefing", buildString {
            appendLine("${alerts.count { it.severity >= Severity.HIGH }} high or critical alerts · ${alerts.count { it.severity == Severity.MEDIUM }} medium")
            if (alerts.isEmpty()) appendLine("No warnings in the available log. Inactive monitors may miss events.")
            alerts.take(4).forEach { appendLine("• ${it.severity} · ${it.title.take(100)} · ${time(it.ts)}${emailOrigin(ctx,it)}") }
            appendLine()
            appendLine("$active protections active or monitoring · ${issues.size} need attention")
            issues.take(4).forEach { appendLine("• ${it.name} — ${it.detail}") }
            appendLine("${items.count { it.state == State.OFF }} off · ${items.count { it.state == State.NOT_VERIFIED }} unverified · ${items.count { it.state == State.REQUIRES_LICENSE }} plan restricted")
            if (alerts.isNotEmpty()) append("Ask “Explain latest alert” for the newest warning.")
        }.trim(), if (alerts.isNotEmpty()) "log" else issues.firstOrNull()?.route ?: "protect", true)
    }

    fun linked(): Answer {
        val open = IncidentCorrelationEngine.openIncidents().filter { it.eventIds.distinct().size > 1 }
            .sortedWith(compareByDescending<IncidentCorrelationEngine.Incident> { it.severity }.thenByDescending { it.updatedAt })
        return Answer("Attack stories", buildString {
            appendLine(if (open.size == 1) "1 open story where several warning signs belong together." else "${open.size} open stories where several warning signs belong together.")
            open.take(4).forEach {
                appendLine("\n${it.severity} · ${it.title.take(120)} · ${time(it.updatedAt)}")
                appendLine("${it.eventIds.distinct().size} events · ${it.detectionSources.distinct().joinToString().take(160)}")
                appendLine(it.correlationExplanation.take(450))
                it.recommendedActions.firstOrNull()?.let { action -> appendLine(action) }
            }
        }.trim(), "incidents", open.isNotEmpty())
    }

    private fun plan(feature: Feature) = Answer("Access", "This check requires ${feature.plan.name.lowercase()} access.", "license")
    fun checkText(ctx: Context, type: String, input: String): Answer {
        val body = input.trim()
        if (body.isBlank() || body.length > 20_000) return Answer("Input", "Provide between 1 and 20,000 characters.")
        val dates = SubscriptionDetector.detect(body, "Pasted notice")
        val note = dates.joinToString("\n") { it.description(java.time.LocalDate.now()) }
        if (type == "subscription") {
            if (dates.isEmpty()) return Answer("Subscriptions", "No clear service notice or subscription date found. Open Subscriptions to enter the service and date yourself.")
            // A pasted notice can include unrelated private text. Keep only the extracted fields.
            Subscriptions.suggest(ctx, dates.map { it.copy(quote = "") })
            return Answer("Subscriptions", "$note\nReview this notice in Subscriptions. Verify them directly with the provider before confirming.")
        }
        return when (type) {
            "url", "link" -> {
                if (body.length > 2048 || body.any { it.isWhitespace() }) return Answer("Link scanner", "Provide one link up to 2,048 characters.")
                val verdict = UrlAnalyzer.analyze(ctx, body)
                Answer("Link scanner", buildString {
                    appendLine("${verdict.severity} · ${verdict.host.ifEmpty { "Unrecognized destination" }}")
                    verdict.reasons.take(5).forEach { appendLine("• $it") }
                    append("The destination was not opened. Check the domain independently.")
                }, "links", true, blockHost = blockTarget(verdict.host).takeIf { Licensing.has(Feature.VPN_GUARD) })
            }
            "email" -> {
                if (!Licensing.has(Feature.EMAIL)) return plan(Feature.EMAIL)
                val report = if (Regex("(?im)^(from|subject|content-type):").containsMatchIn(body))
                    EmailScanner.scanEml(ctx, body) else EmailScanner.scanEml(ctx, "Subject: Pasted email\r\n\r\n$body")
                Answer("Email protection", "${report.severity} · ${report.summary}${origin(report.from,"")}\nSender headers · ${report.senderCheck}\n" +
                    (report.evidence + report.findings).distinct().take(5).joinToString("\n") +
                    "\nCopied headers alone cannot prove the sender's identity." +
                    TrainedAdvice.tip(body,report.severity>=Severity.MEDIUM && report.evidence.isNotEmpty()) +
                    AiScamCheck.note(ctx, body, "email").let { if (it.isEmpty()) "" else "\n$it" }, "email", true,
                    senderChecks = app.vigil.security.email.SenderVerification.rows(report),
                    warning = WarningDialogue.reason(report.source?.proofs.orEmpty().map { it.id },
                        report.senderCheck == "FORGED", report.riskySites.isNotEmpty()), topic = when {
                        report.severity >= Severity.MEDIUM || report.evidence.isNotEmpty() -> FollowThrough.Topic.REQUEST
                        report.verdictStage == app.vigil.security.ml.PromotionContext.STAGE -> FollowThrough.Topic.PROMOTION
                        app.vigil.security.ml.MessageContext.familiar(body) -> FollowThrough.Topic.ROUTINE
                        else -> FollowThrough.Topic.UNKNOWN
                    })
            }
            "receipt" -> {
                if (!Licensing.has(Feature.RECEIPT)) return plan(Feature.RECEIPT)
                receipt(ReceiptVerifier.verifyText(body))
            }
            else -> {
                val result = ScamAnalyzer.analyze(ctx, body)
                val intel = if (Licensing.has(Feature.SCAM_INTEL)) ScamIntelligence.analyze(body) else null
                val payment = PaymentGuard.analyzeMessage(body)
                val strongest = maxOf(result.severity, intel?.severity ?: Severity.INFO,
                    result.urls.maxOfOrNull { it.severity } ?: Severity.INFO)
                Answer("Message, links and payment", buildString {
                    appendLine("Highest detector rating · $strongest")
                    appendLine(result.summary)
                    result.evidence.take(3).forEach { appendLine("• $it") }
                    AiScamCheck.note(ctx, body, "message").takeIf { it.isNotEmpty() }?.let { appendLine(it) }
                    if (intel != null) appendLine(intel.summary)
                    result.urls.take(4).forEach { appendLine("• ${it.host} · ${it.severity} · ${it.reasons.firstOrNull().orEmpty()}") }
                    payment.take(4).forEach { appendLine("Payment warning · ${it.summary}\n${it.recommendedAction}") }
                    if (payment.isEmpty() && strongest < Severity.MEDIUM) appendLine("No strong warning from these checks. The sender remains unverified.")
                    if (note.isNotEmpty()) appendLine("Possible subscription dates · $note\nUse Check subscription to review and save.")
                    append("Verify any request for money or codes independently.")
                    append(TrainedAdvice.tip(body,result.isScam && result.evidence.isNotEmpty()))
                }, if (payment.isNotEmpty() || type == "payment") "payment" else if (result.urls.any { !it.safe }) "links" else "screening", true,
                    warning = WarningDialogue.reason(result.proofIds,link=result.urls.any { !it.safe }), topic = when {
                    payment.isNotEmpty() || strongest >= Severity.MEDIUM -> FollowThrough.Topic.REQUEST
                    result.verdictStage == app.vigil.security.ml.PromotionContext.STAGE -> FollowThrough.Topic.PROMOTION
                    app.vigil.security.ml.MessageContext.familiar(body) -> FollowThrough.Topic.ROUTINE
                    else -> FollowThrough.Topic.UNKNOWN
                })
            }
        }
    }

    private fun receipt(r: ReceiptVerifier.ReceiptVerdict) = Answer("Receipt verifier",
        "${r.provider ?: "Unknown provider"} · ${r.authenticity}\n${r.recommendation}\nConfirm funds in your own account.", "receipt", true)

    suspend fun attachment(ctx: Context, uri: Uri, type: Attachment): Answer {
        if (!Licensing.has(type.feature)) return plan(type.feature)
        require(uri.scheme == "content")
        return when (type) {
            Attachment.FILE -> {
                val r = FileScanner.scan(ctx, uri)
                Answer("File scanner", "${r.name.take(140)} · ${r.summary}\n" + r.findings.take(5).joinToString("\n") { it.text }, "filescan", true)
            }
            Attachment.EMAIL, Attachment.RECEIPT -> {
                val max = if (type == Attachment.EMAIL) 2_000_000 else 12_000_000
                val bytes = requireNotNull(ctx.contentResolver.openInputStream(uri)).use { stream ->
                    val out = java.io.ByteArrayOutputStream()
                    val chunk = ByteArray(16384)
                    while (true) {
                        currentCoroutineContext().ensureActive()
                        val n = stream.read(chunk)
                        if (n <= 0) break
                        if (out.size() + n > max) return Answer(type.label, "File exceeds the ${max/1_000_000} MB limit.")
                        out.write(chunk, 0, n)
                    }
                    out.toByteArray()
                }
                if (bytes.isEmpty()) return Answer(type.label, "Empty file. No check ran.")
                if (type == Attachment.RECEIPT) receipt(ReceiptVerifier.verifyBytes(bytes))
                else EmailScanner.scanEml(ctx, bytes.toString(Charsets.UTF_8)).let {
                    Answer("Email protection", "${it.severity} · ${it.summary}${origin(it.from,"")}\n${it.senderCheck} · ${it.senderNote}\n" +
                        it.findings.take(6).joinToString("\n"), "email", true, senderChecks = app.vigil.security.email.SenderVerification.rows(it))
                }
            }
            Attachment.AUDIO, Attachment.IMAGE, Attachment.VIDEO -> {
                val review = when (type) {
                    Attachment.IMAGE -> ImpersonationReview.image(AiImageDetector.analyzeImage(ctx, uri))
                    Attachment.VIDEO -> ImpersonationReview.video(DeepfakeVideoAnalyzer.analyzeVideo(ctx, uri))
                    else -> kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.Default) {
                        ImpersonationReview.voice(AudioSpoofModel.review(ctx, uri, null))
                    }
                }
                Answer(review.title, review.summary(), "deepfake_shield", true)
            }
        }
    }

    fun protection(items: List<FeatureHealth.Item>, route: String): Answer {
        val relevant = items.filter { it.route == route }
        if (relevant.isEmpty()) {
            val tool = FeatureGuide.tools.firstOrNull { it.route == route }
                ?: return Answer("Protection status", "Status unavailable.", "protect")
            return Answer("Protection guide", "I don't have a live status for ${tool.name}. Open it to review.\n\n${tool.help}", route)
        }
        val details = relevant.joinToString("\n\n") { "${it.name} · ${label(it.state)}\n${it.detail}" }
        val extra = if (relevant.all { it.state == State.REQUIRES_LICENSE }) "" else when (route) {
            "threat_radar" -> NetworkThreatDetector.lastScanMs.value.takeIf { it > 0 }?.let {
                "\nLast network scan · ${time(it)}\n${NetworkThreatDetector.threats.value.size} findings"
            } ?: "\nNo network scan this session."
            "followed" -> "\nSaved tracker alerts · ${BluetoothTracker.alerts.value.size}"
            "vpn" -> "\nDNS Guard · ${DnsBlocker.blockedQueries.get()} blocked queries this session"
            "incidents" -> IncidentCorrelationEngine.active.value.size.let { n -> "\n" + if (n == 1) "1 attack in progress" else "$n attacks in progress" }
            "evidence" -> "\n${EvidenceRepository.all().size} stored records"
            else -> ""
        }
        return Answer("Protection status", details + extra, route.takeUnless { it == "assistant" })
    }

    /** Google Play asks apps with an AI chat to let people flag an answer without leaving the app. */
    fun reportAnswer(answer: Answer): Answer = runCatching { app.vigil.security.enterprise.EnterpriseClient.reportAiAnswer(answer.text) }
        .fold({ Answer("Report", "Sent. A person at ShieldLark reads these reports.") }, { Answer("Report", "Not sent: ${it.message ?: "ShieldLark's server could not be reached."} Try again later.") })

    private val aliases = mapOf(
        "vpn" to "vpn", "dns" to "vpn", "sms" to "screening", "calls" to "screening",
        "email" to "email", "driving" to "driving", "trackers" to "followed", "radar" to "threat_radar",
        "bluetooth" to "followed", "wi-fi" to "threat_radar", "family" to if (app.vigil.security.edition.Edition.FULL) "family_location" else "family",
        "voice" to "deepfake", "deepfake" to "deepfake_shield", "ransomware" to "ransomware",
        "behavior" to "behavioral", "identity" to "identity", "vault" to "vault_manager",
        "passwords" to "vault_manager", "permissions" to "privacy", "app lock" to "applock"
    )
    fun routeFor(q: String, items: List<FeatureHealth.Item>): String? {
        val name = q.lowercase().trim().trimEnd('?', '.')
            .removePrefix("what is the status of ").removePrefix("show ").removePrefix("check ")
            .removePrefix("open ").removePrefix("is ").removePrefix("my ")
            .removeSuffix(" status").removeSuffix(" active").removeSuffix(" on").removeSuffix(" working")
        return aliases[name] ?: items.firstOrNull { it.name.equals(name, true) || it.route == name }?.route
    }

    suspend fun network(ctx: Context): Answer {
        if (!Licensing.has(Feature.THREAT_RADAR)) return plan(Feature.THREAT_RADAR)
        val results = NetworkThreatDetector.scanNow(ctx)
        return Answer("Network scan", buildString {
            appendLine("${results.size} findings · ${NetworkThreatDetector.wifiAps.value.size} Wi-Fi access points · ${NetworkThreatDetector.cellTowers.value.size} cell observations")
            results.sortedByDescending { it.severity }.take(5).forEach { appendLine("${it.severity} · ${it.title}\n${it.description}") }
            NetworkThreatDetector.notes.value.forEach { appendLine(it) }
            if (results.isEmpty()) append("Only available observations were checked.")
        }, "threat_radar", true)
    }

    private fun facts(f: FactsAnswer) = Answer(f.source, f.text, f.route, f.saveable)

    /**
     * Questions about this phone's real state ("am I under attack?", "what changed on my phone?", "is this number
     * safe?", "who is asking me for money?"). The answer is built only from what the engines recorded. The language
     * model is never asked, so it cannot invent phone state.
     */
    private suspend fun phoneFact(ctx: Context, fact: AskRouting.PhoneFact, raw: String): Answer = when (fact) {
        AskRouting.PhoneFact.ATTACK -> facts(PhoneFacts.attack())
        AskRouting.PhoneFact.CHANGES -> facts(PhoneFacts.changes())
        AskRouting.PhoneFact.MONEY -> facts(PhoneFacts.money())
        AskRouting.PhoneFact.NUMBER, AskRouting.PhoneFact.RINGING, AskRouting.PhoneFact.LAST_CALL -> withContext(Dispatchers.IO) {
            val result = if (fact == AskRouting.PhoneFact.NUMBER) PhoneFacts.number(ctx, AskRouting.numberIn(raw))
                else PhoneFacts.caller(ctx, current = fact == AskRouting.PhoneFact.RINGING)
            facts(result).copy(spoken = if (result.saveable) "Check the caller warning on your screen." else "Check Caller ID on your screen.")
        }
        AskRouting.PhoneFact.SITE -> {
            // The link scanner gives the verdict. Threat intelligence can add a listing; it can never clear a site.
            val host = AskRouting.domainIn(raw).orEmpty()
            val scanned = checkText(ctx, "link", "https://$host")
            val listing = PhoneFacts.siteIntel(host)
            scanned.copy(text = scanned.text + "\nThreat intelligence · " + (listing ?: "no entry for this site. That is not proof that it is safe."))
        }
    }

    /** The communication UI already has an assistant entitlement gate. Each paid tool retains its own gate. */
    suspend fun ask(ctx: Context, query: String, turns: List<Pair<Boolean,String>> = emptyList(), quotedBefore: Boolean = false, n: Int = AiAssistant.current()): Answer {
        val raw = query.trim()
        val prefix = inspection.find(raw)
        if (prefix != null) return checkText(ctx, prefix.groupValues[1].lowercase(), raw.drop(prefix.value.length))
        if (plainUrl.matches(raw)) return checkText(ctx, "link", raw)
        if (isInput(raw)) return checkText(ctx, "message", raw.substringAfter(':'))
        if (raw.length > 4000) return Answer("Input", "Use Check message for longer text.")
        val q = raw.lowercase().trimEnd('?', '.')
        val now = System.currentTimeMillis()
        val events = EventLog.current()
        AskRouting.phoneFact(raw)?.let { return phoneFact(ctx, it, raw) }
        if (Subscriptions.query(q)) {
            val items = app.vigil.security.money.Money.items(ctx)
            if (q.startsWith("when ") && !Regex("""\b(subscriptions?|memberships?|trials?|renewals?|bills?)\b""").containsMatchIn(q) &&
                items.none { app.vigil.security.money.MoneyHub.key(q).contains(it.key) })
                return Answer("Subscriptions", "No matching service found. Open Subscriptions to check saved dates or paste a notice.")
            return Answer("Subscriptions", app.vigil.security.money.MoneyHub.answer(items, q, java.time.LocalDate.now()), "subscriptions")
        }
        return when (q) {
            "full audit", "security audit", "audit my phone" -> Answer("Protection audit", AiAssistant.runSecurityAudit(ctx), "protect", true)
            "briefing", "daily briefing", "what should i worry about", "am i safe", "security summary",
            "what happened today", "show alerts", "recent threats", "my alerts" -> {
                val result = briefing(health(ctx), events, now, ctx)
                val due = runCatching { Subscriptions.due(Subscriptions.load(ctx), java.time.LocalDate.now()) }.getOrNull()
                if (due.isNullOrEmpty()) result else result.copy(text = result.text + "\n\nSubscriptions in the next seven days\n" +
                    due.sortedBy { it.date }.take(5).joinToString("\n") { it.description(java.time.LocalDate.now()) + if (it.source == "Connected email") origin(it.sender,it.mailbox) else "" })
            }
            "explain latest alert", "last alert", "latest alert", "what was my last alert" ->
                recent(events, now).maxByOrNull { it.ts }?.let { explain(it,ctx) }
                    ?: Answer("Event log", "No warnings recorded in the past 24 hours.", "log")
            "linked alerts", "related alerts", "open incidents", "show incidents", "are my alerts related" -> linked()
            "protection gaps", "what is off", "what is disabled", "what needs attention" -> {
                val items = health(ctx)
                val issues = priority(items) + items.filter { it.state in setOf(State.OFF, State.NOT_VERIFIED) }
                Answer("Protection status", issues.joinToString("\n") { "${it.name} · ${label(it.state)} — ${it.detail}" }
                    .ifBlank { "No gaps reported by these checks. Review on-demand and plan-dependent tools separately." },
                    issues.firstOrNull()?.route ?: "protect", true)
            }
            "verify evidence", "check evidence integrity" -> {
                val report = EvidenceRepository.verifyIntegrity()
                Answer("Evidence Center", if (report.valid) "Integrity checks passed for ${report.totalRecords} records."
                    else "Verification failed. ${report.brokenLinks.take(3).joinToString()}", "evidence")
            }
            "privacy checkup", "scan permissions", "check app permissions" -> {
                if (!Licensing.has(Feature.PRIVACY)) return plan(Feature.PRIVACY)
                val apps = PermissionAuditor.audit(ctx)
                if (apps.isEmpty()) return Answer("Permission audit", "No app data available.", "privacy")
                Answer("Permission audit", buildString {
                    appendLine("${apps.size} visible apps checked. Broad access alone does not establish harmful use.")
                    apps.sortedByDescending { it.riskScore }.filter { it.riskScore > 0 }.take(6).forEach {
                        appendLine("• ${it.label} · ${it.severity} · ${it.flags.take(2).joinToString()}")
                    }
                }, "privacy", true)
            }
            "password health", "check passwords", "check my passwords" ->
                if (!Licensing.has(Feature.VAULT)) plan(Feature.VAULT)
                else Answer("Vault", AiAssistant.runScan(ctx, "passwords"), "vault_manager")
            "scan for stalkerware", "stalkerware scan" -> if (!Licensing.has(Feature.THREAT_RADAR)) plan(Feature.THREAT_RADAR)
                else Answer("Stalkerware scan", AiAssistant.runScan(ctx, "stalkerware"), "threat_radar", true)
            "scan network", "network scan", "scan wi-fi" -> Answer("Network", "Choose Network scan in Tools to review network access before scanning.", "threat_radar")
            else -> {
                if (q in setOf("list features","all features","show all features","what can you do","list all features")) {
                    return Answer("ShieldLark tools", "Ask about a feature by name or tap Tools to search.\n\n" +
                        FeatureGuide.tools.joinToString("\n") { it.name })
                }
                // Writing, translating and the like is a job for the AI, whatever words it holds: never a feature guide.
                if (AskRouting.otherTask(raw)) return (if (app.vigil.security.agent.Brain.enabled(ctx)) app.vigil.security.agent.AgentFlow.brain(ctx, raw, if (quotedBefore) emptyList() else turns) else null)
                    ?: AiAssistant.general(ctx, raw, turns, "", quotedBefore, n)
                // Said aloud: the model talks about it, and looks the feature up itself. A card read out is not a conversation.
                if (Companion.spoken && !app.vigil.security.agent.Brain.enabled(ctx)) AiAssistant.talk(ctx, raw, turns, quotedBefore, n)?.let { return it }
                val items = runCatching { health(ctx) }.getOrDefault(emptyList())
                val route = routeFor(q,items)
                val tool = route?.let { r -> FeatureGuide.tools.find { it.route==r } } ?: FeatureGuide.find(raw)
                when {
                    tool != null -> FeatureGuide.answer(tool, items)
                    route != null -> protection(items,route)
                    else -> (if (app.vigil.security.agent.Brain.enabled(ctx) && AiAssistant.forBrain(ctx, raw))
                        app.vigil.security.agent.AgentFlow.brain(ctx, raw, if (quotedBefore) emptyList() else turns) else null)
                        ?: AiAssistant.converse(ctx, raw, turns, quotedBefore, n)
                }
            }
        }
    }

    // Accept only plain DNS names supplied by the link analyzer. Never parse model text as an action.
    internal fun blockTarget(value: String): String? {
        val domain = value.lowercase().removeSuffix(".")
        val parts = domain.split('.')
        if (domain.length > 253 || parts.size < 2 || parts.last().length < 2 ||
            parts.last().none { it in 'a'..'z' } || UrlAnalyzer.isPrivateHost(domain)) return null
        if (parts.size == 2 && parts.last().length == 2 && parts.first() in setOf("com", "org", "co", "net", "ac", "gov", "edu")) return null
        val label = Regex("[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
        return domain.takeIf { parts.all(label::matches) }
    }

    fun changeBlock(ctx: Context, answer: Answer): Answer {
        if (!Licensing.has(Feature.VPN_GUARD)) return plan(Feature.VPN_GUARD)
        val host = requireNotNull(answer.blockHost)
        require(host == blockTarget(host))
        DnsBlocker.init(ctx)
        if (!answer.undo && DnsBlocker.getWhitelist().any { host == it || host.endsWith(".$it") })
            return Answer("DNS Guard", "Your allow list takes priority. Review it before blocking $host.", "vpn")
        val changed = DnsBlocker.updateConfirmed(host, !answer.undo)
        if (!changed) return Answer("DNS Guard", "The list already has the requested setting.", "vpn")
        return if (answer.undo) Answer("DNS Guard", "Removed $host from your custom list. Other rules may still apply.", "vpn")
        else Answer("DNS Guard", "Added $host and its subdomains to your custom list. Blocking requires DNS Guard to be active and handling the lookup.", "vpn", blockHost = host, undo = true)
    }

    suspend fun save(answer: Answer): Answer {
        require(answer.saveable)
        check(!EvidenceRepository.storageError)
        val saved = EvidenceRepository.store("ASSISTANT_REPORT", answer.source,
            "${time(answer.at)}\n${answer.text}", sources = listOf(answer.source), actor = "user")
        check(!EvidenceRepository.storageError && EvidenceRepository.get(saved.id) != null)
        return Answer("Evidence Center", "Report saved · ${saved.id}", "evidence")
    }
}
