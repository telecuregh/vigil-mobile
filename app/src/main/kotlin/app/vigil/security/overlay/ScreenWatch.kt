package app.vigil.security.overlay

import app.vigil.security.core.NewMessages
import app.vigil.security.proof.ProofStore
import app.vigil.security.proof.Proofs
import android.accessibilityservice.AccessibilityService
import android.content.Intent
import android.view.accessibility.AccessibilityNodeInfo
import android.view.accessibility.AccessibilityWindowInfo
import app.vigil.security.agent.SensitiveRules
import app.vigil.security.agent.UiNode
import app.vigil.security.agent.UiScreen
import app.vigil.security.core.AlertDedup
import app.vigil.security.core.CrashReporter
import app.vigil.security.core.EventKind
import app.vigil.security.core.EventLog
import app.vigil.security.core.Feedback
import app.vigil.security.email.EmailOAuthManager
import app.vigil.security.receipt.ReceiptScanner
import app.vigil.security.email.EmailAlertPolicy
import app.vigil.security.email.EmailReport
import app.vigil.security.email.EmailScanner
import app.vigil.security.email.MailOriginal
import app.vigil.security.core.Notifier
import app.vigil.security.core.Prefs
import app.vigil.security.core.Severity
import app.vigil.security.i18n.tr
import app.vigil.security.license.Licensing
import app.vigil.security.ai.AiScamCheck
import app.vigil.security.ml.ScamAnalyzer
import app.vigil.security.ml.ScamJudge
import app.vigil.security.ml.UrlAnalyzer
import app.vigil.security.ml.UrlFeaturizer
import app.vigil.security.overlay.ScreenRules.Cant
import app.vigil.security.overlay.ScreenRules.Finding
import app.vigil.security.overlay.ScreenRules.Kind
import app.vigil.security.overlay.ScreenRules.Level
import app.vigil.security.screening.VigilNotificationListener
import kotlinx.coroutines.flow.MutableStateFlow

/** What was last looked at and what came of it. Kept in memory only, and holds none of the screen's text. */
data class ScreenCheck(val app: String, val pkg: String, val at: Long, val level: Level = Level.OK, val reasons: List<String> = emptyList(), val cant: Cant? = null) {
    /** The verdict in words, in the person's language. */
    fun verdict(): String = when {
        cant != null -> tr("Vigil could not read the screen.") + " " + tr(cant.why)
        level == Level.RISK -> tr("This looks like a scam.")
        level == Level.CHECK -> tr("Be careful. Something here is worth checking.")
        else -> tr("Nothing risky was found.")
    }
}

/**
 * Reads the screen in front for scam wording and dangerous links, on the phone only. Nothing read here is uploaded or
 * stored whole; a warning keeps the app's name and the reasons, and the AI's reasons quote a few words of the message.
 */
object ScreenWatch {
    val last = MutableStateFlow<ScreenCheck?>(null)
    private const val ARMED_MS = 2 * 60_000L
    @Volatile private var armedUntil = 0L

    /** "Check this screen" said inside Vigil: the next other app's screen is checked once and the result is posted. */
    fun arm() { armedUntil = System.currentTimeMillis() + ARMED_MS }
    fun armed() = System.currentTimeMillis() < armedUntil

    private class Seen<K>(private val max: Int) : LinkedHashMap<K, Finding>(64, 0.75f, true) {
        override fun removeEldestEntry(eldest: MutableMap.MutableEntry<K, Finding>?) = size > max
    }
    private val emails = Seen<Int>(200)
    private val messages = Seen<Int>(300)
    private val links = Seen<String>(300)
    private val EMAIL_RX = Regex("""[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}""")

    /** Browsers whose pages the on-phone AI reads, on sites Vigil does not know. */
    private val WEB = setOf("com.android.chrome", "com.chrome.beta", "com.brave.browser", "com.microsoft.emmx", "com.sec.android.app.sbrowser",
        "org.mozilla.firefox", "com.opera.browser", "com.duckduckgo.mobile.android")
    private fun reads(pkg: String) = app.vigil.security.edition.Edition.FULL && pkg in WEB && Prefs.aiReadsPages && Prefs.aiScamCheck &&
        Licensing.has(Licensing.Feature.LINK_SCREEN_SCAN) && Licensing.has(Licensing.Feature.AI_CHECK)

    fun expanded() = app.vigil.security.edition.Edition.FULL && Prefs.watchOtherApps &&
        Licensing.has(Licensing.Feature.LINK_SCREEN_SCAN)

    private fun standard(pkg: String) = pkg in VigilNotificationListener.MAIL_APPS ||
        pkg in VigilNotificationListener.CHAT_APPS || pkg in VigilNotificationListener.SMS_APPS

    fun watched(pkg: String) = standard(pkg) || reads(pkg) || expanded()

    private fun unlocked(s: AccessibilityService) =
        s.getSystemService(android.app.KeyguardManager::class.java)?.isDeviceLocked == false &&
            s.getSystemService(android.os.PowerManager::class.java)?.isInteractive == true


    /** The home screen, system panels and keyboards are not what anyone means by "this screen". */
    private fun isShell(s: AccessibilityService, pkg: String): Boolean {
        if (pkg == "android" || pkg.startsWith("com.android.systemui") || pkg == "com.android.settings" ||
            pkg == "com.android.permissioncontroller" || pkg == "com.google.android.permissioncontroller" ||
            pkg == android.provider.Settings.Secure.getString(s.contentResolver, android.provider.Settings.Secure.DEFAULT_INPUT_METHOD)?.substringBefore('/')) return true
        val home = s.packageManager.resolveActivity(Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_HOME), 0)?.activityInfo?.packageName
        return pkg == home
    }

    /** The service's own trigger, after the screen has stopped changing. Runs off the main thread. */
    @Synchronized
    fun onSettled(s: AccessibilityService) {
        val pkg = s.rootInActiveWindow?.packageName?.toString() ?: return
        if (pkg == s.packageName || !unlocked(s) || isShell(s, pkg)) return
        val asked = armed()
        if (!asked && !watched(pkg)) return
        if (!asked && reads(pkg)) page(s, pkg)
        if (!asked && !standard(pkg) && !expanded()) return
        val result = check(s, asked, pkg) ?: return
        if (asked) {
            armedUntil = 0L
            Notifier.alert(s, tr("Screen check:") + " " + result.app, (listOf(result.verdict()) + result.reasons.map { tr(it) }).joinToString("\n"),
                if (result.level == Level.RISK) Severity.HIGH else Severity.INFO, route = "email")
        }
    }

    /** The app in front, when it is not Vigil, the home screen or a system panel. */
    fun otherAppInFront(s: AccessibilityService): Boolean {
        val pkg = s.rootInActiveWindow?.packageName?.toString() ?: return false
        return pkg != s.packageName && !isShell(s, pkg)
    }

    /**
     * Reads the screen in front and records the result. [asked]: the person asked, so their switches for automatic checks
     * don't apply (their plan still does). Null for Vigil's own screen, or an automatic check that has nothing to do.
     */
    @Synchronized
    fun check(s: AccessibilityService, asked: Boolean, expected: String? = null): ScreenCheck? {
        if (!unlocked(s)) return null
        val root = s.rootInActiveWindow ?: return null
        val pkg = root.packageName?.toString() ?: return null
        if (pkg == s.packageName || (expected != null && pkg != expected) || isShell(s, pkg)) return null
        val app = runCatching { s.packageManager.let { it.getApplicationLabel(it.getApplicationInfo(pkg, 0)).toString() } }.getOrDefault(pkg)
        fun record(f: Finding = Finding(Level.OK), cant: Cant? = null) =
            ScreenCheck(app, pkg, System.currentTimeMillis(), f.level, f.reasons, cant).also { last.value = it }

        val kind = ScreenRules.kind(pkg, VigilNotificationListener.MAIL_APPS, VigilNotificationListener.SMS_APPS, VigilNotificationListener.CHAT_APPS)
        // An SMS conversation can contain years of texts. Incoming texts are
        // handled by the receiver and listener. A manual screen check still works.
        if (!asked && kind == Kind.SMS) return null
        val textInPlan = when (kind) {
            Kind.MAIL -> Licensing.has(Licensing.Feature.EMAIL)
            Kind.SMS -> true   // texting apps: scam checks are part of the free plan
            Kind.CHAT -> Licensing.has(Licensing.Feature.NOTIFICATION_GUARD)
            Kind.OTHER -> Licensing.has(Licensing.Feature.LINK_SCREEN_SCAN)
        }
        val linksInPlan = Licensing.has(Licensing.Feature.LINK_SCREEN_SCAN)
        val extra = !asked && ScreenRules.extraAllowed(kind, expanded(),
            linksInPlan, unlocked(s), isShell(s,pkg))
        if (kind == Kind.OTHER && !asked && !extra) return null
        if (SensitiveRules.isMoneyOrSecretApp(pkg, app, Prefs.sensitiveApps))
            return if (asked) record(cant = Cant.MONEY_APP) else null
        val textOn = textInPlan && (asked || extra || if (kind == Kind.MAIL) Prefs.emailScreenScan else kind != Kind.OTHER && Prefs.screenMessageScan)
        val linksOn = linksInPlan && (asked || Prefs.linkScanOnScreen)
        if (!textOn && !linksOn) return record(cant = if (!textInPlan && !linksInPlan) Cant.PLAN else Cant.SWITCHED_OFF)

        val read = read(s, root, pkg, app, visibleOnly = extra)
        if (extra && (!expanded() || !unlocked(s) || s.rootInActiveWindow?.packageName?.toString() != pkg)) return null
        ScreenRules.blocked(read.screen, s.packageName, Prefs.sensitiveApps, kind)?.let { return if (extra) null else record(cant = it) }
        val all = if (extra) ScreenRules.visibleText(read.screen) else (read.screen.nodes.filter { !it.editable && !it.password }.map { it.label } + read.web).joinToString("\n").take(20_000)
        if (all.isBlank() || (extra && ScreenRules.chunks(read.screen).isEmpty() &&
                (!linksOn || ScamAnalyzer.extractUrls(all).isEmpty()))) return record(cant = Cant.NO_TEXT)

        if (!asked && kind == Kind.MAIL && !NewMessages.matchesPreview(pkg, read.web, System.currentTimeMillis())) return null
        var finding = Finding(Level.OK)
        if (textOn) {
            val body = read.web.trim()
            finding = if (kind == Kind.MAIL && body.length >= 80) email(s, app, pkg, body, all)
                else message(s, app, pkg, kind, read.screen, asked)
        }
        if (linksOn) finding = ScreenRules.worse(finding, links(s, pkg, app, all, extra))
        // An email or a chat that shows only a picture or a blank frame has not been checked.
        return if (!textOn && finding.level == Level.OK) record(cant = if (textInPlan) Cant.SWITCHED_OFF else Cant.PLAN) else record(finding)
    }

    private class Read(val screen: UiScreen, val web: String)

    /** The nodes of the front window, and all the text of the fullest web view on show (where mail apps put the message). */
    private fun read(s: AccessibilityService, root: AccessibilityNodeInfo, pkg: String, app: String, visibleOnly: Boolean = false): Read {
        val nodes = ArrayList<UiNode>(); val webs = ArrayList<StringBuilder>()
        var walked = 0; var chars = 0
        fun walk(n: AccessibilityNodeInfo?, parent: Int, depth: Int, web: StringBuilder?) {
            if (n == null || depth > 60 || walked++ > 6000) return
            var me = parent; var into = web
            val visible = n.isVisibleToUser
            val own = if (n.isPassword || (visibleOnly && !visible)) "" else (n.text?.toString()?.takeIf { it.isNotBlank() } ?: n.contentDescription?.toString()).orEmpty()
            if (into == null && visible && n.className?.toString()?.contains("WebView") == true) into = StringBuilder().also { webs += it }
            // A message longer than the screen continues below it, so inside a web view everything counts.
            if (!visibleOnly && into != null && !n.isPassword && !n.isEditable && own.isNotBlank() && into.length < 20_000) into.append(own).append('\n')
            if (n.isPassword || (visible && nodes.size < 1500)) {
                me = nodes.size
                val kept = if (n.isPassword || chars > 30_000) "" else own.take(4000)
                chars += kept.length
                nodes += UiNode(me, parent, kept, n.viewIdResourceName.orEmpty(), n.hintText?.toString().orEmpty().take(80),
                    clickable = n.isClickable, editable = n.isEditable, password = n.isPassword)
            }
            for (i in 0 until n.childCount) walk(n.getChild(i), me, depth + 1, into)
        }
        walk(root, -1, 0, null)
        val others = runCatching {
            s.windows.filter { it.type == AccessibilityWindowInfo.TYPE_APPLICATION }.mapNotNull { it.root?.packageName?.toString() }.filter { it != pkg }
        }.getOrDefault(emptyList())
        val title = runCatching { root.window?.title?.toString() }.getOrNull().orEmpty()
        return Read(UiScreen(pkg, app, nodes, title, others), webs.maxByOrNull { it.length }?.toString().orEmpty())
    }

    /** The email the person has open, judged by the email scanner. */
    private fun email(s: AccessibilityService, app: String, pkg: String, body: String, whole: String): Finding {
        emails[body.hashCode()]?.let { return it }
        val head = whole.substringBefore(body.take(40)).ifBlank { whole.take(600) }
        val from = EMAIL_RX.find(head)?.value ?: ""
        val subject = head.lines().map { it.trim() }.firstOrNull { it.length in 6..160 && !it.contains('@') } ?: ""
        val r = EmailScanner.scanRaw(s, subject, from, body)
        val hard = EmailAlertPolicy.hardProof(r.verdictStage, r.senderCheck, r.findings)
        if (hard || !MailOriginal.possible(s)) return settle(s, app, pkg, body, subject, r, false)
        // The screen doesn't show who really sent it. The mailbox does, so that is checked before anything is said.
        val waiting = Finding(if (r.severity >= Severity.MEDIUM && r.evidence.isNotEmpty()) Level.CHECK else Level.OK, listOf(CONFIRMING))
        emails[body.hashCode()] = waiting
        AiScamCheck.later {
            val o = MailOriginal.find(s, head, body)
            val f = settle(s, app, pkg, body, subject, o ?: r, true)
            val now = last.value
            if (now != null && now.pkg == pkg && (now.level <= f.level || CONFIRMING in now.reasons)) last.value = ScreenCheck(app, pkg, System.currentTimeMillis(), f.level, f.reasons)
        }
        return waiting
    }

    private const val CONFIRMING = "Vigil is confirming who really sent this email."

    private fun settle(s: AccessibilityService, app: String, pkg: String, body: String, subject: String, r: EmailReport, resolved: Boolean): Finding {
        val proven = r.severity >= Severity.HIGH && r.confidence >= 0.5f && r.evidence.isNotEmpty()
        val level = when { proven -> Level.RISK; r.severity >= Severity.MEDIUM -> Level.CHECK; else -> Level.OK }
        val finding = Finding(level, if (level == Level.OK) listOfNotNull(r.senderNote.takeIf { it.startsWith("passed. ") }?.let { "Sender check " + it }) else r.evidence.take(3), r.severity, r.score)
        emails[body.hashCode()] = finding
        val threat = proven && AlertDedup.first(body)
        if (threat) EmailScanner.confirm(s, r, app, body, fromScreen = true) {
            val e = EventLog.add(EventKind.EMAIL, r.severity, "Scam email opened in $app", r.findings.joinToString("\n"), r.from, r.score, r.eventTags)
            Notifier.alert(s, EmailScanner.WARNING,
                EmailScanner.notice(r, app), r.severity, route = ProofStore.route(e))
        }
        // What the rules did not alert about, the AI on this phone reads. Text from the screen never goes to a server.
        if (!proven) EmailScanner.aiLook(s, r, app, body, phoneOnly = true, resolved = resolved) { d -> raise(app, pkg, d) }
        ReceiptScanner.scanMessageText(s, body.take(4000), r.from.ifBlank { "the sender" }, app, "Email")
        EmailOAuthManager.incrementStats(s, 1, if (threat) 1 else 0)
        return finding
    }

    /** The wording of an open conversation, a message list, or any screen the person asked about. */
    private fun message(s: AccessibilityService, app: String, pkg: String, kind: Kind, screen: UiScreen, asked: Boolean): Finding {
        // A list of emails shows a few words of each. That is too little to judge, and real senders were flagged for it: an
        // email is judged once it is open. Asked by the person, everything on show is read.
        val chunks = ScreenRules.chunks(screen).filter { kind != Kind.MAIL || asked || it.length >= 250 }
        val key = listOf(pkg, kind, chunks, screen.nodes.any { it.editable }).hashCode()
        messages[key]?.let { if (asked && it.level != Level.RISK) aiMessages(s, app, pkg, kind, chunks, true); return it }
        // A box to type in means one conversation is open.
        val finding = ScreenRules.judge(chunks, oneSender = kind in setOf(Kind.SMS, Kind.CHAT) && screen.nodes.any { it.editable }) {
            // One line of a screen is too little to judge by its wording: buttons and headings say "verify your account" too.
            ScamAnalyzer.analyze(s, it, wordingAt = if (it.length < 90) 2f else 0.9f)
        }
        if (kind == Kind.OTHER && !asked && (!expanded() || !unlocked(s))) return Finding(Level.OK)
        messages[key] = finding.copy(flagged = "")
        if (finding.level != Level.RISK && (kind != Kind.OTHER || asked)) aiMessages(s, app, pkg, kind, chunks, asked)
        if (finding.level == Level.RISK && runCatching { Feedback.override("", finding.flagged) }.getOrNull() != 0 &&
            AlertDedup.first(finding.flagged)) {
            val event = when (kind) { Kind.MAIL -> EventKind.EMAIL; Kind.SMS -> EventKind.SMS; else -> EventKind.MESSAGE }
            val e = EventLog.add(event, finding.severity, "Scam wording on screen in $app", finding.reasons.joinToString("\n"), app, finding.score, finding.reasons + EventLog.TAG_READ_ON_SCREEN)
            ProofStore.keep(s, e) { Proofs.message(s, finding.flagged, ScamAnalyzer.analyze(s, finding.flagged, wordingAt = 0.9f)) }
            Notifier.alert(s, "⚠ This message looks like a scam", "${finding.reasons.first()}. Don't click links or call numbers in it.", finding.severity, route = ProofStore.route(e))
        }
        return finding
    }

    // ── The AI on this phone ─────────────────────────────────────────────────────

    private val aiSeen = Seen<String>(500)
    private val sites = LinkedHashMap<String, Long>()
    @Volatile private var aiAt = 0L

    /** Shows what the AI added on the last check of the same app. It can raise a result, never lower it. */
    private fun raise(app: String, pkg: String, d: ScamJudge.Decision) {
        val level = when (d.outcome) { ScamJudge.Outcome.ALERT -> Level.RISK; ScamJudge.Outcome.CHECK -> Level.CHECK; else -> return }
        val now = last.value?.takeIf { it.pkg == pkg }
        if (now != null && now.level >= level) return
        last.value = ScreenCheck(app, pkg, System.currentTimeMillis(), level, (listOf(d.evidence) + now?.reasons.orEmpty()).take(3))
    }

    /**
     * The newest messages on show, each read on its own. Who wrote one cannot be seen from the screen, and the person's own
     * words are there too, so an alarm needs both the claim and the request in the message, as for a saved contact.
     */
    private fun aiMessages(s: AccessibilityService, app: String, pkg: String, kind: Kind, chunks: List<String>, asked: Boolean) {
        if (!AiScamCheck.available(s)) return
        val now = System.currentTimeMillis()
        if (!asked && now - aiAt < 10_000) return
        val texts = chunks.asReversed().map { SensitiveRules.redact(it.take(4000)) }
            .filter { ScamJudge.worthAsking(it) && (asked || ScamJudge.key(it, app, true) !in aiSeen) }.take(if (asked) 3 else 2)
        if (texts.isEmpty()) return
        aiAt = now
        texts.forEach { aiSeen[ScamJudge.key(it, app, true)] = Finding(Level.OK) }
        AiScamCheck.later {
            var read = false
            var worst: ScamJudge.Decision? = null
            var unread = false
            for (t in texts) {
                val d = AiScamCheck.look(s, t, "$app message", fromContact = true) ?: continue
                read = true
                if (d.unread) unread = true
                if (d.outcome == ScamJudge.Outcome.NONE) continue
                if (runCatching { Feedback.override("", t) }.getOrNull() == 0) continue
                raise(app, pkg, d)
                if (worst == null || d.outcome == ScamJudge.Outcome.ALERT) worst = d
                if (d.outcome == ScamJudge.Outcome.ALERT && AlertDedup.first(t)) {
                    val e = EventLog.add(if (kind == Kind.SMS) EventKind.SMS else EventKind.MESSAGE, Severity.HIGH, "Scam found by Vigil's AI on screen in $app", d.evidence, app, 0.8f,
                        listOf("ai") + d.tags + EventLog.TAG_READ_ON_SCREEN)
                    ProofStore.keep(s, e) { Proofs.ai(t, d.evidence) }
                    if (!asked) Notifier.alert(s, "⚠ This message looks like a scam", "${d.evidence}. Don't click links or call numbers in it.", Severity.HIGH, route = ProofStore.route(e))
                }
            }
            if (asked && read) Notifier.alert(s, tr("Screen check:") + " " + app, worst?.evidence
                ?: tr(AiScamCheck.nothing(unread)),
                if (worst?.outcome == ScamJudge.Outcome.ALERT) Severity.HIGH else Severity.INFO, route = "screening")
        }
    }

    /** A page that asks for something, on a site Vigil does not know: read once an hour for each site. */
    private val PAGE_ASKS = Regex("(?i)\\b(password|sign in|log ?in|card number|gift ?cards?|bitcoin|crypto|wallet|verify|claim|winner|won|prize|refund|virus|infected|call (?:us|now|support|this)|toll.?free|social security|payment|pay now|limited time)\\b")

    private fun page(s: AccessibilityService, pkg: String) {
        if (!AiScamCheck.available(s) || !reads(pkg) || !unlocked(s)) return
        val root = s.rootInActiveWindow ?: return
        if (root.packageName?.toString() != pkg) return
        val app = runCatching { s.packageManager.let { it.getApplicationLabel(it.getApplicationInfo(pkg, 0)).toString() } }.getOrDefault(pkg)
        val read = read(s, root, pkg, app)
        if (ScreenRules.blocked(read.screen, s.packageName, Prefs.sensitiveApps, Kind.OTHER) != null) return
        val url = read.screen.nodes.firstOrNull { n -> val id = n.viewId.lowercase(); "url" in id || "location_bar" in id || "omnibar" in id }?.label?.trim().orEmpty()
        val host = SensitiveRules.host(url.substringBefore(' '))
        if ('.' !in host || UrlFeaturizer.registeredDomain(host) in UrlFeaturizer.KNOWN_GOOD) return
        val text = SensitiveRules.redact(read.web.trim().ifBlank { ScreenRules.chunks(read.screen).joinToString("\n") }.take(6000))
        if (text.length < 80 || !PAGE_ASKS.containsMatchIn(text)) return
        val now = System.currentTimeMillis()
        if (now - (sites[host] ?: 0L) < 3_600_000L) return
        sites[host] = now
        if (sites.size > 200) sites.remove(sites.keys.first())
        AiScamCheck.later {
            val whole = "Web page at $host\n$text"
            val d = AiScamCheck.look(s, whole, "web page") ?: return@later
            if (d.outcome != ScamJudge.Outcome.ALERT) return@later
            raise(app, pkg, d.copy(outcome = ScamJudge.Outcome.CHECK))
            // News and help pages quote scams too, so an alarm needs a second sign: the address itself, or the rules.
            val link = runCatching { UrlAnalyzer.analyze(s, "https://$host") }.getOrNull()
            val second = (link != null && link.severity >= Severity.MEDIUM) || runCatching { ScamAnalyzer.analyze(s, text).evidence.isNotEmpty() }.getOrDefault(false)
            val e = EventLog.add(EventKind.LINK, if (second) Severity.HIGH else Severity.MEDIUM, "Check this web page: $host", d.evidence, host, 0.7f, listOf("ai") + d.tags + EventLog.TAG_READ_ON_SCREEN)
            ProofStore.keep(s, e) { Proofs.page(s, text, d.evidence, link ?: UrlAnalyzer.analyze(s, "https://$host")) }
            if (second && AlertDedup.first(whole)) Notifier.alert(s, "⚠ This web page looks like a scam",
                "$host: ${d.evidence}. Don't type passwords or card numbers, pay, or call a number on it.", Severity.HIGH, route = ProofStore.route(e))
        }
    }

    private fun links(s: AccessibilityService, pkg: String, app: String, text: String, extra: Boolean): Finding {
        var worst = Finding(Level.OK)
        for (u in ScamAnalyzer.extractUrls(text).distinct().take(40)) {
            if (extra && (!expanded() || !Prefs.linkScanOnScreen || !unlocked(s))) break
            val key = "$pkg|$u"
            val f = links[key] ?: run {
                val v = UrlAnalyzer.analyze(s, u)
                val found = if (v.severity >= Severity.HIGH) Finding(Level.RISK, listOf("${v.displayHost}: ${v.reasons.first()}"), v.severity, v.score) else Finding(Level.OK)
                links[key] = found
                if (found.level == Level.RISK) {
                    val e = EventLog.add(EventKind.LINK, v.severity, "Dangerous link visible in $app", (if (extra) "" else "${v.url}\n") + v.reasons.joinToString("\n"), v.host, v.score, v.reasons + EventLog.TAG_READ_ON_SCREEN)
                    if (!extra) ProofStore.keep(s, e) { Proofs.site(v) }
                    Notifier.alert(s, "⚠ Dangerous link on screen", "${v.displayHost}: ${v.reasons.first()}", v.severity, route = ProofStore.route(e))
                }
                found
            }
            worst = ScreenRules.worse(worst, f)
        }
        return worst
    }

    internal fun report(t: Throwable) = CrashReporter.recordCaught("ScreenWatch", t)
}
