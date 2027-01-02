package app.vigil.security.overlay

import android.accessibilityservice.AccessibilityService
import android.view.accessibility.AccessibilityEvent
import android.view.accessibility.AccessibilityNodeInfo
import android.view.accessibility.AccessibilityWindowInfo
import android.content.Intent
import app.vigil.security.core.EventKind
import app.vigil.security.core.EventLog
import app.vigil.security.core.Notifier
import app.vigil.security.core.Prefs
import app.vigil.security.core.Severity
import app.vigil.security.lock.AppLockManager
import app.vigil.security.lock.LockActivity
import app.vigil.security.behavioral.BehavioralCollector
import app.vigil.security.parental.AppCategoryManager
import app.vigil.security.parental.ContentFilter
import app.vigil.security.parental.ScreenTimeManager
import kotlinx.coroutines.flow.MutableStateFlow
import java.util.concurrent.Executors

/**
 * Feature 6 (overlay protection) + Feature 4 (on-screen scam and link scanning, see [ScreenWatch]).
 *
 * Overlay detection: when a sensitive app (banking, wallet, authenticator, Vigil's own vault) is in the foreground,
 * any TYPE_APPLICATION window from a *different* package stacked above it is an overlay. Classic tapjacking /
 * credential-stealing malware works exactly this way. We alert and (optionally) bounce the user to Home so nothing is typed into it.
 */
class VigilAccessibilityService : AccessibilityService() {
    private val exec = Executors.newSingleThreadExecutor()
    private var lastOverlayAlert = 0L

    override fun onServiceConnected() {
        super.onServiceConnected()
        instance = this
        connected.value = true
        // Parental controls: the usage tracker/enforcer must be running as soon as the service is, even if no screen was opened.
        runCatching { ScreenTimeManager.init(applicationContext) }
        runCatching { app.vigil.security.baseline.Baseline.checkSoon(this, app.vigil.security.baseline.Trigger.ACCESSIBILITY_CONNECTED) }
        // Bank pause needs to know who is on the phone, and Protection watch that this access works again.
        runCatching { app.vigil.security.guardian.CallWatch.start(this) { instance?.let { app.vigil.security.guardian.BankPause.front(it) } } }
        runCatching { app.vigil.security.guardian.Guardian.checkSoon(this) }
    }
    override fun onDestroy() { main.removeCallbacks(switchCheck); app.vigil.security.identity.PrivacySwitches.clear(); main.removeCallbacks(screenCheck); main.removeCallbacks(lockCheck); runCatching { app.vigil.security.agent.ControlDriver.onServiceGone(this) }; runCatching { app.vigil.security.guardian.CallWatch.stop(this) }; instance = null; connected.value = false; super.onDestroy() }
    /** The system unbinds when the person turns Vigil's accessibility service off: tell the parent if controls are on. */
    override fun onUnbind(intent: android.content.Intent?): Boolean {
        runCatching { app.vigil.security.parental.ParentalPin.onAccessibilityDisabled() }
        // Also happens for a moment while Vigil updates itself, so the watch waits before it says anything.
        runCatching { app.vigil.security.guardian.Guardian.checkSoon(this) }
        return super.onUnbind(intent)
    }
    override fun onInterrupt() {}

    private val lockPrompt = app.vigil.security.lock.LockPrompt()

    /** Work on another thread: an error there would otherwise close the whole app, and Android then switches this service off. */
    private fun background(label: String, work: () -> Unit) {
        exec.execute { app.vigil.security.core.CrashReporter.guard("Accessibility.$label", work) }
    }

    override fun onAccessibilityEvent(event: AccessibilityEvent) {
        app.vigil.security.core.CrashReporter.guard("Accessibility.event") { handle(event) }
    }

    private val switchCheck = Runnable {
        background("privacy controls") { app.vigil.security.identity.PrivacySwitches.inspect(this) }
    }
    private fun handle(event: AccessibilityEvent) {
        if (app.vigil.security.edition.Edition.FULL && app.vigil.security.identity.PrivacySwitches.active(event.packageName?.toString().orEmpty()) &&
            !main.hasCallbacks(switchCheck)) main.postDelayed(switchCheck,350)

        if (event.eventType == AccessibilityEvent.TYPE_VIEW_SCROLLED) {
            val pkg = event.packageName?.toString() ?: return
            if (pkg != packageName && ScreenWatch.watched(pkg)) queueScreenCheck()
            return
        }
        // Google allows closing settings pages through accessibility only in apps made for parental control or companies.
        if (app.vigil.security.edition.Edition.FULL) runCatching { app.vigil.security.parental.SettingsGuard.onEvent(this, event) }
        when (event.eventType) {
            AccessibilityEvent.TYPE_WINDOWS_CHANGED, AccessibilityEvent.TYPE_WINDOW_STATE_CHANGED -> {
                val L = app.vigil.security.license.Licensing
                if (Prefs.overlayGuard && L.has(app.vigil.security.license.Licensing.Feature.OVERLAY_GUARD)) checkOverlays()
                if (L.has(app.vigil.security.license.Licensing.Feature.APP_LOCK)) checkAppLock(event.packageName?.toString())
                // After the app lock, so the pause is on top and the lock is still there when the person continues.
                runCatching { app.vigil.security.guardian.BankPause.onWindow(this, event) }
                if (L.has(app.vigil.security.license.Licensing.Feature.PARENTAL)) checkScreenTime(event.packageName?.toString())
                if (L.has(app.vigil.security.license.Licensing.Feature.BEHAVIORAL)) recordAppSwitch(event.packageName?.toString())
                checkBrowserUrl(event.packageName?.toString())
            }
            AccessibilityEvent.TYPE_WINDOW_CONTENT_CHANGED -> {
                val pkg = event.packageName?.toString() ?: return
                if (app.vigil.security.edition.Edition.FULL && pkg == "com.android.vending") readPlaySubscriptions()
                checkBrowserUrl(pkg)
            }
        }
        // Mail and message apps, and whatever comes next after the person asked for a check.
        val from = event.packageName?.toString() ?: return
        if (from != packageName && (ScreenWatch.watched(from) || ScreenWatch.armed())) queueScreenCheck()
    }

    private val main = android.os.Handler(android.os.Looper.getMainLooper())
    private var queuedSince = 0L
    private val screenCheck = Runnable {
        queuedSince = 0L
        background("screen") { ScreenWatch.onSettled(this) }
    }

    /**
     * Waits for the screen to stop changing, so the message is read after it has loaded and not while the frame is still
     * empty. A screen that never stops changing is read after 2.5 seconds anyway.
     */
    private fun queueScreenCheck() {
        val now = android.os.SystemClock.uptimeMillis()
        if (queuedSince == 0L) queuedSince = now
        else if (now - queuedSince > 2500) return   // the check already queued runs as it is
        main.removeCallbacks(screenCheck)
        main.postDelayed(screenCheck, 700)
    }

    /** Per-app biometric lock (task #1): the moment a locked app's window comes to the foreground and its
     *  unlock session has expired, draw LockActivity on top of it before any of its content is visible. */
    private fun checkAppLock(pkg: String?) {
        if (pkg != null) { AppLockManager.onForeground(pkg, packageName); lockPrompt.front(pkg, packageName) }
        if (pkg == null || pkg == packageName || pkg !in Prefs.lockedApps || !AppLockManager.needsAuth(pkg)) return
        main.removeCallbacks(lockCheck)
        // Several events for one opening bring up one lock. If the app is still in front without it a moment later, it is locked then.
        val wait = lockPrompt.wait(pkg, android.os.SystemClock.elapsedRealtime())
        if (wait > 0) { main.postDelayed(lockCheck, wait); return }
        startActivity(Intent(this, LockActivity::class.java).putExtra("pkg", pkg).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_EXCLUDE_FROM_RECENTS))
    }

    private val lockCheck = Runnable {
        app.vigil.security.core.CrashReporter.guard("Accessibility.lock") {
            // With the lock on screen this is Vigil itself, and nothing happens.
            if (app.vigil.security.license.Licensing.has(app.vigil.security.license.Licensing.Feature.APP_LOCK)) checkAppLock(rootInActiveWindow?.packageName?.toString())
        }
    }

    /** Parental controls (task #17): a package that is blocked right now (limit hit, bedtime, not approved...) is bounced Home. */
    private fun checkScreenTime(pkg: String?) {
        if (pkg == null || pkg == packageName) return
        val blockReason = ScreenTimeManager.shouldBlock(pkg) ?: return
        ScreenTimeManager.noteBlocked(pkg, blockReason) // records in UsageDatabase + notifies, de-bounced
        performGlobalAction(GLOBAL_ACTION_HOME)
    }

    private var lastSwitchPkg = ""

    /** Feeds real app-switch events to the behavioral-biometrics collector (usage-pattern features). */
    private fun recordAppSwitch(pkg: String?) {
        if (pkg == null || pkg == packageName || pkg == lastSwitchPkg || !Prefs.behavioralEnabled) return
        lastSwitchPkg = pkg
        runCatching { BehavioralCollector.recordAppSwitch(pkg, AppCategoryManager.getCategory(pkg).name) }
    }

    private var lastBrowserCheck = 0L
    private var lastBrowserBlock = "" to 0L

    /** Parental web filter: reads the address bar of common browsers and sends blocked sites Home. */
    private fun checkBrowserUrl(pkg: String?) {
        if (pkg == null) return
        val barIds = BROWSER_URL_BARS[pkg] ?: return
        if (!ContentFilter.isActive()) return
        val now = System.currentTimeMillis()
        if (now - lastBrowserCheck < 600) return
        lastBrowserCheck = now
        val root = rootInActiveWindow ?: return
        background("browser") {
            val url = barIds.firstNotNullOfOrNull { id ->
                runCatching { root.findAccessibilityNodeInfosByViewId(id)?.firstOrNull()?.text?.toString() }.getOrNull()?.takeIf { it.isNotBlank() }
            } ?: return@background
            val verdict = ContentFilter.checkUrl(url) ?: return@background
            val t = System.currentTimeMillis()
            if (lastBrowserBlock.first == url && t - lastBrowserBlock.second < 3000) { performGlobalAction(GLOBAL_ACTION_HOME); return@background }
            lastBrowserBlock = url to t
            Notifier.alert(this, "Website blocked", "$verdict: ${url.take(60)}", Severity.LOW, route = "links")
            performGlobalAction(GLOBAL_ACTION_HOME)
        }
    }

    private var sensitiveFg = ""
    private var sensitiveSince = 0L
    private val flaggedThisVisit = HashSet<String>()

    /**
     * A real overlay attack is a window from an app allowed to "draw over other apps" that covers a big part of a banking
     * or wallet app, usually the moment it opens. Split-screen, picture-in-picture, chat bubbles, keyboards and system
     * panels are not attacks, so only those windows count: drawn over other apps by a non-system app that holds that
     * permission, covering at least 30% of the screen, and appearing within 5 seconds of the sensitive app opening
     * (or covering most of the screen, or taking the keyboard, at any time). What counts is decided in [OverlayRules].
     */
    private fun checkOverlays() {
        val wins = (runCatching { windows }.getOrNull() ?: return).map { w ->
            val r = android.graphics.Rect().also { w.getBoundsInScreen(it) }
            // "Draw over other apps" windows are reported as system windows.
            val kind = when (w.type) { AccessibilityWindowInfo.TYPE_APPLICATION -> SeenWindow.Kind.APP; AccessibilityWindowInfo.TYPE_SYSTEM -> SeenWindow.Kind.OVER; else -> SeenWindow.Kind.OTHER }
            SeenWindow(kind, w.layer, w.isActive || w.isFocused, w.isFocused, w.isInPictureInPictureMode, r.left, r.top, r.right, r.bottom) { w.root?.packageName?.toString() }
        }
        val ime by lazy { runCatching { getSystemService(android.view.inputmethod.InputMethodManager::class.java).inputMethodList.map { it.packageName }.toSet() }.getOrDefault(emptySet()) }
        fun stranger(p: String) = p != packageName && p != "android" && !p.startsWith("com.android.systemui") && p !in ime && !isSystemApp(p) && canDrawOverlays(p) && p !in Prefs.trustedApps
        val sensitive = Prefs.sensitiveApps + packageName
        val target = OverlayRules.target(wins, sensitive, ::stranger) ?: return
        val fg = target.pkg ?: return
        val now = System.currentTimeMillis()
        if (fg !in sensitive) { sensitiveFg = ""; return }
        if (fg != sensitiveFg) { sensitiveFg = fg; sensitiveSince = now; flaggedThisVisit.clear() }
        val suspects = OverlayRules.suspects(wins, target, now - sensitiveSince, ::stranger).filter { it.pkg !in flaggedThisVisit }
        if (suspects.isEmpty()) return
        if (now - lastOverlayAlert < 8000) return
        lastOverlayAlert = now
        suspects.forEach { flaggedThisVisit += it.pkg }
        val pkgs = suspects.map { it.pkg }
        val who = pkgs.joinToString(", ") { appLabel(it) }
        val pct = (suspects.maxOf { it.cover } * 100).toInt().coerceAtMost(100)
        EventLog.add(EventKind.OVERLAY, Severity.CRITICAL, "Overlay detected over ${appLabel(fg)}",
            "$who drew a window over ${pct}% of ${appLabel(fg)} using \"draw over other apps\". ${if (suspects.any { it.typing }) "It also took the keyboard. " else ""}This is how screen-overlay malware captures PINs and passwords.", pkgs.first(), 1f, pkgs)
        val home = Prefs.overlayGuard && runCatching { performGlobalAction(GLOBAL_ACTION_HOME) }.getOrDefault(false)
        val action = if (home) "ShieldLark requested the home screen." else "Leave this screen before entering sensitive information."
        Notifier.alert(this, "Overlay detected", "$who drew a window over ${appLabel(fg)}. $action Review it in the Privacy dashboard.", Severity.CRITICAL, route = "privacy")
    }

    private fun isSystemApp(pkg: String): Boolean = runCatching {
        val ai = packageManager.getApplicationInfo(pkg, 0)
        (ai.flags and (android.content.pm.ApplicationInfo.FLAG_SYSTEM or android.content.pm.ApplicationInfo.FLAG_UPDATED_SYSTEM_APP)) != 0
    }.getOrDefault(false)

    private fun canDrawOverlays(pkg: String): Boolean = runCatching {
        val uid = packageManager.getApplicationInfo(pkg, 0).uid
        val ops = getSystemService(android.app.AppOpsManager::class.java)
        ops.unsafeCheckOpNoThrow(android.app.AppOpsManager.OPSTR_SYSTEM_ALERT_WINDOW, uid, pkg) == android.app.AppOpsManager.MODE_ALLOWED
    }.getOrDefault(true)   // can't tell: let the size and timing checks decide

    private var lastPlayRead = 0L

    /** The owner is looking at Google Play: if it is the subscriptions page, its rows are noted. Nothing is pressed. */
    private fun readPlaySubscriptions() {
        val now = System.currentTimeMillis()
        if (now - lastPlayRead < 2500 || !app.vigil.security.ai.Subscriptions.enabled(this)) return
        lastPlayRead = now
        val root = rootInActiveWindow ?: return
        background("subscriptions") {
            val words = StringBuilder().also { collectText(root, it, 0) }.toString()
            app.vigil.security.money.MoneySources.screen(applicationContext, words.lines())
        }
    }

    private fun collectText(n: AccessibilityNodeInfo?, sb: StringBuilder, depth: Int) {
        if (n == null || depth > 40 || sb.length > 20000) return
        n.text?.let { sb.append(it).append('\n') }
        n.contentDescription?.let { sb.append(it).append('\n') }
        for (i in 0 until n.childCount) collectText(n.getChild(i), sb, depth + 1)
    }

    private fun appLabel(pkg: String) = runCatching { packageManager.getApplicationLabel(packageManager.getApplicationInfo(pkg, 0)).toString() }.getOrDefault(pkg)

    companion object {
        val connected = MutableStateFlow(false)
        /** True when opened emails are read on screen, so notification previews don't need to raise alerts. */
        fun readsOpenEmails() = connected.value && Prefs.emailScreenScan
        @Volatile private var instance: VigilAccessibilityService? = null

        /** The connected service, for phone control (agent/ControlDriver). */
        internal fun current(): VigilAccessibilityService? = instance

        /** Sends the user to the home screen through the running service. False when the service is not connected. */
        fun lockScreen(): Boolean = instance?.performGlobalAction(AccessibilityService.GLOBAL_ACTION_LOCK_SCREEN) ?: false
        fun bounceHome(): Boolean = instance?.performGlobalAction(AccessibilityService.GLOBAL_ACTION_HOME) ?: false

        /** Address-bar view ids of the common browsers (view-id based, so it works without reading page content). */
        private val BROWSER_URL_BARS = mapOf(
            "com.android.chrome" to listOf("com.android.chrome:id/url_bar"),
            "com.chrome.beta" to listOf("com.chrome.beta:id/url_bar"),
            "com.brave.browser" to listOf("com.brave.browser:id/url_bar"),
            "com.microsoft.emmx" to listOf("com.microsoft.emmx:id/url_bar"),
            "com.sec.android.app.sbrowser" to listOf("com.sec.android.app.sbrowser:id/location_bar_edit_text"),
            "org.mozilla.firefox" to listOf("org.mozilla.firefox:id/mozac_browser_toolbar_url_view", "org.mozilla.firefox:id/url_bar_title"),
            "com.opera.browser" to listOf("com.opera.browser:id/url_field"),
            "com.duckduckgo.mobile.android" to listOf("com.duckduckgo.mobile.android:id/omnibarTextInput"),
        )
    }
}
