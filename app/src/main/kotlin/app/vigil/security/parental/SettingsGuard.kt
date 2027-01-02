package app.vigil.security.parental

import android.accessibilityservice.AccessibilityService
import android.os.SystemClock
import android.view.accessibility.AccessibilityEvent
import android.view.accessibility.AccessibilityNodeInfo
import app.vigil.security.VigilApp
import app.vigil.security.antitheft.DeviceAdmin
import app.vigil.security.core.CrashReporter
import app.vigil.security.core.Notifier
import app.vigil.security.vpnguard.NetworkFilter
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean

/**
 * While controls are on, sends the phone Home from the few Android pages that switch Vigil itself off, and says how a
 * parent can open them. Which pages is decided by [SettingsPageRules]; everything else in Settings stays usable.
 *
 * Google Play allows an accessibility service to do this only for a parental control app a parent has authorized, so it
 * runs only with a parental PIN set and controls on, and the parent can switch it off. It can't be complete: a child can
 * start the phone in safe mode or reset it, and the screen says so.
 */
object SettingsGuard {
    private const val OPEN_MS = 5 * 60_000L
    private const val MAX_TEXTS = 80
    private const val MAX_NODES = 250
    private val exec = Executors.newSingleThreadExecutor()
    private val busy = AtomicBoolean(false)
    private var lastRead = 0L
    private var lastNotice = 0L
    @Volatile private var openUntil = 0L

    /** True once the accessibility service has really passed an event here, so the screen never claims a guard that isn't running. */
    @Volatile var attached = false
        private set

    /** The parent, past the PIN, is going to change something in Android settings. */
    fun allowForAWhile() { openUntil = SystemClock.elapsedRealtime() + OPEN_MS }
    fun closeAgain() { openUntil = 0 }
    fun openMsLeft(): Long = (openUntil - SystemClock.elapsedRealtime()).coerceAtLeast(0)

    /** Called for every accessibility event, so everything but the two cheap tests happens on another thread. */
    fun onEvent(service: AccessibilityService, event: AccessibilityEvent) {
        attached = true
        if (!ParentalWatch.guardSettings) return
        val pkg = event.packageName?.toString() ?: return
        if (pkg !in SettingsPageRules.PACKAGES || openMsLeft() > 0) return
        val opened = event.eventType == AccessibilityEvent.TYPE_WINDOW_STATE_CHANGED
        val now = SystemClock.elapsedRealtime()
        if (!opened && now - lastRead < 400) return      // pages also draw in small steps: look again, but not at every step
        lastRead = now
        if (opened) activity = pkg to event.className?.toString().orEmpty()
        if (!busy.compareAndSet(false, true)) return
        exec.execute {
            try {
                // A page that just opened is often still empty: look now and once more when it has been drawn.
                if (!look(service, pkg) && opened) { Thread.sleep(350); look(service, pkg) }
            } catch (t: Throwable) { CrashReporter.recordCaught("SettingsGuard", t) } finally { busy.set(false) }
        }
    }

    // The class name comes only with the "window opened" event, and is needed for the redraws that follow it.
    @Volatile private var activity = "" to ""

    private fun look(service: AccessibilityService, pkg: String): Boolean {
        val root = service.rootInActiveWindow ?: return false
        if (root.packageName?.toString() != pkg) return false
        val texts = ArrayList<ScreenText>(); val seen = intArrayOf(0)
        collect(root, texts, seen, 0)
        val page = ScreenPage(pkg, activity.takeIf { it.first == pkg }?.second.orEmpty(), root.window?.title?.toString(), texts)
        val vpn = NetworkFilter.now().holdsVpn     // also while there is no network: "Disconnect" would end the guard for good
        val hit = SettingsPageRules.recognize(page, names(service), DeviceAdmin.isActive(service), vpn) ?: return false
        if (openMsLeft() > 0) return true
        service.performGlobalAction(AccessibilityService.GLOBAL_ACTION_HOME)
        ParentalWatch.record(ParentEvent.SETTINGS_OPENED)
        val now = SystemClock.elapsedRealtime()
        if (lastNotice == 0L || now - lastNotice > 5_000) {
            lastNotice = now
            Notifier.alert(service, "Ask a parent to open this", "Parental controls closed ${hit.what}. A parent can open it: in ShieldLark, go to Parental Controls, enter the PIN and tap \"Open ShieldLark's Android settings\".",
                VigilApp.CH_PARENTAL, route = "parental", id = app.vigil.security.core.NoticeIds.SETTINGS_GUARD)
        }
        return true
    }

    /** What Android calls Vigil on its own pages. */
    private fun names(service: AccessibilityService): Set<String> = setOf("ShieldLark", service.applicationInfo.loadLabel(service.packageManager).toString())

    /** Texts from the top of the page down. Nothing read here is kept or logged. */
    private fun collect(n: AccessibilityNodeInfo?, out: MutableList<ScreenText>, seen: IntArray, depth: Int) {
        if (n == null || depth > 30 || out.size >= MAX_TEXTS || seen[0]++ > MAX_NODES) return
        val t = n.text?.toString()?.takeIf { it.isNotBlank() }
        val id = n.viewIdResourceName.orEmpty()
        if (t != null || id.isNotEmpty()) out += ScreenText(t?.take(80).orEmpty(), id, n.isEditable)
        for (i in 0 until n.childCount) collect(n.getChild(i), out, seen, depth + 1)
    }
}
