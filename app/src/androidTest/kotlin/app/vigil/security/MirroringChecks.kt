package app.vigil.security

import android.app.Instrumentation
import android.content.Intent
import android.graphics.Bitmap
import android.net.ConnectivityManager
import android.os.Build
import android.os.Bundle
import android.os.SystemClock
import android.provider.Settings
import android.view.ViewTreeObserver
import android.view.WindowManager
import android.view.accessibility.AccessibilityNodeInfo
import androidx.activity.compose.setContent
import androidx.compose.runtime.SideEffect
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.lifecycle.Lifecycle
import androidx.navigation.NavHostController
import androidx.navigation.compose.rememberNavController
import app.vigil.security.core.Prefs
import app.vigil.security.i18n.tr
import app.vigil.security.license.Licensing
import app.vigil.security.ui.MainActivity
import app.vigil.security.ui.PrivateContent
import app.vigil.security.ui.Root
import app.vigil.security.ui.go
import app.vigil.security.ui.theme.VigilTheme

/** Only on a disposable offline emulator. Inspect system captures in memory, never persist them. */
internal fun Instrumentation.checkMirroring(log: Bundle) {
    val ctx = targetContext
    check(ctx.packageName.endsWith(".debug") && Build.HARDWARE.startsWith("ranchu"))
    check(Settings.Global.getInt(ctx.contentResolver, Settings.Global.AIRPLANE_MODE_ON, 0) == 1)
    check(ctx.getSystemService(ConnectivityManager::class.java)?.activeNetwork == null && !Licensing.paid)
    val before = Prefs.onboarded
    var activity: MainActivity? = null
    try {
        Prefs.onboarded = false
        val screen = startActivitySync(Intent(ctx, MainActivity::class.java)
            .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)) as MainActivity
        activity = screen
        fun control(text: String): AccessibilityNodeInfo {
            val label = tr(text)
            fun find(n: AccessibilityNodeInfo?): AccessibilityNodeInfo? {
                if (n == null || n.packageName != ctx.packageName) return null
                if (n.text?.toString() == label || n.contentDescription?.toString() == label) return n
                for (i in 0 until n.childCount) find(n.getChild(i))?.let { return it }
                return null
            }
            val until = SystemClock.uptimeMillis() + 15000
            do {
                if (Build.VERSION.SDK_INT >= 33) uiAutomation.clearCache()
                find(uiAutomation.rootInActiveWindow)?.let { return it }
                Thread.sleep(100)
            } while (SystemClock.uptimeMillis() < until)
            error("Missing control: $text")
        }
        fun click(text: String) {
            val target = generateSequence(control(text)) { it.parent }.first { it.isClickable }
            check(target.performAction(AccessibilityNodeInfo.ACTION_CLICK))
        }
        fun secure() = screen.window.attributes.flags and WindowManager.LayoutParams.FLAG_SECURE != 0
        var navigator: NavHostController? = null
        fun verify(label: String, expectSecure: Boolean, route: String? = null) {
            // A screen may have resumed before the outgoing surface has finished drawing.
            val until = SystemClock.uptimeMillis() + 15000
            var stable = 0
            var details = ""
            do {
                Thread.sleep(80)
                runOnMainSync {
                    val current = navigator?.currentBackStackEntry
                    val arrived = route == null || (current != null && current.destination.route == route &&
                        current.lifecycle.currentState == Lifecycle.State.RESUMED)
                    details = "secure=${secure()} focus=${screen.hasWindowFocus()} arrived=$arrived " +
                        "visible=${navigator?.visibleEntries?.value?.map { it.destination.route }} ${screen.capture.stateForTest()}"
                    stable = if (arrived && secure() == expectSecure && screen.hasWindowFocus() &&
                        screen.window.decorView.filterTouchesWhenObscured) stable + 1 else 0
                }
            } while (stable < 3 && SystemClock.uptimeMillis() < until)
            check(stable == 3) { "Window protection did not settle at $label expected=$expectSecure $details" }
            // View.draw() bypasses Android's screen-capture policy. Use the display compositor.
            val shot = checkNotNull(uiAutomation.takeScreenshot()) { "No display capture at $label" }
            try {
                val pixels = if (shot.config == Bitmap.Config.HARDWARE)
                    checkNotNull(shot.copy(Bitmap.Config.ARGB_8888, false)) else shot
                try {
                    // Ignore status and navigation bars, which Android may draw over protected apps.
                    val blank = (1..9).all { i -> (1..9).all { j ->
                        (pixels.getPixel(i * pixels.width / 10, j * pixels.height / 10) and 0xffffff) == 0
                    } }
                    check(blank == expectSecure) { "Unexpected system capture at $label (blank=$blank)" }
                } finally { if (pixels !== shot) pixels.recycle() }
            } finally { shot.recycle() }
            sendStatus(1, Bundle().apply { putString("mirroring", "$label secure=$expectSecure") })
        }

        // Exercise the real startup composition and the phone-number form on the same route.
        control("Choose protections now")
        verify("welcome", false)
        click("Choose protections now")
        control("Hide setup options")
        verify("setup options", true)
        click("Hide setup options")
        control("Choose protections now")
        verify("welcome after collapse", false)
        click("Continue without permissions")
        control("Account and more")
        verify("first home", false)

        // Reuse the actual navigation graph and window with access to the test controller.
        val owners = mutableIntStateOf(0)
        runOnMainSync {
            screen.setContent {
                val nav = rememberNavController()
                SideEffect { navigator = nav }
                VigilTheme {
                    Root(remember { mutableStateOf(null) }, remember { mutableStateOf(null) }, nav)
                    if (owners.intValue >= 1) PrivateContent()
                    if (owners.intValue >= 2) PrivateContent()
                }
            }
        }
        verify("home", false, "home")
        for (count in listOf(2, 1, 0)) {
            runOnMainSync { owners.intValue = count }
            verify("private overlays $count", count > 0, "home")
        }
        val nav = checkNotNull(navigator)
        for (route in listOf("scan", "protect", "cases", "assistant", "vault_hub", "settings", "email", "payment")) {
            val expectSecure = route !in setOf("scan", "protect")
            var blockedBeforeFirstFrame = false
            runOnMainSync {
                nav.go(route)
                blockedBeforeFirstFrame = secure()
            }
            check(!expectSecure || blockedBeforeFirstFrame) { "Missing protection on entry to $route" }
            verify(route, expectSecure, route)
            var leaked = false
            val observer = ViewTreeObserver.OnPreDrawListener {
                if (expectSecure && !secure() && nav.visibleEntries.value.any { it.destination.route == route }) leaked = true
                true
            }
            runOnMainSync {
                screen.window.decorView.viewTreeObserver.addOnPreDrawListener(observer)
                nav.popBackStack()
            }
            try {
                verify("home after $route", false, "home")
            } finally {
                runOnMainSync { screen.window.decorView.viewTreeObserver.removeOnPreDrawListener(observer) }
            }
            check(!leaked) { "Screen capture permitted while $route still visible" }
        }
        log.putString("mirroring", "Welcome, setup, Home, Scan, Protect, private destinations, overlays and Back passed")
    } finally {
        activity?.let { runOnMainSync { it.finish() } }
        Prefs.onboarded = before
    }
}
