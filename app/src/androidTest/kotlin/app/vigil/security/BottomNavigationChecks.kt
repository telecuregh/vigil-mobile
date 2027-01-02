package app.vigil.security

import android.app.Instrumentation
import android.content.Intent
import android.graphics.Rect
import android.net.ConnectivityManager
import android.os.Build
import android.os.Bundle
import android.os.SystemClock
import android.provider.Settings
import android.view.InputDevice
import android.view.MotionEvent
import android.view.accessibility.AccessibilityNodeInfo
import androidx.activity.compose.setContent
import androidx.compose.runtime.SideEffect
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.lifecycle.Lifecycle
import androidx.navigation.NavHostController
import androidx.navigation.compose.rememberNavController
import app.vigil.security.core.Prefs
import app.vigil.security.license.Licensing
import app.vigil.security.ui.*
import app.vigil.security.ui.theme.VigilTheme

/** Exercise the real Scaffold and NavHost. Inject touch events, not accessibility click actions. */
internal fun Instrumentation.checkBottomNavigation(log: Bundle) {
    val ctx = targetContext
    check(ctx.packageName.endsWith(".debug") && Build.HARDWARE.startsWith("ranchu"))
    check(Settings.Global.getInt(ctx.contentResolver, Settings.Global.AIRPLANE_MODE_ON) == 1)
    check(ctx.getSystemService(ConnectivityManager::class.java)?.activeNetwork == null && !Licensing.paid)
    val before = Prefs.onboarded
    Prefs.onboarded = true
    var activity: MainActivity? = null
    try {
        val screen = startActivitySync(Intent(ctx, MainActivity::class.java)
            .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)) as MainActivity
        activity = screen
        lateinit var nav: NavHostController
        runOnMainSync {
            screen.setContent {
                val navigator = rememberNavController()
                SideEffect { nav = navigator }
                VigilTheme { Root(remember { mutableStateOf(null) }, remember { mutableStateOf(null) }, navigator) }
            }
        }
        fun stage(s: String) = sendStatus(1, Bundle().apply { putString("navigation", s) })
        fun await(route: String, ms: Long = 9000) {
            val until = SystemClock.uptimeMillis() + ms
            var actual: String? = null
            do {
                Thread.sleep(60)
                var resumed = false
                runOnMainSync {
                    val entry = nav.currentBackStackEntry
                    actual = entry?.destination?.route
                    resumed = entry?.lifecycle?.currentState == Lifecycle.State.RESUMED
                }
                if (actual == route && resumed) return
            } while (SystemClock.uptimeMillis() < until)
            error("Expected $route after one tap, found $actual")
        }
        fun bar(diagnose: Boolean = false): Map<String, Pair<Rect, Boolean>> {
            if (Build.VERSION.SDK_INT >= 33) uiAutomation.clearCache()
            val result = mutableMapOf<String,Pair<Rect,Boolean>>()
            fun visit(n: AccessibilityNodeInfo?) {
                if (n == null) return
                if (diagnose && (n.isClickable || n.isSelected || n.parent == null)) {
                    val rect = Rect().also { n.getBoundsInScreen(it) }
                    stage("target " + n.packageName + " " + rect + " " + (n.text ?: n.contentDescription)?.toString()?.take(48))
                }
                if (n.packageName != ctx.packageName) return
                val tab = DESTS.find { it.label == n.text?.toString() || it.label == n.contentDescription?.toString() }
                if (tab != null) {
                    val target = generateSequence(n) { it.parent }.firstOrNull { it.isClickable || it.isSelected }
                    if (target != null) {
                        val bounds = Rect().also { target.getBoundsInScreen(it) }
                        if (bounds.centerY() > (result[tab.route]?.first?.centerY() ?: 0)) {
                            result[tab.route] = bounds to target.isSelected
                        }
                    }
                }
                for (i in 0 until n.childCount) visit(n.getChild(i))
            }
            visit(uiAutomation.rootInActiveWindow)
            return result
        }
        fun touch(x: Float, y: Float) {
            val down = SystemClock.uptimeMillis()
            for (action in listOf(MotionEvent.ACTION_DOWN, MotionEvent.ACTION_UP)) {
                val event = MotionEvent.obtain(down, SystemClock.uptimeMillis(), action,x,y,0)
                event.source = InputDevice.SOURCE_TOUCHSCREEN
                try { check(uiAutomation.injectInputEvent(event,true)) } finally { event.recycle() }
                if (action == MotionEvent.ACTION_DOWN) Thread.sleep(36)
            }
        }
        await("home",20000)
        waitForIdleSync()
        Thread.sleep(500)
        var tabs = bar()
        val limit = SystemClock.uptimeMillis() + 6000
        while (tabs.size != DESTS.size && SystemClock.uptimeMillis() < limit) {
            Thread.sleep(200)
            tabs = bar()
        }
        if (tabs.size != DESTS.size) bar(true)
        if (ctx.cacheDir.resolve("capture-qa").exists()) {
            lateinit var shot: android.graphics.Bitmap
            runOnMainSync {
                val root = screen.window.decorView.findViewById<android.view.View>(android.R.id.content)
                shot = android.graphics.Bitmap.createBitmap(root.width,root.height,android.graphics.Bitmap.Config.ARGB_8888)
                root.draw(android.graphics.Canvas(shot))
            }
            ctx.cacheDir.resolve("qa-tap.png").outputStream().use { out ->
                check(shot.compress(android.graphics.Bitmap.CompressFormat.PNG, 100, out))
            }
            shot.recycle()
        }
        stage("Bottom targets $tabs")
        check(tabs.size == DESTS.size)
        val density = ctx.resources.displayMetrics.density
        tabs.values.forEach { (bounds, _) -> check(bounds.width() >= 48*density && bounds.height() >= 48*density) }
        val order = DESTS.map { tabs.getValue(it.route).first }
        check(order.zipWithNext().all { (a,b) -> a.right == b.left || a.left == b.right }) { "Dead space between tabs: $order" }
        fun press(route: String, fx: Float = 0.5f, fy: Float = 0.35f) {
            val rect = tabs.getValue(route).first
            touch(rect.left + rect.width()*fx, rect.top + rect.height()*fy)
        }
        fun tap(route: String, fx: Float = 0.5f, fy: Float = 0.35f) {
            press(route,fx,fy)
            await(route)
            val deadline = SystemClock.uptimeMillis()+2500
            var selected = bar().filterValues { it.second }.keys
            while (selected != setOf(route) && SystemClock.uptimeMillis() < deadline) {
                Thread.sleep(60)
                selected = bar().filterValues { it.second }.keys
            }
            check(selected == setOf(route)) { "Wrong highlighted tab after $route: $selected" }
        }
        fun detail(route: String) {
            runOnMainSync { nav.go(route) }
            await(route)
        }
        val loop = listOf("scan","assistant","cases","protect","home")
        for ((x,y) in listOf(0.5f to 0.30f, 0.5f to 0.74f, 0.02f to 0.90f, 0.98f to 0.13f)) {
            for (route in loop) tap(route,x,y)
            stage("All five at $x,$y")
        }
        tap("scan")
        detail("brokers")
        check(bar().filterValues { it.second }.keys == setOf("scan")) { "Scan lost its highlight on brokers" }
        tap("scan")
        stage("Scan from broker search")
        tap("protect")
        detail("links")
        check(bar().filterValues { it.second }.keys == setOf("protect")) { "Protect lost its highlight on links" }
        tap("protect")
        stage("Protect from link detail")
        tap("scan")
        detail("links")
        tap("cases")
        tap("scan")
        stage("Returning to Scan after switching from a detail")
        detail("privacy_activity")
        tap("home")
        tap("cases")
        detail("detective")
        tap("cases")
        tap("assistant")
        tap("home")
        for (route in loop + listOf("scan","protect","cases")) {
            press(route)
            Thread.sleep(55)
        }
        await("cases")
        var original: androidx.navigation.NavBackStackEntry? = null
        runOnMainSync { original = nav.currentBackStackEntry }
        tap("cases")
        runOnMainSync { check(nav.currentBackStackEntry === original) { "Re-tap recreated the selected tab" } }
        runOnMainSync { screen.onBackPressedDispatcher.onBackPressed() }
        await("home")
        check(!Licensing.paid)
        log.putString("navigation", "Passed icon, label, edges, details, rapid taps, reselect and Back")
    } finally {
        activity?.let { runOnMainSync { it.finish() } }
        Prefs.onboarded = before
    }
}
