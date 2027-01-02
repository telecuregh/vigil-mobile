package app.vigil.security

import android.app.Instrumentation
import android.content.Intent
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.os.Build
import android.os.Bundle
import android.os.SystemClock
import android.provider.Settings
import app.vigil.security.core.Prefs
import app.vigil.security.iot.HomeGuardian
import app.vigil.security.iot.HomeRadio
import app.vigil.security.iot.WifiIssue
import app.vigil.security.iot.HomeWifi
import app.vigil.security.license.Licensing
import app.vigil.security.ui.MainActivity
import kotlinx.coroutines.runBlocking

/** Virtual Wi-Fi only. Never enable monitoring, start device discovery, or create a license. */
internal fun Instrumentation.checkHomeWifi(expected: String, log: Bundle) {
    val ctx = targetContext
    check(ctx.packageName.endsWith(".debug") && Build.HARDWARE.startsWith("ranchu"))
    check(Settings.Global.getInt(ctx.contentResolver, Settings.Global.AIRPLANE_MODE_ON) == 1)
    check(!Licensing.paid && HomeGuardian.load(ctx) == null)
    val before = Prefs.onboarded
    var activity: MainActivity? = null
    try {
        val screen = startActivitySync(Intent(ctx, MainActivity::class.java)
            .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)) as MainActivity
        activity = screen
        val r = PhoneRobot(this,screen)
        r.show("setup_home")
        r.waitFor("Choose current Wi-Fi", 16000)
        val cm = ctx.getSystemService(ConnectivityManager::class.java)
        val caps = cm.getNetworkCapabilities(cm.activeNetwork)
        val active = caps?.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) == true
        val actual = runBlocking { HomeRadio.identify(ctx) }
        fun status(s: String) = sendStatus(1, Bundle().apply { putString("wifi",s) })
        status("activeWifi=$active, result=" + ((actual as? WifiIssue)?.name ?: "identified"))
        fun capture(label: String) {
            if (!ctx.cacheDir.resolve("capture-qa").exists()) return
            Thread.sleep(300)
            lateinit var shot: android.graphics.Bitmap
            runOnMainSync {
                val root = screen.window.decorView.findViewById<android.view.View>(android.R.id.content)
                shot = android.graphics.Bitmap.createBitmap(root.width, root.height, android.graphics.Bitmap.Config.ARGB_8888)
                root.draw(android.graphics.Canvas(shot))
            }
            ctx.cacheDir.resolve("qa-wifi-$label.png").outputStream().use {
                check(shot.compress(android.graphics.Bitmap.CompressFormat.PNG,100,it))
            }
            shot.recycle()
        }
        fun confirmed() {
            r.waitFor("Save this access point?",15000)
            r.waitFor("AndroidWifi")
            val current = runBlocking { HomeRadio.current(ctx) }
            check(current?.label == "AndroidWifi" && current.label !in current.toString())
            check(runBlocking { HomeRadio.current(ctx) } == current)
            r.tap("Cancel")
            status("Identified virtual access point twice and cancelled")
        }
        r.tap("Choose current Wi-Fi")
        when (expected) {
            "connected" -> {
                check(active && actual is HomeWifi)
                confirmed()
            }
            "locationOff" -> {
                check(active && actual == WifiIssue.LOCATION_OFF)
                r.waitFor("Turn on Location so Android can share your Wi-Fi name.")
                capture("location")
                r.tap("Open Location settings")
                val until = SystemClock.elapsedRealtime()+8000
                while (uiAutomation.rootInActiveWindow?.packageName?.toString() != "com.android.settings") {
                    check(SystemClock.elapsedRealtime()<until) { "Location settings did not open" }
                    Thread.sleep(100)
                }
                status("Location settings opened")
                // The runner restores the test phone's location toggle and presses Android Back.
                confirmed()
            }
            "wifiOff" -> {
                check(!active && actual == WifiIssue.OFF)
                r.waitFor("Turn on Wi-Fi and connect to your home network.")
                r.waitFor("Open Wi-Fi settings")
                check(r.nodes().none { r.label(it) == "Save and enable" })
            }
            "approximate", "denied" -> {
                check(active && actual == WifiIssue.PRECISE)
                r.waitFor("Open app settings",10000)
                r.waitFor("In Permissions, allow Location while using ShieldLark and turn on precise location.")
                check(r.nodes().none { r.label(it) == "Save and enable" })
                capture("permission")
                r.tap("Open app settings")
                val until = SystemClock.elapsedRealtime()+8000
                while (uiAutomation.rootInActiveWindow?.packageName?.toString() != "com.android.settings") {
                    check(SystemClock.elapsedRealtime()<until) { "App settings did not open" }
                    Thread.sleep(100)
                }
                status("App settings opened")
                check(uiAutomation.performGlobalAction(android.accessibilityservice.AccessibilityService.GLOBAL_ACTION_BACK))
                r.waitFor("Open app settings",9000)
            }
            else -> error("Unknown Wi-Fi test")
        }
        check(HomeGuardian.status.value.home == null && !Licensing.paid)
    } finally {
        activity?.let { runOnMainSync { it.finish() } }
        Prefs.onboarded = before
    }
}
