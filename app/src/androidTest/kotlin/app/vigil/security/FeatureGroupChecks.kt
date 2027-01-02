package app.vigil.security

import android.accessibilityservice.AccessibilityService
import android.app.Instrumentation
import android.content.Intent
import android.graphics.Rect
import android.net.ConnectivityManager
import android.os.Build
import android.os.Bundle
import android.os.SystemClock
import android.provider.Settings
import android.view.accessibility.AccessibilityNodeInfo
import app.vigil.security.core.Prefs
import app.vigil.security.license.Licensing
import app.vigil.security.ui.MainActivity
import app.vigil.security.ui.screens.protectionCenters
import kotlin.math.abs

/** Run through the actual app on an isolated test phone, without granting permissions or changing plans. */
internal fun Instrumentation.checkFeatureGroups(log: Bundle) {
    val ctx = targetContext
    check(ctx.packageName.endsWith(".debug") && Build.HARDWARE.startsWith("ranchu"))
    check(Settings.Global.getInt(ctx.contentResolver, Settings.Global.AIRPLANE_MODE_ON) == 1)
    check(ctx.getSystemService(ConnectivityManager::class.java)?.activeNetwork == null && !Licensing.paid)
    val shortcuts = ctx.getSharedPreferences("home_tools", android.content.Context.MODE_PRIVATE)
    val oldFocus = shortcuts.getString("focus", null)
    val before = Prefs.onboarded
    Prefs.onboarded = true
    var activity: MainActivity? = null
    try {
        val screen = startActivitySync(Intent(ctx, MainActivity::class.java)
            .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)) as MainActivity
        activity = screen
        val r = PhoneRobot(this,screen,hostComponents = false)
        fun stage(label: String) = sendStatus(1, Bundle().apply { putString("group",label) })
        fun capture(label: String) {
            if (!ctx.cacheDir.resolve("capture-qa").exists()) return
            Thread.sleep(350)
            lateinit var shot: android.graphics.Bitmap
            runOnMainSync {
                val root = screen.window.decorView.findViewById<android.view.View>(android.R.id.content)
                shot = android.graphics.Bitmap.createBitmap(root.width,root.height,android.graphics.Bitmap.Config.ARGB_8888)
                root.draw(android.graphics.Canvas(shot))
            }
            ctx.cacheDir.resolve("qa-group-$label.png").outputStream().use {
                check(shot.compress(android.graphics.Bitmap.CompressFormat.PNG, 100, it))
            }
            shot.recycle()
        }
        fun withinList(n: AccessibilityNodeInfo) = generateSequence(n.parent) { it.parent }.any { it.isScrollable }
        fun rect(n: AccessibilityNodeInfo) = Rect().also { n.getBoundsInScreen(it) }
        fun groupNode(label: String) = r.nodes().firstOrNull { r.label(it) == label && withinList(it) && it.isVisibleToUser }
        fun locate(label: String): AccessibilityNodeInfo {
            repeat(7) {
                groupNode(label)?.let { return it }
                val column = r.nodes().firstOrNull { it.isScrollable && rect(it).height() > 200 }
                if (column != null) column.performAction(AccessibilityNodeInfo.ACTION_SCROLL_FORWARD)
                Thread.sleep(470)
            }
            error("Missing group $label")
        }
        fun press(n: AccessibilityNodeInfo) {
            val control = generateSequence(n) { it.parent }.first { it.isClickable && it.isEnabled }
            check(control.performAction(AccessibilityNodeInfo.ACTION_CLICK))
            waitForIdleSync()
            Thread.sleep(320)
        }
        fun systemBack() {
            check(uiAutomation.performGlobalAction(AccessibilityService.GLOBAL_ACTION_BACK))
            Thread.sleep(450)
        }
        fun runGroups(menu: String, groups: List<Pair<String,String>>, alwaysHidden: List<String>) {
            r.waitFor(menu, 14000)
            Thread.sleep(550)
            if (menu == "Protect") capture("menu")
            for ((i, pair) in groups.withIndex()) {
                val (name, first) = pair
                stage("$menu > $name")
                val header = locate(name)
                val oldTop = rect(header).top
                press(header)
                r.waitFor(first)
                r.waitFor("Back")
                val labels = r.nodes().filter { it.isVisibleToUser }.map(r::label)
                check(name in labels)
                for (other in alwaysHidden + groups.map { it.first }) {
                    if (other != name && other != "Ask ShieldLark") check(other !in labels) { "$other still visible in $name" }
                }
                if (name == "Identity Shield") capture("identity")
                if (name == "Privacy and removal" || name == "Internet Shield") {
                    r.tap("Live traffic")
                    r.waitFor("Whole phone")
                    r.waitFor("Domains")
                    r.waitFor("Apps")
                    stage("$menu > $name > Live traffic")
                    systemBack()
                    r.waitFor(name)
                    r.waitFor("Live traffic")
                }
                if (name == "Privacy and removal") {
                    capture("privacy")
                    r.tap("Data Broker Removal")
                    r.waitFor("Find my listings")
                    systemBack()
                    r.waitFor("Privacy and removal")
                    r.waitFor("App privacy notices")
                    check("Messages and payments" !in r.nodes().map(r::label))
                }
                if (i % 2 == 0) systemBack() else r.tap("Back")
                val limit = SystemClock.elapsedRealtime() + 4000
                while (groupNode(name) == null && SystemClock.elapsedRealtime() < limit) Thread.sleep(100)
                val newTop = rect(checkNotNull(groupNode(name)) { "Back did not return to $name" }).top
                check(abs(newTop - oldTop) <= 4) { "$name moved from $oldTop to $newTop after Back" }
            }
        }
        r.waitFor("Scan", 20000)
        r.select("Scan")
        runGroups("Scan", listOf(
            "Privacy and removal" to "Data Broker Removal",
            "Messages and payments" to "Link scanner",
            "Files and privacy" to "Safe to share",
            "Device and surroundings" to "Threat Radar",
            "Activity totals" to "Threats (7 days)"
        ), listOf("Device security scan", "ShieldLark Detective"))
        r.select("Protect")
        r.waitFor("Everyday")
        check(r.nodes().none { r.label(it) == "Advanced Protection" })
        capture("everyday")
        r.tap("Scam Shield")
        r.waitFor("Call and SMS screening")
        r.waitFor("Trusted payees")
        check(r.nodes().none { r.label(it) in listOf("Caller ID", "Email protection", "Subscriptions") })
        systemBack()
        // The four Everyday cards fit without scrolling on larger phones.
        r.waitFor("Everyday")
        r.tap("Internet Shield")
        r.waitFor("Back")
        r.waitFor("Live traffic")
        r.tap("Live traffic")
        r.waitFor("Whole phone")
        stage("Protect > Everyday > Internet Shield > Live traffic")
        systemBack()
        r.waitFor("Internet Shield")
        systemBack()
        r.waitFor("Everyday")
        r.select("All tools")
        runGroups("Protect", protectionCenters.map { it.title to it.tools.first().first },
            listOf("Search protections", "Needs attention"))
        r.select("Home")
        fun homeTile(label: String): AccessibilityNodeInfo {
            repeat(12) { i ->
                groupNode(label)?.let { return it }
                val list = r.nodes().firstOrNull { it.isScrollable && rect(it).height() > 200 }
                list?.performAction(if (i < 6) AccessibilityNodeInfo.ACTION_SCROLL_FORWARD else AccessibilityNodeInfo.ACTION_SCROLL_BACKWARD)
                Thread.sleep(380)
            }
            error("Missing home control $label")
        }
        val meter = app.vigil.security.traffic.TrafficWatch
        val voice = app.vigil.security.deepfake.CallAudioService.state
        val mic = android.Manifest.permission.RECORD_AUDIO
        val originalPermission = ctx.checkSelfPermission(mic)
        homeTile("Network traffic")
        Thread.sleep(1350)
        check(meter.current.value.phone.perSecond != null && !meter.current.value.domains)
        check(!voice.value.active)
        capture("home")
        press(homeTile("Network traffic"))
        r.waitFor("Whole phone")
        r.tap("Domains")
        r.tap("Show domains")
        check(meter.current.value.domains)
        r.tap("Back")
        homeTile("Network traffic")
        Thread.sleep(800)
        check(!meter.current.value.domains && meter.current.value.recent.isEmpty())
        stage("Home > Live traffic > Domains > Home clears domain consent")
        press(homeTile("Voice check"))
        r.tap("Start speakerphone check")
        r.waitFor("Start a call and switch to speakerphone first.")
        check(!voice.value.active && ctx.checkSelfPermission(mic) == originalPermission)
        r.tap("Close")
        press(homeTile("Calls & voice"))
        r.waitFor("Family code word")
        r.waitFor("Conversation timeline")
        r.tap("Close")
        press(homeTile("SMS & links"))
        r.waitFor("Check a link")
        r.waitFor("Conversation timeline")
        r.tap("Close")
        stage("Voice prerequisite and communication shortcuts")
        press(homeTile("Edit shortcuts"))
        r.waitFor("Choose daily shortcuts")
        capture("shortcuts")
        check(r.nodes().none { r.label(it) == "Payments and bills" })
        r.tap("Phone privacy")
        homeTile("Live traffic")
        homeTile("Emergency SOS")
        check(shortcuts.getString("focus", null) == "privacy")
        r.tap("Account and more")
        r.tap("Account")
        r.waitFor("Choose protection")
        r.tap("Free")
        r.tap("Use these shortcuts")
        homeTile("Before paying")
        check(shortcuts.getString("focus", null) == "basics")
        stage("Account > Free > Use these shortcuts > Home")
        press(homeTile("Edit shortcuts"))
        r.tap("Use plan defaults")
        homeTile("Before paying")
        check(!shortcuts.contains("focus"))
        stage("Everyday shortcuts restored")
        r.tap("Settings")
        runGroups("Settings",listOf(
            "Feature setup" to "Email",
            "Voice and training" to "Train ShieldLark",
            "Screen and phone control" to "Screen watching",
            "General" to "Notifications",
            "Protection" to "Overlay Guard",
            "System Services" to "Protection watch",
            "My Number" to "Your phone number",
            "Data" to "Export Vault",
        ),listOf("Updates"))
        r.tap("Back")
        r.tap("Account and more")
        runGroups("Account and more", listOf(
            "Tools" to "Lost or stolen phone",
            "Wear OS watch" to "ShieldLark on your watch",
            "About" to "ShieldLark Security",
        ),listOf("Contact support","AI Security Assistant"))
        r.tap("Back")
        homeTile("Protection overview")
        check(!Licensing.paid)
        log.putString("groups","All feature groups passed, including both Back paths and scroll restoration")
    } finally {
        activity?.let { runOnMainSync { it.finish() } }
        shortcuts.edit().putString("focus", oldFocus).apply()
        Prefs.onboarded = before
    }
}
