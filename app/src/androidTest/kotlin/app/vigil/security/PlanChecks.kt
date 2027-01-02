package app.vigil.security

import android.app.Instrumentation
import android.content.Context
import android.graphics.Bitmap
import android.os.Bundle
import android.view.KeyEvent
import android.view.accessibility.AccessibilityNodeInfo
import app.vigil.security.license.Licensing
import app.vigil.security.ui.MainActivity

/** Only reachable through the free, offline, disposable-emulator guard in PhoneChecks. */
internal fun Instrumentation.checkPlanScreens(r: PhoneRobot, screen: MainActivity, log: Bundle) {
    val ctx = targetContext
    val before = ctx.getSharedPreferences("home_tools", Context.MODE_PRIVATE).all.toMap()
    fun back() {
        sendKeyDownUpSync(KeyEvent.KEYCODE_BACK)
        waitForIdleSync()
        Thread.sleep(360)
    }
    fun capture(name: String) {
        sendStatus(1, Bundle().apply { putString("plans", name) })
        if (!ctx.cacheDir.resolve("capture-qa").exists()) return
        Thread.sleep(320)
        lateinit var image: Bitmap
        runOnMainSync {
            val root = screen.window.decorView.findViewById<android.view.View>(android.R.id.content)
            image = Bitmap.createBitmap(root.width, root.height, Bitmap.Config.ARGB_8888)
            root.draw(android.graphics.Canvas(image))
        }
        ctx.cacheDir.resolve("qa-plan-$name.png").outputStream().use {
            image.compress(Bitmap.CompressFormat.PNG, 100, it)
        }
        image.recycle()
    }
    fun tap(label: String) {
        repeat(6) {
            val node = r.nodes().firstOrNull { n -> r.label(n) == label && n.isVisibleToUser &&
                generateSequence(n) { it.parent }.any { it.isEnabled && it.isClickable } }
            if (node != null) {
                val button = generateSequence(node) { it.parent }.first { it.isEnabled && it.isClickable }
                check(button.performAction(AccessibilityNodeInfo.ACTION_CLICK))
                waitForIdleSync()
                Thread.sleep(400)
                return
            }
            r.nodes().firstOrNull { it.isScrollable }?.performAction(AccessibilityNodeInfo.ACTION_SCROLL_FORWARD)
            Thread.sleep(380)
        }
        error("Missing plan control $label")
    }
    r.show("plans")
    r.waitFor("Choose protection", 18000)
    capture("list")
    tap("Personal")
    r.waitFor("Inbox protection")
    capture("personal")
    tap("See features")
    r.waitFor("Calls and messages")
    back()
    r.waitFor("Choose protection")
    tap("Family")
    r.waitFor("Organizer")
    capture("organizer")
    tap("Teen")
    r.waitFor("Message safety")
    capture("teen")
    tap("Older parent")
    r.waitFor("Before paying")
    capture("older")
    check(r.nodes().none { r.label(it) == "Use these shortcuts" })
    back()
    r.waitFor("Choose protection")
    tap("Premium for one person")
    r.waitFor("Money and files")
    capture("premium")
    back()
    r.waitFor("Choose protection")
    tap("Business plans")
    r.waitFor("One phone per seat")
    capture("business")
    back()
    r.waitFor("Choose protection")
    tap("Activate or restore")
    r.waitFor("Scan license QR")
    back()
    r.waitFor("Choose protection")
    tap("Free")
    r.waitFor("Before paying")
    capture("free")
    back()
    r.waitFor("Choose protection")
    r.show("plan-gate")
    tap("Compare plans")
    r.waitFor("Premium")
    check(r.nodes().none { r.label(it) == "Personal" || r.label(it) == "Free" })
    tap("Premium")
    r.waitFor("Money and files")
    back()
    r.waitFor("Premium")
    back()
    r.waitFor("Already have a license or QR code?")
    check(!Licensing.paid)
    check(before == ctx.getSharedPreferences("home_tools", Context.MODE_PRIVATE).all)
    log.putString("plans", "Free, Personal, 3 Family setups, Premium, Business, activation, Back and feature gate checked")
}
