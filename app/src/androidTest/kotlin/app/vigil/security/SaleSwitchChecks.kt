package app.vigil.security

import android.app.Instrumentation
import android.content.Intent
import android.net.ConnectivityManager
import android.os.Build
import android.os.Bundle
import android.os.SystemClock
import android.provider.Settings
import android.view.Gravity
import android.view.accessibility.AccessibilityNodeInfo
import android.widget.LinearLayout
import android.widget.Switch
import app.vigil.security.identity.PrivacySwitches
import app.vigil.security.ui.MainActivity

/** Native controls inside the offline debug app only. No accessibility service or account is used. */
internal fun Instrumentation.checkSaleSwitches(log: Bundle) {
    val ctx = targetContext
    val pkg = ctx.packageName
    check(pkg.endsWith(".debug") && Build.HARDWARE.startsWith("ranchu"))
    check(Settings.Global.getInt(ctx.contentResolver, Settings.Global.AIRPLANE_MODE_ON, 0) == 1)
    check(ctx.getSystemService(ConnectivityManager::class.java)?.activeNetwork == null)
    val sale = "Allow sale of my personal information"
    val inverse = "Do not sell"
    val ads = "Personalized ads"
    val screen = startActivitySync(Intent(ctx, MainActivity::class.java)
        .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)) as MainActivity
    try {
        lateinit var panel: LinearLayout
        lateinit var primary: Switch
        lateinit var duplicate: Switch
        lateinit var denySale: Switch
        lateinit var advertising: Switch
        val clicks = mutableListOf<Switch>()
        runOnMainSync {
            panel = LinearLayout(screen).apply {
                orientation = LinearLayout.VERTICAL
                gravity = Gravity.CENTER_VERTICAL
                setPadding(24, 0, 24, 0)
            }
            fun control(label: String) = Switch(screen).apply {
                text = label
                isChecked = true
                setOnClickListener { clicks.add(this) }
                panel.addView(this)
            }
            primary = control(sale)
            denySale = control(inverse)
            advertising = control(ads)
            duplicate = control(sale)
            screen.setContentView(panel)
        }

        // Poll for the actual tree after each change, including the stale-node interval after ACTION_CLICK.
        fun fixture(duplicates: Boolean = false, enabled: Boolean = true): AccessibilityNodeInfo {
            val until = SystemClock.uptimeMillis() + 8_000
            val expected = listOf(sale to enabled, inverse to true, ads to true) +
                if (duplicates) listOf(sale to true) else emptyList()
            do {
                waitForIdleSync()
                if (Build.VERSION.SDK_INT >= 33) uiAutomation.clearCache()
                val root = uiAutomation.rootInActiveWindow
                if (root != null && root.packageName?.toString() == pkg) {
                    val observed = mutableListOf<Pair<String, Boolean>>()
                    fun visit(node: AccessibilityNodeInfo) {
                        if (node.packageName?.toString() != pkg || !node.isVisibleToUser) return
                        if (node.isCheckable && node.className?.toString() == Switch::class.java.name) {
                            observed += node.text.toString() to node.isChecked
                        }
                        for (i in 0 until node.childCount) node.getChild(i)?.let { visit(it) }
                    }
                    visit(root)
                    if (observed == expected) return root
                }
                Thread.sleep(75)
            } while (SystemClock.uptimeMillis() < until)
            error("Synthetic sale switches did not settle (duplicate=$duplicates, on=$enabled)")
        }

        check(!PrivacySwitches.turnOff(fixture(duplicates = true), pkg, sale) { true })
        runOnMainSync {
            check(clicks.isEmpty() && duplicate.isChecked)
            panel.removeView(duplicate)
        }
        check(!PrivacySwitches.turnOff(fixture(), pkg, inverse) { true })
        check(!PrivacySwitches.turnOff(fixture(), pkg, ads) { true })
        check(!PrivacySwitches.turnOff(fixture(), pkg, "Allow sale") { true })
        check(!PrivacySwitches.turnOff(fixture(), "$pkg.other", sale) { true })
        var requested = false
        check(!PrivacySwitches.turnOff(fixture(), pkg, sale) { requested = true; false })
        check(requested) { "Expected a final authorization check" }
        runOnMainSync { check(clicks.isEmpty()) }

        val root = fixture()
        var authorized = false
        check(PrivacySwitches.turnOff(root, pkg, sale) { node ->
            authorized = node.packageName?.toString() == pkg && node.windowId == root.windowId &&
                node.text?.toString() == sale && node.isCheckable && node.isChecked
            authorized
        })
        check(authorized)
        check(!PrivacySwitches.turnOff(fixture(enabled = false), pkg, sale) { true })
        fixture(enabled = false)
        runOnMainSync {
            check(clicks.single() === primary && !primary.isChecked)
            check(denySale.isChecked && advertising.isChecked && duplicate.isChecked)
        }
        log.putString("saleSwitches", "One verified off switch. Duplicate, inverse, partial, wrong app, denied and repeat actions rejected.")
    } finally {
        runOnMainSync { screen.finish() }
    }
}
