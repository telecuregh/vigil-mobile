package app.vigil.security

import android.app.Instrumentation
import android.graphics.Bitmap
import android.os.Bundle
import app.vigil.security.ui.MainActivity
import app.vigil.security.ui.screens.FeatureSetup

/** Render-only UI tests on a disposable offline device. No sign-in or settings changes. */
internal fun Instrumentation.checkFeatureSetup(r: PhoneRobot, screen: MainActivity, log: Bundle) {
    val ctx = targetContext
    fun capture(name: String) {
        if (!ctx.cacheDir.resolve("capture-qa").exists()) return
        Thread.sleep(420)
        lateinit var shot: Bitmap
        runOnMainSync {
            val root = screen.window.decorView.findViewById<android.view.View>(android.R.id.content)
            shot = Bitmap.createBitmap(root.width, root.height, Bitmap.Config.ARGB_8888)
            root.draw(android.graphics.Canvas(shot))
        }
        try {
            ctx.cacheDir.resolve("qa-setup-$name.png").outputStream().use { check(shot.compress(Bitmap.CompressFormat.PNG, 100, it)) }
        } finally { shot.recycle() }
    }
    val pages = mapOf("email" to "Open .eml file", "screening" to "Calls & texts",
        "links" to "Link safety checker", "callerid" to "Phone number", "sos" to "Set up emergency alerts",
        "filescan" to "Scan a file")
    val options = mapOf(FeatureSetup.EMAIL to "Connected accounts", FeatureSetup.CALLS to "Automatic screening",
        FeatureSetup.LINKS to "Online check", FeatureSetup.CALLER to "Incoming calls",
        FeatureSetup.FILES to "Also check with ShieldLark's server", FeatureSetup.SOS to "Emergency contacts",
        FeatureSetup.HOME to "Choose current Wi-Fi", FeatureSetup.NETWORK to "Servers")
    check(options.size == FeatureSetup.entries.size)
    for ((page, title) in pages) {
        r.show(page)
        r.waitFor(title, 15_000)
        // The file scanner and its setup share a section heading. Match settings controls specifically.
        val setupOnly = options.values + listOf("Connect Gmail (read-only)", "Remember my mail", "Allow file access")
        val unexpected = r.nodes().map(r::label).firstOrNull { it in setupOnly }
        check(unexpected == null) { "Setup control on $page: $unexpected" }
        capture(page)
        if (page == "email") {
            r.select("Recent")
            r.select("Check")
            r.waitFor("Open .eml file")
        }
        sendStatus(1, Bundle().apply { putString("daily", page) })
    }
    for ((area, label) in options) {
        r.show(area.route)
        r.waitFor(label, 15_000)
        capture(area.route)
        if (area == FeatureSetup.EMAIL) {
            r.select("Screening")
            r.waitFor("Email checks")
            r.select("Privacy")
            r.waitFor("Remember my mail")
            r.select("Accounts")
            r.waitFor("Connected accounts")
        }
        sendStatus(1, Bundle().apply { putString("settings", area.title) })
    }
    log.putString("settings", "All setup panels opened independently. No account, VPN, permission or SOS action taken.")
    val notices = app.vigil.security.identity.AdNoticeWatch
    check(!notices.enabled(ctx))
    r.show("ad_privacy")
    r.waitFor("Block ad trackers", 15_000)
    r.waitFor("Notice alerts")
    r.tap("Notice alerts")
    r.waitFor("Check app notices automatically?")
    r.tap("Cancel")
    check(!notices.enabled(ctx))
    try {
        r.tap("Notice alerts")
        r.tap("Enable checks")
        r.waitFor("Waiting for the first check")
        check(notices.enabled(ctx))
        r.tap("Notice alerts")
        r.waitFor("Check public policies and flag sharing or default ads")
        check(!notices.enabled(ctx) && notices.records.value.isEmpty())
    } finally {
        if (notices.enabled(ctx)) notices.set(ctx, false)
    }
    capture("ad_privacy")
    r.tap("Google & Android ad controls")
    r.waitFor("Open My Ad Center")
    r.waitFor("Open Android privacy")
    r.tap("Hide ad controls")
    r.select("All apps")
    r.waitFor("App privacy notices")
    r.waitFor("Review", 15_000)
    capture("all_apps")
    // First visible app on the clean emulator. Do not follow a store or provider link.
    r.tap("Review")
    r.waitFor("Account setting unknown")
    r.waitFor("Published policy")
    r.tap("Close")
    r.waitFor("Review")
    log.putString("adPrivacy", "Local discovery, consent, cancel, scheduling, clear, provider controls, all apps and per-app review passed offline")
}
