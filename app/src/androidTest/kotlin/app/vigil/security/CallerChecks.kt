package app.vigil.security

import android.accessibilityservice.AccessibilityServiceInfo
import android.app.Instrumentation
import android.content.Intent
import android.net.ConnectivityManager
import android.os.Build
import android.os.Bundle
import android.os.SystemClock
import android.view.accessibility.AccessibilityNodeInfo
import app.vigil.security.ai.PersonalAi
import app.vigil.security.callerid.*
import app.vigil.security.core.Prefs
import app.vigil.security.screening.CallerWarnings
import app.vigil.security.screening.NumberIntel
import app.vigil.security.core.Severity
import java.time.LocalDate
import java.time.ZoneOffset
import app.vigil.security.license.Licensing
import app.vigil.security.ui.MainActivity
import kotlinx.coroutines.runBlocking

/** Reserved numbers on a network-disconnected emulator. The shell supplies a local contact and GSM events. */
internal fun Instrumentation.checkCallerId(suite: String, log: Bundle) {
    val ctx = targetContext
    check(ctx.packageName.endsWith(".debug") && Build.HARDWARE.startsWith("ranchu"))
    check(ctx.getSystemService(ConnectivityManager::class.java)?.activeNetwork == null)
    check(!Licensing.paid && !Prefs.callerIdOnline)
    val saved = "+12025550143"
    val unknown = "+12025550144"
    val name = "AlexMorgan"
    fun ask(q: String) = runBlocking { PersonalAi.ask(ctx, q) }
    fun stage(label: String) = sendStatus(1, Bundle().apply { putString("caller", label) })
    fun until(what: String, ok: () -> Boolean) {
        val end = SystemClock.elapsedRealtime() + 20000
        while (!ok()) {
            check(SystemClock.elapsedRealtime() < end) { "Timeout: $what" }
            Thread.sleep(125)
        }
    }
    if (suite == "privateCall") {
        check(RecentCallers.read(ctx, 1)?.single()?.number == null)
        check(ask("Who just called me?").text == "Hidden number")
        log.putString("private", "Hidden caller did not reveal an older call")
        return
    }
    if (suite == "noContacts") {
        check(CallerId.localContact(ctx, saved) == null)
        check(RecentCallers.read(ctx)?.none { it.info?.name == name } == true)
        check(name !in ask("Who is $saved?").text)
        log.putString("denied", "No saved name after permission revocation")
        return
    }
    check(CallerId.contactName(ctx, saved) == name)
    check(CallerId.contactName(ctx, "+1 (202) 555-0143") == name)
    // A manual lookup can use the test phone's US locale. Incoming numbers
    // without a SIM or network region must not match foreign contact suffixes.
    val domestic = "(202) 555-0143"
    check(CallerId.review(ctx, domestic)?.info?.name == name)
    val telephony = ctx.getSystemService(android.telephony.TelephonyManager::class.java)
    if (telephony.simCountryIso.isNullOrBlank() && telephony.networkCountryIso.isNullOrBlank()) {
        check(NumberIntel.normalize(domestic) == "2025550143")
        check(CallerId.contactName(ctx, domestic) == null)
    } else if (NumberIntel.normalize(domestic) == saved) {
        check(CallerId.contactName(ctx, domestic) == name)
    }
    check(CallerId.contactName(ctx, unknown) == null)
    check(runBlocking { CallerId.lookup(ctx, saved) }.getOrThrow().name == name)
    check(runBlocking { CallerId.lookup(ctx, unknown) }.isFailure)
    val a = ask("Who is $saved?")
    check(a.text.startsWith(name) && a.text.lines().size == 3 && name !in a.spoken.orEmpty())
    check(ask("Who's calling?").text == "No caller ID available right now.")
    val reported = "+14787788573"
    val notices = ctx.assets.open("fca_clone_warnings.tsv").bufferedReader().useLines { CallerWarnings.parse(it) }
    val current = notices.filterValues { it.active(LocalDate.now(ZoneOffset.UTC)) }
    for ((number, notice) in current) {
        val check = checkNotNull(CallerId.review(ctx, number)) { "Cannot parse ${notice.slug}" }
        check(check.local.severity >= Severity.HIGH && check.local.warning == notice)
        check(check.info.name != notice.alias)
    }
    check(CallerId.review(ctx, "+14787788574")?.let { it.local.warning == null && it.local.severity < Severity.MEDIUM } == true)
    val alert = current[reported]
    if (alert != null) {
        val answer = ask("Who is $reported?")
        check(alert.alias in answer.text && "High risk" in answer.text && "No local warnings" !in answer.text)
    }
    log.putString("publicNumbers", "${current.size} active warnings, unlisted adjacent number clear")
    if (suite == "ring") {
        val service = uiAutomation.serviceInfo
        service.flags = service.flags or AccessibilityServiceInfo.FLAG_RETRIEVE_INTERACTIVE_WINDOWS
        uiAutomation.serviceInfo = service
        fun visible(value: String): Boolean {
            fun match(node: AccessibilityNodeInfo?): Boolean {
                node ?: return false
                if (node.packageName == ctx.packageName && node.isVisibleToUser &&
                    (value in node.contentDescription?.toString().orEmpty() || value in node.text?.toString().orEmpty())) return true
                return (0 until node.childCount).any { match(node.getChild(it)) }
            }
            if (Build.VERSION.SDK_INT >= 33) uiAutomation.clearCache()
            return uiAutomation.windows.any { match(it.root) }
        }
        val testCalls = mutableListOf(saved to name, unknown to "Unknown caller")
        if (alert != null) testCalls.add(reported to "Impersonation reported")
        for ((number, label) in testCalls) {
            val id = number.takeLast(4)
            stage("ready$id")
            until("ring $id") { CallerIdOverlay.ringingNumber == number }
            val answer = ask("Who is calling me?")
            check(number in answer.text)
            if (number == reported) check("High risk" in answer.text && "PSP-Claimback" in answer.text)
            else check(answer.text.startsWith(label))
            until("card $id") { visible(label) && visible(number) }
            stage("visible$id")
            until("hangup $id") { CallerIdOverlay.ringingNumber == null && !visible(number) }
            check(ask("Who is calling?").text == "No caller ID available right now.")
            until("history $id") { RecentCallers.read(ctx, 1)?.firstOrNull()?.number?.endsWith(id) == true }
            val last = ask("Who just called me?").text
            if (number == reported) check("PSP-Claimback" in last) else check(last.startsWith(label))
        }
        log.putString("ring", "Saved and unknown callers, ShieldLark cards, live answers, dismissal and call history")
        return
    }
    val activity = startActivitySync(Intent(ctx, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)) as MainActivity
    try {
        fun capture(route: String) {
            if (targetContext.packageName.endsWith(".debug") && android.os.Build.HARDWARE.startsWith("ranchu") &&
                java.io.File(targetContext.cacheDir,"capture-qa").exists()) {
                Thread.sleep(500)
                // Render only this isolated test composition. Secure window flags remain intact.
                lateinit var shot: android.graphics.Bitmap
                runOnMainSync {
                    val root = activity.window.decorView.findViewById<android.view.View>(android.R.id.content)
                    shot = android.graphics.Bitmap.createBitmap(root.width,root.height,android.graphics.Bitmap.Config.ARGB_8888)
                    root.draw(android.graphics.Canvas(shot))
                }
                java.io.File(targetContext.cacheDir,"qa-$route.png").outputStream().use { out ->
                    check(shot.compress(android.graphics.Bitmap.CompressFormat.PNG, 100, out))
                }
                shot.recycle()
            }
        }
        val r = PhoneRobot(this, activity)
        r.show("callerid")
        r.waitFor("Checks automatically on this phone.")
        fun type(text: String) {
            val field = r.nodes().first { it.isEditable }
            check(field.performAction(AccessibilityNodeInfo.ACTION_SET_TEXT, Bundle().apply {
                putCharSequence(AccessibilityNodeInfo.ACTION_ARGUMENT_SET_TEXT_CHARSEQUENCE, text)
            }))
            waitForIdleSync()
            Thread.sleep(450)
        }
        type("2025550143")
        r.waitFor(name)
        r.waitFor("Saved contact")
        capture("caller-saved")
        stage("lookup")
        Thread.sleep(1000)
        type("2025550144")
        check(r.nodes().none { r.label(it) == name })
        r.waitFor("Unknown caller")
        r.tap("Details")
        r.waitFor("Hide details")
        r.tap("Hide details")
        check(!NumberIntel.isBlocked(unknown))
        try {
            r.tap("Block")
            r.waitFor("Unblock")
            check(NumberIntel.isBlocked(unknown))
            r.tap("Unblock")
            r.waitFor("Block")
            check(!NumberIntel.isBlocked(unknown))
        } finally {
            if (NumberIntel.isBlocked(unknown)) NumberIntel.unblock(unknown)
        }
        if (alert != null) {
            type("478-778-8573")
            r.waitFor("FCA scam warning")
            r.waitFor("PSP-Claimback · 2026-08-18")
            r.waitFor("View FCA warning")
            capture("caller-warning")
            stage("scam")
            Thread.sleep(1400)
            type("478-778-8574")
            r.waitFor("Unknown caller")
            check(r.nodes().none { "FCA" in r.label(it) || "PSP-Claimback" in r.label(it) })
            stage("neighbor")
            Thread.sleep(1000)
        }
        r.select("Recent")
        r.waitFor(name)
        r.waitFor("2025550144")
        r.tap("Open")
        r.waitFor("Phone number")
        r.select("Recent")
        r.waitFor("Recent callers")
        stage("recent")
        Thread.sleep(1000)
        r.show("setup_caller")
        r.waitFor("Contact names on")
        r.waitFor("Call screening on")
        r.waitFor("Caller ID popup on")
        stage("setup")
        Thread.sleep(1000)
        r.show("callerid")
        check(r.nodes().none { r.label(it) == name })
        check(!Prefs.callerIdOnline && !Licensing.paid)
        log.putString("tabs", "Lookup, details, block/unblock, open recent, setup, stale name cleared, no online lookup")
    } finally {
        runOnMainSync { activity.finish() }
    }
}
