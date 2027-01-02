package app.vigil.security

import android.app.Instrumentation
import androidx.activity.compose.setContent
import app.vigil.security.ui.theme.VigilTheme
import app.vigil.security.core.EventKind
import app.vigil.security.core.SecurityEvent
import app.vigil.security.core.Severity
import app.vigil.security.ui.screens.BrokerLeadList
import app.vigil.security.ui.CommunityReportButton
import android.os.Bundle
import android.view.accessibility.AccessibilityNodeInfo
import android.app.Activity
import android.content.Intent
import androidx.compose.runtime.Composable
import app.vigil.security.ui.screens.BrokerFrame
import app.vigil.security.identity.*
import app.vigil.security.ui.MainActivity
import app.vigil.security.ui.screens.BrokerWorkspace

private const val name = "ShieldLark Nosuchfixture"
private const val listing = "https://www.spokeo.com/Vigil-Nosuchfixture/Testville"

@Composable internal fun BrokerFixturePage() {
    BrokerFrame(back = {}) {
        BrokerWorkspace(indexAvailable = { false }, search = { input, licensed ->
            check(!licensed)
            BrokerSearch.discover(input) {
                if (input.byAddress) error("Unavailable test provider")
                listOf(BrokerHit(listing, "$name, age 43", "Testville"),
                    BrokerHit("https://www.spokeo.com.example.org/test", name, "Testville"))
            }
        })
    }
}

/** Only called inside the offline, free-plan guard. Never contact a real broker. */
internal fun Instrumentation.checkBrokerFlows(r: PhoneRobot, activity: MainActivity, log: Bundle) {
    // Capture browser and email handoffs to prove the exact handoff without launching a
    // real browser, submitting a request or visiting the test profile.
    val outgoing = java.util.concurrent.ConcurrentLinkedQueue<Intent>()
    val monitor = object : Instrumentation.ActivityMonitor() {
        override fun onStartActivity(intent: Intent): Instrumentation.ActivityResult? {
            if (intent.action !in setOf(Intent.ACTION_VIEW, Intent.ACTION_SENDTO)) return null
            outgoing.add(Intent(intent))
            return Instrumentation.ActivityResult(Activity.RESULT_CANCELED, null)
        }
    }
    val file = ListingEvidence.file(targetContext)
    check(ListingEvidence.read(file).isEmpty())
    val manual = "https://www.mylife.com/Vigil-Nosuchfixture"
    fun fill(index: Int, value: String) {
        val control = r.nodes().filter { it.isEditable }.getOrNull(index) ?: error("Missing input $index")
        val args = Bundle().apply {
            putCharSequence(AccessibilityNodeInfo.ACTION_ARGUMENT_SET_TEXT_CHARSEQUENCE, value)
        }
        check(control.performAction(AccessibilityNodeInfo.ACTION_SET_TEXT, args))
        waitForIdleSync()
        Thread.sleep(300)
    }
    fun stage(step: String) = sendStatus(1, Bundle().apply { putString("broker", step) })
    addMonitor(monitor)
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
                java.io.File(targetContext.cacheDir,"qa-broker-$route.png").outputStream().use { out ->
                    check(shot.compress(android.graphics.Bitmap.CompressFormat.PNG, 100, out))
                }
                shot.recycle()
            }
        }
        r.show("brokers")
        r.waitFor("Search for me", 18000)
        r.tap("Search for me")
        r.waitFor("Enter your full name or street address.")
        fill(0,name)
        // A name-only search still shows the public age and city from this listing.
        r.tap("Search for me")
        r.tap("Search now")
        r.waitFor("Possible match")
        r.waitFor("$name, age 43")
        r.waitFor("Testville")
        capture("possible")
        r.tap("Review details")
        r.waitFor("$name, age 43")
        r.waitFor("Testville")
        r.tap("Cancel")
        check(ListingEvidence.read(file).isEmpty() && outgoing.isEmpty())
        stage("name-only public preview and cancel without saving")
        r.tap("Edit details")
        r.waitFor("Search for me")
        fill(1,"43")
        fill(2,"Testville")
        capture("form")
        r.tap("Search for me")
        r.waitFor("$name · Testville")
        check(r.nodes().none { "43" in r.label(it) })
        r.tap("Cancel")
        check(ListingEvidence.read(file).isEmpty())
        r.tap("Search for me")
        r.tap("Search now")
        r.waitFor("Possible matches at 1 broker")
        r.waitFor("Multiple details match")
        r.waitFor("Public search preview")
        r.waitFor("$name, age 43")
        r.waitFor("Testville")
        check(r.nodes().none { r.label(it) == "This is me" })
        capture("matches")
        check(ListingEvidence.read(file).isEmpty())
        stage("local matching and consent")
        r.tap("Review details")
        r.waitFor("$name, age 43")
        r.waitFor("Testville")
        r.tap("Cancel")
        check(ListingEvidence.read(file).isEmpty() && outgoing.isEmpty())
        r.tap("Review details")
        r.tap("Confirm and track")
        r.waitFor("Request removal")
        val first = ListingEvidence.read(file).single()
        check(first.url == listing && !first.tracked && !first.watching && first.types == listOf("Name","City","Age"))
        check(!file.readBytes().toString(Charsets.UTF_8).contains("Nosuchfixture"))
        r.tap("Request removal")
        check(outgoing.remove().dataString == "https://www.spokeo.com/optout")
        check(ListingEvidence.read(file).single().requestAt == null)
        r.tap("I submitted a request")
        r.waitFor("Requested · awaiting evidence")
        capture("tracker")
        val sent = ListingEvidence.read(file).single()
        check(sent.followUpAt == requireNotNull(sent.requestAt) + 30*Listing.DAY)
        val scheduled = androidx.work.WorkManager.getInstance(targetContext)
            .getWorkInfosForUniqueWork("vigil_removal_${sent.followUpAt}").get()
        check(scheduled.single().state == androidx.work.WorkInfo.State.ENQUEUED)
        stage("encrypted evidence and follow-up scheduled")
        // Inject an inconclusive response. No requests leave the emulator.
        r.select("Find my info")
        ListingEvidence.replace(file, sent, sent.record("check",System.currentTimeMillis(),403))
        r.select("Tracker")
        r.waitFor("Finish in browser")
        r.tap("Still blocked")
        check(ListingEvidence.read(file).single().inconclusive)
        r.tap("Finish in browser")
        check(outgoing.remove().dataString == listing)
        r.tap("I checked and my details were gone")
        r.waitFor("You reported the details missing")
        check(ListingEvidence.read(file).single().followUpAt == null)
        stage("blocked page and manual observation")
        r.select("Find my info")
        r.tap("Clear search")
        fill(2,"Testville")
        fill(4,"123 Example Street")
        r.tap("Search for me")
        r.waitFor("123 Example Street · Testville")
        r.tap("Search now")
        r.waitFor("Public search unavailable")
        capture("blocked")
        r.tap("Finish in browser")
        r.waitFor("Open DuckDuckGo?")
        r.tap("Cancel")
        check(outgoing.isEmpty())
        r.tap("Finish in browser")
        r.tap("Open browser")
        val searchUri = requireNotNull(outgoing.remove().data)
        check(searchUri.scheme == "https" && searchUri.host == "duckduckgo.com")
        check(searchUri.queryParameterNames == setOf("q"))
        check(searchUri.getQueryParameter("q") == BrokerProfile(street = "123 Example Street", city = "Testville").query())
        r.tap("Choose a broker (optional)")
        r.tap("anywho.com")
        r.tap("Finish in browser")
        r.tap("Open browser")
        val narrowed = requireNotNull(outgoing.remove().data)
        check(narrowed.host == "duckduckgo.com" && narrowed.queryParameterNames == setOf("q"))
        check(narrowed.getQueryParameter("q") == "site:anywho.com \"123 Example Street\" \"Testville\"")
        log.putString("freeBrokerSearch", "Selected broker, verified exact terms and intercepted handoff")

        check(ListingEvidence.read(file).size == 1)
        fill(0,"https://www.spokeo.com.example.org/test")
        check(r.nodes().none { r.label(it) == "Review listing" })
        fill(0,manual)
        r.tap("Review listing")
        r.waitFor("No preview for this link. Check the listing before confirming.")
        check(generateSequence(r.waitFor("Confirm and track")) { it.parent }.none { it.isClickable && it.isEnabled })
        r.tap("Address")
        r.tap("Confirm and track")
        r.waitFor("MyLife")
        r.tap("Request removal")
        r.waitFor("Review removal email")
        fill(0,name)
        fill(1,"qa@example.org")
        r.tap("Compose opt-out email")
        val email = outgoing.remove()
        check(email.action == Intent.ACTION_SENDTO && email.dataString == "mailto:")
        check(email.getStringArrayExtra(Intent.EXTRA_EMAIL)?.single() == "membersupport@mylife.com")
        check(manual in email.getStringExtra(Intent.EXTRA_TEXT).orEmpty())
        val imported = ListingEvidence.read(file).single { it.url == manual }
        check(imported.types == listOf("Address") && !imported.tracked && !imported.watching)
        stage("address search, browser handoff and manual import")
        r.tap("Show all listings")
        r.waitFor("Add listing")
        r.select("Directory")
        r.waitFor("Search brokers by name or category")
        r.show("brokersReminder")
        r.waitFor("Add listing")
        r.waitFor("MyLife")
        stage("email draft only and notification destination")
        r.show("brokersOffline")
        r.waitFor("Search for me")
        fill(0,name)
        r.tap("Search for me")
        r.tap("Search now")
        r.waitFor("Public search unavailable", 22000)
        r.waitFor("Finish in browser")
        check(r.nodes().none { r.label(it).contains("No matching public") })
        check(outgoing.isEmpty())
        stage("production offline search offers manual completion")
        val index = targetContext.assets.open("brokers-2026.json").bufferedReader().use { BrokerRegistry(it.readText()) }
        val time = System.currentTimeMillis()
        val signals = BrokerSignals.find(listOf(
            SecurityEvent(1,time,EventKind.LINK,Severity.INFO,"","","https://www.spokeo.com/hidden-path"),
            SecurityEvent(2,time,EventKind.EMAIL,Severity.INFO,"","","private@spokeo.com")
        ),index,time)
        val selection = java.util.concurrent.atomic.AtomicReference<String>()
        val attempts = java.util.concurrent.atomic.AtomicInteger()
        runOnMainSync {
            activity.setContent { VigilTheme {
                androidx.compose.foundation.layout.Column {
                    BrokerLeadList(signals) { selection.set(it) }
                    CommunityReportButton(EventKind.LINK,"https://www.example.com/hidden-path?token=secret") { target ->
                        check(target.type == "website" && target.value == "example.com")
                        if (attempts.incrementAndGet() == 1) throw java.io.IOException()
                        false
                    }
                }
            } }
        }
        r.tap("Review broker domains")
        r.waitFor("spokeo.com")
        r.waitFor("Email and link checks")
        check(r.nodes().none { "private@" in r.label(it) || "hidden-path" in r.label(it) })
        r.tap("See removal options")
        check(selection.get() == "Spokeo")
        stage("on-device broker lead and directory action")
        r.tap("Report to ShieldLark")
        r.waitFor("example.com")
        check(r.nodes().none { "secret" in r.label(it) || "hidden-path" in r.label(it) })
        r.tap("Cancel")
        check(attempts.get() == 0)
        r.tap("Report to ShieldLark")
        r.tap("Submit report")
        r.waitFor("Delivery unconfirmed. Try again.")
        check(attempts.get() == 1)
        r.tap("Report to ShieldLark")
        r.tap("Submit report")
        r.waitFor("Report submitted for review")
        check(attempts.get() == 2)
        check(r.nodes().none { r.label(it) == "Report to ShieldLark" })
        check(outgoing.isEmpty())
        stage("report preview, cancel, failure and explicit retry")
        runOnMainSync {
            activity.setContent { VigilTheme {
                CommunityReportButton(EventKind.EMAIL, "Display <test@example.com>") { target ->
                    check(target.value == "test@example.com" && target.type == "email")
                    true
                }
            } }
        }
        r.tap("Report to ShieldLark")
        r.waitFor("test@example.com")
        r.tap("Submit report")
        r.waitFor("Already reported recently")
        runOnMainSync {
            activity.setContent { VigilTheme { app.vigil.security.ui.screens.CallerIdScreen() } }
        }
        r.waitFor("Phone number")
        fill(0,"+12025550144")
        r.waitFor("Unknown caller")
        r.tap("Details")
        r.tap("Report to ShieldLark")
        r.waitFor("+12025550144")
        r.tap("Cancel")
        check(outgoing.isEmpty())
        stage("duplicate email and free Caller ID preview without submission")
        log.putString("brokerDiscovery", "completed")
    } finally {
        removeMonitor(monitor)
        ListingEvidence.read(file).filter { it.url == listing || it.url == manual }.forEach {
            ListingEvidence.replace(file,it,null)
        }
    }
}
