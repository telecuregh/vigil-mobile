package app.vigil.security

import android.app.Instrumentation
import android.content.ContextWrapper
import android.content.Intent
import android.os.Bundle
import android.os.SystemClock
import androidx.activity.compose.setContent
import androidx.compose.runtime.*
import androidx.lifecycle.Lifecycle
import androidx.navigation.NavHostController
import androidx.navigation.compose.rememberNavController
import app.vigil.security.core.Prefs
import app.vigil.security.ai.TrainedAdvice
import app.vigil.security.ai.AiAssistant
import app.vigil.security.ai.PersonalAi
import app.vigil.security.ai.Subscriptions
import app.vigil.security.ai.Milestone
import app.vigil.security.ai.BriefingWorker
import app.vigil.security.ai.Attachment
import app.vigil.security.core.EventKind
import app.vigil.security.evidence.EvidenceRepository
import app.vigil.security.license.Licensing
import app.vigil.security.ui.screens.AiAssistantScreen
import app.vigil.security.core.FeatureHealth
import app.vigil.security.identity.IdentityStore
import app.vigil.security.identity.IdentityType
import app.vigil.security.behavioral.ProfileStore
import app.vigil.security.behavioral.ProfileType
import app.vigil.security.email.EmailScanner
import app.vigil.security.email.SenderCheck
import app.vigil.security.privacy.PermissionAuditor
import app.vigil.security.receipt.ReceiptVerifier
import app.vigil.security.family.*
import app.vigil.security.gateway.AiSecurityGateway
import app.vigil.security.lock.AppLockManager
import app.vigil.security.policy.SecurityPolicyEngine
import app.vigil.security.policy.SecurityPolicyEngine.EvaluationRequest
import app.vigil.security.policy.SecurityPolicyEngine.PolicyAction
import app.vigil.security.sos.SosManager
import app.vigil.security.ui.MainActivity
import app.vigil.security.ui.Root
import app.vigil.security.ui.screens.protectionCenters
import app.vigil.security.ui.theme.VigilTheme
import app.vigil.security.vault.*
import app.vigil.security.vpnguard.DnsBlocker
import java.io.File
import java.util.UUID
import kotlinx.coroutines.runBlocking

internal fun Instrumentation.checkFeatures(log: Bundle) {
    val ctx = targetContext
    val failures = mutableListOf<String>()
    fun verify(name: String, body: () -> Unit) {
        try {
            body()
            log.putString(name, "passed")
        } catch (t: Throwable) {
            failures += name
            log.putString(name, t.stackTraceToString().take(500))
        }
    }
    verify("policy") {
        runBlocking {
            val attrs = mapOf("requestedBy" to "user", "actionType" to "read")
            check(SecurityPolicyEngine.evaluate(EvaluationRequest("tool_call", attrs, "ai")).action == PolicyAction.DENY)
            check(SecurityPolicyEngine.evaluate(EvaluationRequest("tool_call", attrs, "user")).allowed)
            val threat = mapOf("indicator.verdict" to "MALICIOUS", "confidence" to "0.95", "tags" to "phishing")
            suspend fun action(type: String) = SecurityPolicyEngine.evaluate(
                EvaluationRequest("scan", threat + ("indicator.type" to type))).action
            check(action("DOMAIN") == PolicyAction.BLOCK_NETWORK)
            check(action("FILE_HASH") == PolicyAction.QUARANTINE)
            check(!AiSecurityGateway.authorizeToolCall(ctx, "read_summary").allowed)
        }
    }
    verify("dns") {
        val host = "qa-${UUID.randomUUID()}.test"
        try {
            val added = runBlocking { DnsBlocker.importBlocklist("::1 $host alias.$host # test\n$host # duplicate\nhttps://wrong.test") }
            check(added == 2)
            check(DnsBlocker.shouldBlock("sub.$host."))
            check(!DnsBlocker.shouldBlock("other$host"))
            check(!DnsBlocker.shouldBlock(host, lists = false))
            DnsBlocker.addToWhitelist(host)
            check(!DnsBlocker.shouldBlock("sub.$host"))
        } finally {
            DnsBlocker.removeFromWhitelist(host)
            DnsBlocker.removeFromCustomBlocklist(host)
            DnsBlocker.removeFromCustomBlocklist("alias.$host")
        }
    }
    verify("sosRefusal") {
        check(!SosManager.hasPermissions(ctx) && Prefs.sosContacts.isEmpty())
        check(runBlocking { SosManager.trigger(ctx).isFailure })
    }
    verify("appLock") {
        val apps = Prefs.lockedApps
        val timeout = Prefs.appLockTimeoutSec
        val pkg = "test.qa"
        try {
            Prefs.lockedApps = apps + pkg
            Prefs.appLockTimeoutSec = 0
            check(AppLockManager.needsAuth(pkg))
            AppLockManager.markUnlocked(pkg)
            AppLockManager.onForeground("com.android.systemui", ctx.packageName)
            check(!AppLockManager.needsAuth(pkg))
            AppLockManager.onForeground("test.other", ctx.packageName)
            check(AppLockManager.needsAuth(pkg))
        } finally {
            AppLockManager.forgetSession(pkg)
            Prefs.lockedApps = apps
            Prefs.appLockTimeoutSec = timeout
        }
    }
    verify("geofence") {
        val member = FamilyMember(name = "QA", phone = "", sharingConsent = true)
        val fence = Geofence(name = "QA", latitude = 0.0, longitude = 0.0, alertForMembers = setOf(member.id))
        val base = System.currentTimeMillis() - 600000L
        fun fix(ms: Long, lat: Double, accuracy: Float = 5f) = GeofenceManager.checkLocation(ctx,
            LocationPoint(memberId = member.id, latitude = lat, longitude = 0.0, timestamp = base + ms, accuracy = accuracy), notify = false)
        try {
            FamilyLocationStore.addMember(member)
            FamilyLocationStore.addGeofence(fence)
            fix(0, 0.01)
            fix(1000, 0.0)
            fix(500, 0.01)
            fix(1000, 0.01)
            fix(2000, 0.01, 500f)
            fix(3000, Double.NaN)
            fix(800000, 0.01)
            check(GeofenceManager.isMemberInside(member.id, fence.id))
            fix(302000, 0.0)
            fix(303000, 0.0)
            fix(304000, 0.01)
            val events = FamilyLocationStore.getRecentTransitions().filter { it.geofenceId == fence.id }.sortedBy { it.timestamp }
            check(events.map { it.event } == listOf(GeofenceEvent.ENTER, GeofenceEvent.DWELL, GeofenceEvent.EXIT))
        } finally {
            FamilyLocationStore.removeGeofence(fence.id)
            FamilyLocationStore.removeMember(member.id)
        }
    }
    verify("vault") {
        val dir = File(ctx.cacheDir, UUID.randomUUID().toString())
        check(dir.mkdir())
        fun password() = "QA fixture only".toCharArray()
        try {
            VaultStore.init(object : ContextWrapper(ctx) { override fun getFilesDir() = dir })
            VaultStore.create(password())
            check("no saved login" in AiAssistant.runScan(ctx, "passwords"))
            val login = VaultItem(type = ItemType.LOGIN, title = "QA login", fields = mapOf("password" to "qwerty"))
            check(VaultStore.upsert(login))
            val summary = AiAssistant.runScan(ctx, "passwords")
            check("${PasswordHealth.audit(VaultStore.items.value).overallScore}/100" in summary)
            check("Weak passwords · 1" in summary && "qwerty" !in summary)
            check(VaultStore.delete(login.id))
            val bytes = "sample data".toByteArray()
            val attachment = VaultStore.addAttachment(bytes, "sample.txt")
            val item = VaultItem(type = ItemType.NOTE, title = "QA", attachments = listOf(attachment))
            check(VaultStore.upsert(item))
            val backup = VaultStore.exportEncrypted()
            VaultStore.lock()
            check(VaultStore.items.value.isEmpty())
            check(VaultStore.unlock(password()))
            check(VaultStore.items.value.single().id == item.id)
            check(VaultStore.readAttachment(attachment).contentEquals(bytes))
            check(VaultStore.importCount(backup, password()) == 0)
            check(VaultStore.delete(item.id))
        } finally {
            VaultStore.lock()
            VaultStore.init(ctx)
            dir.deleteRecursively()
        }
    }
    verify("identity") {
        val email = "qa-${UUID.randomUUID()}@example.test"
        val record = IdentityStore.addIdentity(IdentityType.EMAIL, email)
        try {
            check(IdentityStore.addIdentity(IdentityType.EMAIL, " ${email.uppercase()} ").id == record.id)
            check(IdentityStore.identities.value.count { it.value.equals(email, true) } == 1)
        } finally {
            IdentityStore.identities.value.filter { it.value.equals(email, true) }.forEach { IdentityStore.removeIdentity(it.id) }
        }
        check(IdentityStore.identities.value.none { it.id == record.id })
    }
    verify("guest") {
        val profile = ProfileStore.createProfile("QA", ProfileType.GUEST)
        try {
            check(!profile.canAccessVault && !profile.canAccessSettings)
            check(ProfileStore.profiles.value.any { it.id == profile.id })
        } finally {
            ProfileStore.deleteProfile(profile.id)
        }
        check(ProfileStore.profiles.value.none { it.id == profile.id })
    }
    verify("email") {
        val sender = "person@example.com"
        check(EmailScanner.checkSender(sender, "mx; dkim=pass header.d=example.com").first == SenderCheck.VERIFIED)
        check(EmailScanner.checkSender(sender, "mx; dkim=pass header.d=unrelated.test").first == SenderCheck.UNCHECKED)
        val eml = "From: $sender\r\nSubject: Schedule\r\nAuthentication-Results: mx; dmarc=fail header.from=example.com\r\n\r\nSee you tomorrow."
        check(EmailScanner.scanEml(ctx, eml).senderCheck == "FORGED")
    }
    verify("receipts") {
        val result = ReceiptVerifier.verifyText("See you tomorrow.")
        check(result.authenticity == ReceiptVerifier.Authenticity.INCONCLUSIVE && result.provider == null)
        check(ReceiptVerifier.verifyText("Call me tomorrow at 1200").provider == null)
        val payment = "MTN MoMo GHS 250.00 Transaction ID 123456789012"
        check(ReceiptVerifier.verifyText(payment).provider == "MTN MoMo")
        check(ReceiptVerifier.verifyText("$payment 2025-02-29").findings.any { "Impossible date" in it.description })
        check(ReceiptVerifier.verifyText("$payment 2024-02-29").findings.none { "Impossible date" in it.description })
    }
    verify("privacy") {
        check(PermissionAuditor.audit(ctx, includeSystem = true).isNotEmpty())
        check(PermissionAuditor.appDetails(ctx.packageName).data?.schemeSpecificPart == ctx.packageName)
        val health = FeatureHealth.snapshot(ctx)
        check(health.single { it.id == "overlay" }.state != FeatureHealth.State.ACTIVE)
        check(health.single { it.id == "notif_screening" }.state != FeatureHealth.State.ACTIVE)
    }
    verify("passwordHealth") {
        val examples = listOf("a", "b").map {
            VaultItem(type = ItemType.LOGIN, title = it, fields = mapOf("password" to "password"))
        }
        val report = PasswordHealth.audit(examples) { 3 }
        check(report.weakCount == 2 && report.reusedCount == 2 && report.breachedCount == 2)
        val offline = PasswordHealth.audit(examples) { -1 }
        check(offline.breachCheckFailed > 0 && offline.breachedCount == 0)
    }
    verify("clientWorkspace") { workspaceChecks(ctx) }
    verify("specialist") {
        val requests = mapOf(
            "Design a secure Android app with a REST API" to setOf("API","MOBILE"),
            "Create an incident response plan" to setOf("INCIDENT"),
            "Design a cloud network with audit logging" to setOf("CLOUD","LOGS"),
            "Explain role based access control" to setOf("IDENTITY"),
            "Plan disaster recovery" to setOf("RECOVERY"),
            "Create a threat model" to setOf("THREAT")
        )
        for ((request,expected) in requests) {
            val plan = checkNotNull(TrainedAdvice.answer(request,null)) { request }
            check(plan.guideKey?.split('/')?.drop(1)?.toSet() == expected) { "$request -> ${plan.guideKey}" }
            val why = checkNotNull(TrainedAdvice.answer("Trade-offs",plan.guideKey))
            val test = checkNotNull(TrainedAdvice.answer("Verification checklist",why.guideKey))
            check(setOf(plan.text,why.text,test.text).size == 3)
            check(listOf(plan,why,test).all { it.route == null && it.action == null && it.guideKey == plan.guideKey })
        }
        check(TrainedAdvice.answer("Check message: design a secure API",null)==null)
        check(TrainedAdvice.answer("Verification checklist",null)==null)
    }
    verify("assistant") {
        val text = "Buy gift cards now. Pay with gift cards. Amazon gift cards or iTunes cards. Send me the codes immediately."
        val verdict = checkNotNull(app.vigil.security.scamintel.ScamIntelligence.analyze(text))
        check(verdict.summary in AiAssistant.converse(ctx, "Check message: $text").text)
        check(AiAssistant.history.value.none { text in it.text })
        check("No enabled scam pattern" in AiAssistant.converse(ctx, "Check message: See you at lunch on Saturday").text)
        check("locked" in AiAssistant.runScan(ctx, "passwords"))
        check("monitoring is off" in AiAssistant.runScan(ctx, "tracker"))
        check("monitoring is off" in AiAssistant.runScan(ctx, "radar"))
    }
    verify("personalChecks") {
        runBlocking {
            val history = AiAssistant.history.value.toList()
            val payment = PersonalAi.ask(ctx, "Check payment: Please wire money to new bank details. Account number 1234567890.")
            check(payment.route == "payment" && payment.saveable && "Payment warning" in payment.text) { payment.text }
            val message = PersonalAi.ask(ctx, "Check message: See you at lunch on Saturday")
            check(message.blockHost == null && "No strong warning" in message.text) { message.text }
            val link = PersonalAi.ask(ctx, "Check link: https://example.com")
            check("example.com" in link.text && link.route == "links")
            check(PersonalAi.ask(ctx, "Check message: " + "x".repeat(20001)).route == null)
            check(AiAssistant.history.value == history)
            val saved = PersonalAi.save(message)
            check(saved.route == "evidence")
            check(EvidenceRepository.verifyIntegrity().valid)
            check(EvidenceRepository.all().any { it.kind == "ASSISTANT_REPORT" && it.originalPayload.contains(message.text) })
            check(PersonalAi.ask(ctx, "Verify evidence").text.contains("passed"))
        }
    }
    verify("personalStatus") {
        runBlocking {
            val items = PersonalAi.health(ctx)
            for (route in protectionCenters.flatMap { it.tools.map { tool -> tool.second } }.distinct()) {
                val answer = PersonalAi.protection(items, route)
                check(answer.text.isNotBlank() && answer.text != "Status unavailable.") { route }
            }
            check(PersonalAi.ask(ctx, "Is my VPN working?").route == "vpn")
            check(PersonalAi.ask(ctx, "Daily briefing").source == "24-hour briefing")
            check(PersonalAi.ask(ctx, "Explain latest alert").source.startsWith("Event log"))
            check(PersonalAi.ask(ctx, "Linked alerts").route == "incidents")
            check(!BriefingWorker.enabled(ctx))
            for (type in Attachment.entries) {
                if (!Licensing.has(type.feature))
                    check(PersonalAi.attachment(ctx, android.net.Uri.EMPTY, type).route == "license")
            }
        }
    }
    verify("confirmedDns") {
        val domain = "qa-${UUID.randomUUID()}.test"
        try {
            check(DnsBlocker.updateConfirmed(domain, true))
            check(!DnsBlocker.updateConfirmed(domain, true))
            check(DnsBlocker.shouldBlock("sub.$domain"))
            check(File(ctx.filesDir, "dns_custom_blocklist.txt").readLines().contains(domain))
        } finally {
            DnsBlocker.updateConfirmed(domain, false)
        }
        check(!DnsBlocker.shouldBlock(domain))
        check(!File(ctx.filesDir, "dns_custom_blocklist.txt").readLines().contains(domain))
    }
    verify("subscriptionDates") {
        val name = "QA" + UUID.randomUUID().toString().take(4)
        val day = java.time.LocalDate.now().plusDays(3)
        val notice = "Your $name subscription expires on $day. Private marker AABB."
        val original = Subscriptions.load(ctx)
        try {
            runBlocking {
                repeat(2) { PersonalAi.ask(ctx, "Check subscription: $notice") }
                val candidate = Subscriptions.items.value.single { it.service == name }
                check(candidate.kind == Milestone.END && !candidate.confirmed)
                check(Subscriptions.due(Subscriptions.items.value, java.time.LocalDate.now()).none { it.id == candidate.id })
                Subscriptions.confirm(ctx, candidate)
                check(PersonalAi.ask(ctx, "When does my $name subscription end?").text.contains(day.toString()))
                check(PersonalAi.ask(ctx, "Daily briefing").text.contains(name))
                val file = File(ctx.noBackupFilesDir, "subscriptions.vjson")
                check(file.exists() && !file.readText().contains(name))
                val plain = app.vigil.security.core.PrivateRecords(file).read { it }!!
                check(name in plain && "AABB" !in plain)
                Subscriptions.remove(ctx, candidate.id)
                check(Subscriptions.load(ctx).toSet() == original.toSet())
            }
        } finally {
            Subscriptions.items.value.filter { it.service == name }.forEach { Subscriptions.remove(ctx, it.id) }
        }
    }
    verify("navigation") { checkNavigation(log) }
    check(failures.isEmpty()) { "Failed $failures" }
}

internal fun Instrumentation.checkNavigation(log: Bundle) {
    val previous = Prefs.onboarded
    Prefs.onboarded = true
    var activity: MainActivity? = null
    try {
        val screen = startActivitySync(Intent(targetContext, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)) as MainActivity
        activity = screen
        fun capture(route: String) {
            if (targetContext.packageName.endsWith(".debug") && android.os.Build.HARDWARE.startsWith("ranchu") &&
                java.io.File(targetContext.cacheDir,"capture-qa").exists()) {
                Thread.sleep(500)
                // Render only this isolated test composition. Secure window flags remain intact.
                lateinit var shot: android.graphics.Bitmap
                runOnMainSync {
                    val root = screen.window.decorView.findViewById<android.view.View>(android.R.id.content)
                    shot = android.graphics.Bitmap.createBitmap(root.width,root.height,android.graphics.Bitmap.Config.ARGB_8888)
                    root.draw(android.graphics.Canvas(shot))
                }
                java.io.File(targetContext.cacheDir,"qa-$route.png").outputStream().use { out ->
                    check(shot.compress(android.graphics.Bitmap.CompressFormat.PNG, 100, out))
                }
                shot.recycle()
            }
        }
        var controller: NavHostController? = null
        runOnMainSync {
            screen.setContent {
                val nav = rememberNavController()
                SideEffect { controller = nav }
                VigilTheme { Root(remember { mutableStateOf(null) }, remember { mutableStateOf(null) }, nav) }
            }
        }
        fun awaitScreen(route: String) {
            val limit = SystemClock.elapsedRealtime() + 15000
            do {
                Thread.sleep(100)
                var ready = false
                runOnMainSync {
                    val entry = controller?.currentBackStackEntry
                    ready = entry?.destination?.route == route && entry.lifecycle.currentState == Lifecycle.State.RESUMED
                }
                if (ready) return
            } while (SystemClock.elapsedRealtime() < limit)
            error("Screen did not resume: $route")
        }
        awaitScreen("home")
        var routes = emptyList<String>()
        runOnMainSync { routes = controller!!.graph.mapNotNull { it.route } }
        check(routes.containsAll(protectionCenters.flatMap { it.tools.map { tool -> tool.second } }))
        routes.forEach { route ->
            android.util.Log.i("VigilQA", "Opening $route")
            runOnMainSync { controller!!.navigate(route) { popUpTo("home"); launchSingleTop = true } }
            awaitScreen(route)
            capture(route)
        }
        check(routes.containsAll(EventKind.entries.map(PersonalAi::eventRoute)))
        log.putInt("resumedRoutes", routes.size)
        // Render the assistant shell independently of the navigation paywall. No entitlement is changed.
        runOnMainSync { screen.setContent { VigilTheme { androidx.compose.material3.Surface { AiAssistantScreen() } } } }
        waitForIdleSync()
        // Compose exposes virtual descendants. The platform text search can omit these.
        fun controls(): List<android.view.accessibility.AccessibilityNodeInfo> {
            val all = mutableListOf<android.view.accessibility.AccessibilityNodeInfo>()
            fun visit(node: android.view.accessibility.AccessibilityNodeInfo?) {
                if (node == null) return
                all.add(node)
                for (i in 0 until node.childCount) visit(node.getChild(i))
            }
            visit(uiAutomation.rootInActiveWindow)
            return all
        }
        fun find(label: String): android.view.accessibility.AccessibilityNodeInfo {
            val until = SystemClock.elapsedRealtime() + 12000
            do {
                controls().firstOrNull {
                    it.text?.toString() == label || it.contentDescription?.toString() == label
                }?.let { return it }
                Thread.sleep(150)
            } while (SystemClock.elapsedRealtime() < until)
            error("Assistant control missing: $label. Nodes: ${controls().map { it.className }.take(15)}")
        }
        fun tap(label: String) {
            val target = generateSequence(find(label)) { it.parent }.first { it.isClickable }
            check(target.performAction(android.view.accessibility.AccessibilityNodeInfo.ACTION_CLICK))
            // The voice panel animates continuously. Let the next bounded find() await its control.
            runOnMainSync { }
        }
        find("Ask ShieldLark")
        find("AI settings")
        capture("qa_personal")
        android.util.Log.i("VigilQA", "Assistant rendered")
        tap("Talk")
        find("Start listening")
        tap("Back to chat")
        log.putString("voicePanel", "opened and dismissed")
        tap("ShieldLark tools")
        tap("Ask anything")
        find("Ask about any topic")
        capture("qa_chat")
        val input = controls().first { it.isEditable }
        check(input.performAction(android.view.accessibility.AccessibilityNodeInfo.ACTION_SET_TEXT, Bundle().apply {
            putCharSequence(android.view.accessibility.AccessibilityNodeInfo.ACTION_ARGUMENT_SET_TEXT_CHARSEQUENCE,
                "Design a secure Android app with a REST API")
        }))
        val draftDeadline = SystemClock.elapsedRealtime() + 5000
        while (controls().none { it.isEditable && it.text?.toString()?.contains("REST API") == true }) {
            check(SystemClock.elapsedRealtime() < draftDeadline) { "The architecture example did not populate the draft" }
            Thread.sleep(150)
        }
        log.putString("architectureDraft", "passed")
        tap("Ask anything")
        tap("ShieldLark tools")
        tap("History")
        find("This session")
        tap("Checks")
        for (item in listOf("message","link","payment","email","receipt")) find("Check $item")
        tap("Shortcuts")
        find("Phone checkup")
        find("Daily briefing")
        if (controls().none { it.text?.toString() == "Learn from a file" }) {
            val column = generateSequence(find("Daily briefing")) { it.parent }.first { it.isScrollable }
            check(column.performAction(android.view.accessibility.AccessibilityNodeInfo.ACTION_SCROLL_FORWARD))
            Thread.sleep(500)
        }
        find("Learn from a file")
        tap("Checks")
        // Subscriptions exists in both tabs. Wait for the new list, not a stale
        // accessibility node owned by the outgoing Shortcuts composition.
        find("Check something")
        tap("Subscriptions")
        find("Add manually")
        tap("Review")
        find("Paste notice")
        tap("Settings")
        find("Detect new notices")
        tap("Dates")
        find("Add manually")
        log.putString("assistantTabs", "chat, checks, shortcuts, history and three subscription tabs")
        capture("qa_subscriptions")
        uiAutomation.performGlobalAction(android.accessibilityservice.AccessibilityService.GLOBAL_ACTION_BACK)
        Thread.sleep(600)
        tap("Tools")
        val title = find("Personal AI tools")
        Thread.sleep(500)
        if (controls().none { it.text?.toString() == "Network scan" }) {
            val list = generateSequence(title) { it.parent }.first { it.isScrollable }
            check(list.performAction(android.view.accessibility.AccessibilityNodeInfo.ACTION_SCROLL_FORWARD))
            Thread.sleep(500)
        }
        tap("Network scan")
        find("Check this network?")
        tap("Cancel")
        find("Ask ShieldLark")
        log.putString("personalScreen", "rendered, tools opened and network scan cancelled before execution")
        runOnMainSync { screen.setContent { VigilTheme { app.vigil.security.workspace.ClientScreen {} } } }
        waitForIdleSync()
        find("Client workspaces")
        tap("Create")
        find("Repeat password")
        capture("qa_create")
        tap("Restore")
        find("Backup password")
        capture("qa_restore")
        tap("Open")
        find("Workspace code")
        capture("qa_open")
        log.putString("workspaceScreen", "open, create and restore controls passed")
    } finally {
        runOnMainSync { activity?.finish() }
        Prefs.onboarded = previous
    }
}
