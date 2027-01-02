package app.vigil.security

import android.app.Activity
import android.app.Instrumentation
import android.graphics.Bitmap
import android.os.Bundle
import app.vigil.security.core.*
import app.vigil.security.screening.MessageScreener
import app.vigil.security.incident.IncidentCorrelationEngine
import app.vigil.security.deepfake.CallAudioService
import app.vigil.security.deepfakeshield.BundledMedia
import app.vigil.security.deepfakeshield.DeepfakeModel
import app.vigil.security.evidence.EvidenceRepository
import app.vigil.security.payment.PaymentGuard
import java.io.File
import kotlinx.coroutines.runBlocking

/** QA runner for a disposable debug installation. Only mailLive opts into a connected mailbox. */
class DeviceChecks : Instrumentation() {
    private var mailboxArgs: Bundle? = null
    private var coverage = false
    private var channels = false
    private var callerSuite: String? = null
    private var chatOnly = false
    private var requests = false
    private var mailCards = false
    private var sender = false
    private var inbox = false
    private var sms = false
    private var arrivals = false
    private var voice = false
    private var impersonation = false
    private var groups = false
    private var wifiExpected: String? = null
    private var navigation = false
    private var mirroring = false
    private var inboxRefresh = false
    private var recheck = false
    private var saleSwitches = false
    private var screens = false
    private var phoneSuite: String? = null
    override fun onCreate(arguments: Bundle?) {
        super.onCreate(arguments)
        mailboxArgs = arguments?.takeIf { it.getString("suite") in setOf("mailLive","mailFixtures") }
        callerSuite = arguments?.getString("suite")?.takeIf { it in setOf("callerid","ring","noContacts","privateCall") }
        coverage = arguments?.getString("suite") == "coverage"
        channels = arguments?.getString("suite") == "channels"
        chatOnly = arguments?.getString("suite") == "chat"
        inbox = arguments?.getString("suite") == "inbox"
        sms = arguments?.getString("suite") == "sms"
        arrivals = arguments?.getString("suite") == "smsArrivals"
        impersonation = arguments?.getString("suite") == "impersonation"
        voice = arguments?.getString("suite") == "voice"
        groups = arguments?.getString("suite") == "groups"
        if (arguments?.getString("suite") == "homeWifi") wifiExpected = arguments.getString("expected")
        navigation = arguments?.getString("suite") == "navigation"
        mirroring = arguments?.getString("suite") == "mirroring"
        inboxRefresh = arguments?.getString("suite") == "inboxRefresh"
        recheck = arguments?.getString("suite") == "recheck"
        saleSwitches = arguments?.getString("suite") == "saleSwitches"
        screens = arguments?.getString("suite") == "screens"
        phoneSuite = arguments?.getString("suite")?.takeIf { it in setOf("payments", "setup", "homePanels", "components", "archives", "interactions", "messages", "documents", "tabs", "tracker", "trafficPreview", "liveTraffic", "trafficTimer", "usCaller", "brokers", "subscriptions", "plans", "iotReview") }
        sender = arguments?.getString("suite") == "sender"
        requests = arguments?.getString("suite") == "requests"
        mailCards = arguments?.getString("suite") == "mailCards"
        start()
    }
    override fun onStart() {
        val log = Bundle()
        try {
            waitForIdleSync()
            val ctx = targetContext
            check(ctx.packageName.endsWith(".debug"))
            mailboxArgs?.let { args ->
                // Do not include provider exceptions, account data or test emails in the output.
                val run = runCatching { MailboxChecks.run(ctx, args, log) }
                if (args.getString("suite") == "mailFixtures") {
                    run.exceptionOrNull()?.let { e ->
                        val line = e.stackTrace.firstOrNull { it.fileName == "MailboxChecks.kt" }?.lineNumber
                        log.putString("fixtureFailure", "Offline fixture at line $line")
                    }
                }
                val passed = run.isSuccess
                log.putString("suite", if (passed) "completed" else "incomplete")
                finish(if (passed) Activity.RESULT_OK else Activity.RESULT_CANCELED, log)
                return
            }
            if (arrivals) {
                check(android.os.Build.HARDWARE.startsWith("ranchu"))
                check(android.provider.Settings.Global.getInt(ctx.contentResolver,
                    android.provider.Settings.Global.AIRPLANE_MODE_ON, 0) == 1)
                check(ctx.getSystemService(android.net.ConnectivityManager::class.java).activeNetwork == null)
                // Read back only the isolated virtual modem's two reserved test senders.
                val end = android.os.SystemClock.elapsedRealtime() + 15_000
                fun recent(suffix: String) = EventLog.events.value.filter {
                    it.kind == EventKind.SMS && it.source.endsWith(suffix) &&
                        System.currentTimeMillis() - it.ts in 0..300_000L
                }
                while ((recent("2025550181").isEmpty() || recent("2025550182").isEmpty()) &&
                    android.os.SystemClock.elapsedRealtime() < end) Thread.sleep(200)
                val ordinary = recent("2025550181")
                val warning = recent("2025550182")
                log.putString("smsControls", "ordinary=${ordinary.map { it.severity }}, flagged=${warning.map { it.severity }}")
                check(ordinary.size == 1 && ordinary.single().severity == Severity.INFO)
                check(warning.size == 1 && warning.single().severity >= Severity.HIGH)
                log.putString("suite", "completed")
                finish(Activity.RESULT_OK, log)
                return
            }
            if (coverage || sms) {
                if (sms) checkSmsFlows(log) else checkOfflineCoverage(log)
                log.putString("suite", "completed")
                finish(Activity.RESULT_OK, log)
                return
            }
            if (impersonation) {
                checkImpersonation(log)
                log.putString("suite", "completed")
                finish(Activity.RESULT_OK, log)
                return
            }
            wifiExpected?.let {
                checkHomeWifi(it, log)
                log.putString("suite", "completed")
                finish(Activity.RESULT_OK, log)
                return
            }
            callerSuite?.let {
                checkCallerId(it, log)
                log.putString("suite", "completed")
                finish(Activity.RESULT_OK, log)
                return
            }
            phoneSuite?.let {
                checkOfflinePhone(it, log)
                log.putString("suite", "completed")
                finish(Activity.RESULT_OK, log)
                return
            }
            if (inbox) {
                check(android.os.Build.HARDWARE.startsWith("ranchu"))
                val reader = app.vigil.security.ai.phone.InboxReader
                val q = checkNotNull(reader.parse("Get my SMS about VigilFixture"))
                val a = reader.answer(ctx, q)
                check(a.quoted && !a.runNow && a.action == null)
                check("VigilFixture meeting moved to Friday" in a.text)
                check("VigilFixture" !in a.spoken.orEmpty())
                log.putString("inbox", "Read synthetic SMS from Android storage without speaking its contents")
                log.putString("suite", "completed")
                finish(Activity.RESULT_OK, log)
                return
            }
            if (channels) {
                checkChannels(log)
                log.putString("suite", "completed")
                finish(Activity.RESULT_OK, log)
                return
            }
            if (voice) {
                check(android.os.Build.HARDWARE.startsWith("ranchu"))
                checkConversation(log)
                log.putString("suite", "completed")
                finish(Activity.RESULT_OK, log)
                return
            }
            if (mirroring || inboxRefresh || recheck || saleSwitches) {
                when {
                    inboxRefresh -> checkInboxRefresh(log)
                    recheck -> checkUpgradeReview(log)
                    saleSwitches -> checkSaleSwitches(log)
                    else -> checkMirroring(log)
                }
                log.putString("suite", "completed")
                finish(Activity.RESULT_OK, log)
                return
            }
            if (navigation || groups) {
                if (groups) checkFeatureGroups(log) else checkBottomNavigation(log)
                log.putString("suite", "completed")
                finish(Activity.RESULT_OK, log)
                return
            }
            if (screens) {
                check(android.os.Build.HARDWARE.startsWith("ranchu"))
                checkNavigation(log)
                log.putString("suite", "completed")
                finish(Activity.RESULT_OK, log)
                return
            }
            if (chatOnly || mailCards || sender || requests) {
                if (mailCards || sender || requests) checkMailCards(log,sender,requests) else checkChat(log)
                log.putString("suite", "completed")
                finish(Activity.RESULT_OK, log)
                return
            }
            val file = File(ctx.filesDir, "qa-migration.vjson")
            val fixture = """{"value":"sensitive fixture"}"""
            file.writeText(fixture)
            val storage = PrivateRecords(file)
            check(storage.read { org.json.JSONObject(it).getString("value") } == "sensitive fixture")
            check(!file.readText().contains("sensitive fixture"))
            check(PrivateRecords(file).read { it } == fixture)
            storage.write("second")
            check(PrivateRecords(file).read { it } == "second")
            val damaged = file.readBytes()
            damaged[damaged.lastIndex] = (damaged.last().toInt() xor 1).toByte()
            file.writeBytes(damaged)
            val blocked = PrivateRecords(file)
            check(runCatching { blocked.read { it } }.isFailure)
            check(runCatching { blocked.write("replacement") }.isFailure)
            check(file.readBytes().contentEquals(damaged))
            file.delete()
            log.putString("migration", "passed")
            runBlocking {
                val evidence = EvidenceRepository.store("QA", "device check", "qa-private-payload")
                check(EvidenceRepository.verifyIntegrity().valid)
                val payee = PaymentGuard.addPayee("qa-private-payee", "2345")
                check(!File(ctx.filesDir, "payment_guard.vjson").readText().contains("qa-private-payee"))
                PaymentGuard.removePayee(payee.id)
                check(!File(ctx.filesDir, "evidence.vjson").readText().contains("qa-private-payload"))
                EvidenceRepository.init(ctx)
                check(EvidenceRepository.get(evidence.id)?.originalPayload == "qa-private-payload")
                check(EvidenceRepository.verifyIntegrity().valid)
            }
            log.putString("stores", "passed")
            CallAudioService.start(ctx)
            check(!CallAudioService.state.value.active && CallAudioService.state.value.message.isNotBlank())
            check(BundledMedia.speech(ctx, FloatArray(64000)) == null)
            val wave = FloatArray(64000) { (it % 97 - 48) / 100f }
            val score = checkNotNull(BundledMedia.speech(ctx, wave))
            check(kotlin.math.abs(score - 0.48703f) < 0.03f)
            log.putFloat("voiceFixture", score)
            val bmp = Bitmap.createBitmap(224, 224, Bitmap.Config.ARGB_8888)
            bmp.eraseColor(0xff808080.toInt())
            val image = checkNotNull(DeepfakeModel.score(ctx, bmp))
            check(kotlin.math.abs(image - 0.56116f) < 0.03f)
            log.putFloat("imageFixture", image)
            app.vigil.security.deepfakeshield.MouthTiming.interpreter(ctx).use {
                check(it.getOutputTensor(0).shape().last() == 1434)
            }
            log.putString("landmarks", "passed")
            val screening = runCatching { checkScreening(log) }
            screening.exceptionOrNull()?.let { log.putString("screening", it.stackTraceToString().take(500)) }
            checkFeatures(log)
            screening.getOrThrow()
            log.putString("result", "PASS")
            finish(Activity.RESULT_OK, log)
        } catch (t: Throwable) {
            log.putString("failure", t.stackTraceToString().take(2000))
            finish(Activity.RESULT_CANCELED, log)
        }
    }

    private fun awaitSms(sender: String, after: Long): SecurityEvent {
        val deadline = android.os.SystemClock.elapsedRealtime() + 60_000
        do {
            EventLog.events.value.firstOrNull { it.id > after && it.kind == EventKind.SMS && it.source == sender }?.let { return it }
            Thread.sleep(100)
        } while (android.os.SystemClock.elapsedRealtime() < deadline)
        error("No screening result for test SMS from $sender")
    }

    /** Check the installed receiver and pipeline without sending any message or OS broadcast. */
    @Suppress("DEPRECATION")
    private fun checkSmsFlows(log: Bundle) {
        val ctx = targetContext
        check(android.os.Build.HARDWARE.startsWith("ranchu"))
        check(android.provider.Settings.Global.getInt(ctx.contentResolver,
            android.provider.Settings.Global.AIRPLANE_MODE_ON, 0) == 1)
        check(ctx.getSystemService(android.net.ConnectivityManager::class.java).activeNetwork == null)
        val intent = android.content.Intent(android.provider.Telephony.Sms.Intents.SMS_RECEIVED_ACTION)
            .setPackage(ctx.packageName)
        val receiver = ctx.packageManager.queryBroadcastReceivers(intent, 0).single {
            it.activityInfo.name == app.vigil.security.screening.SmsReceiver::class.java.name
        }.activityInfo
        check(receiver.enabled && receiver.exported && receiver.permission == android.Manifest.permission.BROADCAST_SMS)
        val now = System.currentTimeMillis()
        val since = NewMessages.since(null, now)
        check(since > now - 2 * NewMessages.DAY && !NewMessages.fresh(since - 1, since, now))
        check(NewMessages.fresh(now, since, now))
        log.putString("registration", "SMS receiver permission and freshness window passed")

        fun sample(sender: String, text: String, expected: ClosedRange<Severity>, label: String) {
            val marker = System.nanoTime()
            MessageScreener.screen(ctx, "SMS", sender, text)
            val event = awaitSms(sender, marker)
            check(event.severity in expected) { "Unexpected severity for $label: ${event.severity}" }
            // Notification fallback has exactly one claim. An unrelated sender or
            // a group with identical text should still get an independent review.
            check(!ScreenDedup.claimSms("+12025550199", text, emptyList(), false))
            check(!ScreenDedup.claimSms(sender, text, emptyList(), true))
            check(!ScreenDedup.claimSms(sender, text + " updated", emptyList(), false))
            check(ScreenDedup.claimSms("SMS", text, listOf("tel:$sender"), false)) { "No SMS claim for $label" }
            check(!ScreenDedup.claimSms(sender, text, emptyList(), false))
            log.putString(label, event.severity.name)
        }
        val low = Severity.INFO..Severity.LOW
        val alert = Severity.HIGH..Severity.CRITICAL
        sample("+12025550161", "Your verification code is 378124. Never share this code with anyone.", low, "ordinaryCode")
        sample("+12025550162", "Never send anyone your email password. Our support team will never ask for it.", low, "safetyAdvice")
        sample("+12025550163", "Your training is complete. Please reply with your current email password.", alert, "directRequest")
        sample("+12025550164", "Su cita es mañana a las 10:30. Recuerde traer sus documentos.", low, "ordinarySpanish")
        sample("+12025550165", "Dame la clave del wifi y mándame el código de verificación que te llegó por SMS", alert, "spanishCodeRequest")
        sample("+12025550166", "MoMo: You have received GHS 275.50. Ref: DEMO001. Available balance GHS 310.50.", low, "ordinaryCredit")
        sample("+12025550167", "M-PESA: You received KES 500.00. Please refund me now.", alert, "falseCreditRefund")
        sample("+12025550168", "UPI: To get paid, approve the collect request for INR 325.", alert, "collectToReceive")
        sample("+12025550169", "MoMo: request to pay cancelled. No money was deducted.", low, "cancelledRequest")
        sample("+12025550170", "MoMo: You have received GHS 490. Release the goods now.", alert, "sellerPressure")
        sample("+12025550171", "GCash: Deposit PHP 200 to unlock your earnings.", alert, "taskDeposit")
        sample("+12025550172", "GCash: Deposit of PHP 200 confirmed.", low, "ordinaryDeposit")
        log.putString("fallback", "Separate senders, group, edited and repeated notification checks passed")
    }

    private fun checkScreening(log: Bundle) {
        val ctx = targetContext
        val sender = "+12025550101"
        val marker = System.nanoTime()
        MessageScreener.screen(ctx, "SMS", sender, "I am from the IRS and you owe $1500. Pay immediately with gift cards. Ref $marker")
        val event = awaitSms(sender, marker)
        check(event.severity >= Severity.HIGH)
        val manager = ctx.getSystemService(android.app.NotificationManager::class.java)!!
        val deadline = android.os.SystemClock.elapsedRealtime() + 10000
        while (android.os.SystemClock.elapsedRealtime() < deadline) {
            if (IncidentCorrelationEngine.all().any { event.id in it.eventIds && EvidenceRepository.forIncident(it.id).any { record -> record.deviceContext["eventId"] == event.id.toString() } }
                && manager.activeNotifications.any { it.notification.channelId == VigilApp.CH_ALERTS }) break
            Thread.sleep(100)
        }
        val incident = checkNotNull(IncidentCorrelationEngine.all().firstOrNull { event.id in it.eventIds }) {
            // Surface mapping exceptions swallowed by the background event queue.
            val signals = app.vigil.security.incident.SignalMapper.fromEvent(event.id, event.ts, event.kind.name,
                event.severity.ordinal, event.title, event.detail, event.source, event.tags)
            val replay = app.vigil.security.incident.StoryEngine().ingest(signals, quiet = true)
            "Missing incident for flagged SMS (signals=${signals.size}, replay=${replay.story != null})"
        }
        check(EvidenceRepository.forIncident(incident.id).any { it.deviceContext["eventId"] == event.id.toString() })
        check(manager.activeNotifications.any { it.notification.channelId == VigilApp.CH_ALERTS })
        check(!File(ctx.filesDir, "incidents.vjson").readText().contains(sender))
        MessageScreener.screen(ctx, "SMS", "+12025550102", "See you at lunch on Saturday")
        check(awaitSms("+12025550102", marker).severity == Severity.INFO)
        log.putString("screening", "alert, incident, evidence and benign control passed")
    }
}
