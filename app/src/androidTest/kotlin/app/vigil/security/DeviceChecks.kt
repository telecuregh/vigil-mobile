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

/** Explicit QA runner for a disposable debug installation. No external accounts or network. */
class DeviceChecks : Instrumentation() {
    private var channels = false
    private var chatOnly = false
    private var requests = false
    private var mailCards = false
    private var sender = false
    private var inbox = false
    private var voice = false
    private var screens = false
    override fun onCreate(arguments: Bundle?) {
        super.onCreate(arguments)
        channels = arguments?.getString("suite") == "channels"
        chatOnly = arguments?.getString("suite") == "chat"
        inbox = arguments?.getString("suite") == "inbox"
        voice = arguments?.getString("suite") == "voice"
        screens = arguments?.getString("suite") == "screens"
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
