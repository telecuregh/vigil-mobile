package app.vigil.security.guardian

import android.content.ComponentName
import android.content.Context
import android.service.notification.NotificationListenerService
import androidx.work.WorkManager
import app.vigil.security.baseline.Baseline
import app.vigil.security.core.Feedback
import app.vigil.security.core.OwnExamples
import app.vigil.security.core.Prefs
import app.vigil.security.email.*
import app.vigil.security.guardian.RepairPolicy.Memory
import app.vigil.security.guardian.RepairPolicy.Signal
import app.vigil.security.guardian.RepairPolicy.Result
import app.vigil.security.license.Licensing
import app.vigil.security.update.UpdateScheduler
import app.vigil.security.update.UpdateManager
import app.vigil.security.knowledge.KnowledgeSync
import app.vigil.security.knowledge.KnowledgeHub
import app.vigil.security.ml.PhishList
import app.vigil.security.ml.MessageModel
import app.vigil.security.overlay.OverlayGuard
import app.vigil.security.screening.VigilNotificationListener
import java.util.concurrent.TimeUnit
import kotlinx.coroutines.flow.MutableStateFlow

internal object SelfCare {
    data class Report(val lines:List<String>,val restored:Int,val lessons:Int,val at:Long) {
        fun summary():String = if (lines.isEmpty()) "No eligible background checks were available."
            else lines.joinToString("\n") + "\n" + if (lessons >= 0) "I have $lessons local message examples." else "I couldn't read the local examples."
    }
    val latest = MutableStateFlow<Report?>(null)

    // Called off the UI thread. No message, account, token or notification content enters the report.
    @Synchronized fun check(app:Context, force:Boolean=false, testModel:Boolean=false):Report {
        val now = System.currentTimeMillis()
        if (!force) latest.value?.takeIf { now-it.at in 0..59_999L }?.let { return it }
        if (!Prefs.onboarded) return Report(emptyList(),0,0,now)
        val prefs = app.getSharedPreferences("protection_repair",Context.MODE_PRIVATE)
        val changes = prefs.edit()
        val lines = mutableListOf<String>()
        var recovered = 0
        var pending = false
        fun inspect(key:String, label:String, read:()->Signal, restore:()->Unit) {
            val past = Memory(prefs.getInt(key+"_tries",0),prefs.getLong(key+"_last",0),prefs.getInt(key+"_up",0))
            val result = RepairPolicy.check(past,now,read,restore)
            if (result.result == Result.FAILED && key != "model") pending = true
            val m = result.memory
            if (m != past) changes.putInt(key+"_tries",m.attempts).putLong(key+"_last",m.last).putInt(key+"_up",m.restored)
            recovered += m.restored
            val detail = when (result.result) {
                Result.INACTIVE -> return
                Result.NEEDS_ACCESS -> "needs Android notification access"
                Result.UNKNOWN -> "couldn't be checked"
                Result.READY -> when (key) {
                    "listener" -> "is connected"
                    "model" -> "passed both local checks"
                    else -> "is scheduled"
                }
                Result.RESTORED -> when (key) {
                    "listener" -> "reconnected"
                    "model" -> "is responding correctly again"
                    else -> "schedule is back"
                }
                Result.WAIT -> "is still missing. I'll check again later"
                Result.FAILED -> "hasn't recovered yet"
            }
            lines += "$label $detail"
        }
        fun schedule(name:String, label:String, enabled:()->Boolean, restore:()->Unit) {
            inspect(name,label,{
                if (!enabled()) Signal.INACTIVE
                else if (WorkManager.getInstance(app).getWorkInfosForUniqueWork(name)
                        .get(2,TimeUnit.SECONDS).any { !it.state.isFinished }) Signal.READY
                else Signal.MISSING
            },restore)
        }
        if (testModel && MessageModel.healthy()==null) {
            runCatching { MessageModel.reload(app) }
        }
        inspect("model","Message model",{
            when (MessageModel.healthy()) {
                null -> Signal.INACTIVE
                true -> Signal.READY
                false -> Signal.MISSING
            }
        }) { MessageModel.reload(app) }
        schedule(EmailSyncWorker.WORK,"Email screening",{
            Licensing.has(Licensing.Feature.EMAIL) && (EmailOAuthManager.accounts(app).isNotEmpty() || ImapMail.isConnected(app))
        }) { EmailSyncWorker.enqueue(app) }
        schedule(Baseline.WORK_PERIODIC,"Change Watch",{ Baseline.permitted() }) { Baseline.ensurePeriodic(app) }
        schedule(UpdateScheduler.WORK,"Update check",{ UpdateManager.channelUrl().isNotBlank() }) { UpdateScheduler.ensureScheduled(app) }
        schedule(KnowledgeSync.WORK,"Knowledge updates",{ KnowledgeHub.isAllowed() }) { KnowledgeSync.schedule(app) }
        schedule(PhishList.WORK,"Phishing list refresh",{ Licensing.has(Licensing.Feature.LIVE_LINKS) }) { PhishList.schedule(app) }
        schedule(PhishList.MOBILE,"Backup phishing list refresh",{ Licensing.has(Licensing.Feature.LIVE_LINKS) }) { PhishList.schedule(app) }
        inspect("listener","Notification screening",{
            when {
                !Prefs.notifScreening || !Licensing.has(Licensing.Feature.NOTIFICATION_GUARD) || !Licensing.has(Licensing.Feature.EMAIL) -> Signal.INACTIVE
                !OverlayGuard.isNotificationListenerEnabled(app) -> Signal.NEEDS_ACCESS
                VigilNotificationListener.connected -> Signal.READY
                else -> Signal.MISSING
            }
        }) {
            NotificationListenerService.requestRebind(ComponentName(app,VigilNotificationListener::class.java))
        }
        changes.apply()
        // WorkManager commits asynchronously. Reobserve once while the retry cooldown is in force.
        if (pending) android.os.Handler(android.os.Looper.getMainLooper()).postDelayed({
            Guardian.checkRecovery(app)
        },5_000L)
        return Report(lines,recovered,runCatching { OwnExamples.current(Feedback.examples()).size }.getOrDefault(-1),now).also { latest.value=it }
    }
}
