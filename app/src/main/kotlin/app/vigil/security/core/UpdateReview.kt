package app.vigil.security.core

import android.content.Context
import android.util.AtomicFile
import androidx.work.*
import app.vigil.security.BuildConfig
import app.vigil.security.ml.ScamAnalyzer
import app.vigil.security.ml.UrlAnalyzer
import app.vigil.security.proof.ProofStore
import java.io.File
import kotlinx.coroutines.*
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.serialization.Serializable
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json

/** Read-only replay. Neither a new incident nor a correction to the original evidence. */
internal object UpdateReview {
    enum class Change { STRONGER, WEAKER, SAME, MISSING, UNSUPPORTED, ERROR }
    enum class Basis(val description:String) {
        CONTENT("Saved content only"), PHONE("Number today, no call audio"),
        HOST("Domain only, no page"), MAIL("Email content only, no sender verification"),
        RESEARCH("Saved evidence and domain checks")
    }
    @Serializable data class Row(val ts:Long,val old:Severity,val current:Severity?=null,
                                 val skipped:Change?=null,val basis:Basis=Basis.CONTENT, val research:DomainFinding?=null) {
        val change get() = skipped ?: when {
            current==null -> Change.MISSING
            current>old -> Change.STRONGER
            current<old -> Change.WEAKER
            else -> Change.SAME
        }
        val label get() = when(change) {
            Change.MISSING -> "Original content unavailable"
            Change.UNSUPPORTED -> "Needs the original live check"
            Change.ERROR -> "Recheck failed"
            else -> "${basis.description} · ${old.name} → ${current?.name}"
        }
    }
    @Serializable data class Report(val version:Int,val finished:Long,val rows:Map<Long,Row>,val resetBefore:Long=0L) {
        fun prior(e:SecurityEvent):Row? = rows[e.id]?.takeIf {
            e.isThreat && (e.ts < resetBefore || it.research != null) && it.ts==e.ts && it.old==e.severity
        }
        fun unverified(e:SecurityEvent):Boolean =
            e.severity>=Severity.MEDIUM && prior(e)?.let { it.skipped!=null || it.current==null }==true

        fun active(e:SecurityEvent):SecurityEvent? {
            val row=prior(e) ?: return e
            val rating=row.current?.takeIf { row.skipped==null }
            if (rating==null || rating<Severity.MEDIUM)
                return e.takeIf { e.severity<Severity.MEDIUM }
            return if (rating==e.severity) e else e.copy(severity=rating,score=0f)
        }

        fun visible(events:List<SecurityEvent>) = events.mapNotNull { e ->
            rows[e.id]?.takeIf { it.ts==e.ts && it.old==e.severity }?.let { e.id to it }
        }.toMap()
    }
    fun current(events:List<SecurityEvent>, saved:Report?=report.value) =
        events.filter { NewMessages.visible(it) }.let { if (saved==null) it else it.mapNotNull(saved::active) }

    val report = MutableStateFlow<Report?>(null)
    val status = MutableStateFlow("Preparing the update review…")
    fun summary(rows:Collection<Row>):String {
        if (rows.isEmpty()) return "No reviewed records remain in the Activity Log."
        val higher=rows.count { it.change==Change.STRONGER }
        val lower=rows.count { it.change==Change.WEAKER }
        val same=rows.count { it.change==Change.SAME }
        val checked=higher+lower+same
        val flagged=rows.count { it.old>=Severity.MEDIUM }
        val repeated=rows.count { it.old>=Severity.MEDIUM && it.current!=null }
        return "I could recheck $checked of ${rows.size} saved records, including $repeated of $flagged earlier warnings. $higher rated higher, $lower lower and $same stayed the same. ${rows.size-checked} couldn't be replayed."
    }
    fun replay(e:SecurityEvent, proof:String?, evaluate:(String,Boolean)->Severity):Row {
        fun skip(c:Change) = Row(e.ts,e.severity,skipped=c)
        if (e.kind !in setOf(EventKind.MESSAGE,EventKind.SMS,EventKind.EMAIL,EventKind.LINK))
            return skip(Change.UNSUPPORTED)
        // Other detail fields contain generated explanations, never feed those to the detector.
        val fallback = e.kind in setOf(EventKind.MESSAGE,EventKind.SMS) &&
            e.severity>=Severity.MEDIUM && " flagged: " in e.title && e.detail.length<=500
        val input = proof?.takeIf { it.isNotBlank() } ?: e.detail.takeIf { fallback && it.isNotBlank() }
            ?: return skip(Change.MISSING)
        if (e.kind != EventKind.LINK && app.vigil.security.screening.NoticePreview.placeholder(input)) return skip(Change.MISSING)
        val link=e.kind==EventKind.LINK
        if (link && (input.length>=2000 || input.any { it.isWhitespace() })) return skip(Change.MISSING)
        return try { Row(e.ts,e.severity,evaluate(input,link)) }
        catch (cancel:CancellationException) { throw cancel }
        catch (_:Exception) { skip(Change.ERROR) }
    }

    private val callTitles = setOf("Blocked a call from a number on your block list",
        "Blocked scam-pattern call", "Suspicious incoming call", "Incoming call screened")
    private val phone = Regex("""[+]?\d{3,15}""")
    private val host = Regex("""(?i)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}""")

    /** Use only original fields. Never reconstruct a call or a URL path from an alert. */
    fun reassess(e:SecurityEvent, proof:String?, evaluate:(EventKind,String)->Severity):Row {
        fun partial(input:String,basis:Basis):Row = try {
            Row(e.ts,e.severity,evaluate(e.kind,input),basis=basis)
        } catch (cancel:CancellationException) { throw cancel }
          catch (_:Exception) { Row(e.ts,e.severity,skipped=Change.ERROR,basis=basis) }

        if (e.kind==EventKind.CALL && e.title in callTitles) {
            return if (phone.matches(e.source)) partial(e.source,Basis.PHONE)
                else Row(e.ts,e.severity,skipped=Change.MISSING)
        }
        if (e.kind==EventKind.LINK && proof.isNullOrBlank() &&
            e.source.length<=253 && host.matches(e.source)) return partial(e.source,Basis.HOST)
        val row = replay(e,proof) { input,_ -> evaluate(e.kind,input) }
        return if (e.kind==EventKind.EMAIL) row.copy(basis=Basis.MAIL) else row
    }

    private fun file(ctx:Context) = AtomicFile(File(ctx.noBackupFilesDir,"update-review.sealed"))
    private val scope = CoroutineScope(SupervisorJob()+Dispatchers.IO)
    fun start(ctx:Context) {
        val app=ctx.applicationContext
        scope.launch {
            val saved=runCatching {
                val bytes=KeystoreCrypto.open(KeystoreCrypto.KEY_LOG,file(app).readFully())
                Json.decodeFromString<Report>(bytes.decodeToString())
            }.getOrNull()
            if (saved?.version==BuildConfig.VERSION_CODE) { report.value=saved; status.value="" }
            else schedule(app)
            WarningResearch.schedule(app)
        }
    }
    fun schedule(ctx:Context, resetBefore:Long=0L) {
        status.value="Reviewing saved detections…"
        runCatching {
            WorkManager.getInstance(ctx).enqueueUniqueWork("update-review-${BuildConfig.VERSION_CODE}",
                ExistingWorkPolicy.KEEP,OneTimeWorkRequestBuilder<UpdateReviewWorker>()
                    .setInputData(workDataOf("resetBefore" to resetBefore)).build())
        }.onFailure { status.value="Review unavailable. Try again." }
    }
    @Synchronized fun mergeResearch(ctx: Context, expected: Report, checked: Map<Long, Row>): Boolean {
        if (report.value !== expected || status.value.isNotEmpty()) return false
        val merged = expected.copy(rows = expected.rows + checked)
        finish(ctx, merged.copy(rows = merged.visible(EventLog.events.value)))
        return true
    }

    @Synchronized fun finish(ctx:Context,result:Report) {
        val bytes=KeystoreCrypto.seal(KeystoreCrypto.KEY_LOG,Json.encodeToString(result).encodeToByteArray())
        val target=file(ctx)
        val output=target.startWrite()
        try { output.write(bytes); target.finishWrite(output) }
        catch (e:Exception) { target.failWrite(output); throw e }
        report.value=result
        status.value=""
    }
}

class UpdateReviewWorker(ctx:Context,params:WorkerParameters):CoroutineWorker(ctx,params) {
    override suspend fun doWork():Result = withContext(Dispatchers.IO) {
        val ctx=applicationContext
        try {
            val cutoff=inputData.getLong("resetBefore",0L).takeIf { it>0 }
                ?: ctx.packageManager.getPackageInfo(ctx.packageName,0).lastUpdateTime
            val events=EventLog.reviewEvents()?.filter { NewMessages.visible(it) } ?: error("Log unavailable")
            val rows=linkedMapOf<Long,UpdateReview.Row>()
            val phones = mutableMapOf<String,Severity>()
            for ((i,e) in events.sortedByDescending { it.severity }.withIndex()) {
                ensureActive()
                if (i%20==0) {
                    UpdateReview.status.value="Reviewing saved detections · $i of ${events.size}"
                    yield()
                }
                val proof=if (ProofStore.has(ctx,e.id)) ProofStore.read(ctx,e.id)?.text else null
                val replayed=UpdateReview.reassess(e,proof) { kind,input ->
                    app.vigil.security.threatintel.HistoricalCheck.read {
                        when (kind) {
                            EventKind.CALL -> phones.getOrPut(input) {
                                app.vigil.security.screening.NumberIntel.assess(ctx,input).severity
                            }
                            EventKind.EMAIL -> app.vigil.security.email.EmailScanner.scanRaw(ctx,"","",input).severity
                            EventKind.LINK -> UrlAnalyzer.analyze(ctx,input).also { v ->
                                check(v.reasons.none { it.startsWith("ShieldLark could not fully analyze") })
                            }.severity
                            else -> ScamAnalyzer.analyze(ctx,input).severity
                        }
                    }
                }
                rows[e.id] = WarningResearch.protectOriginal(e, replayed)
            }
            val result=UpdateReview.Report(BuildConfig.VERSION_CODE,System.currentTimeMillis(),rows,cutoff)
            ensureActive()
            val retained=EventLog.events.value
            val saved=result.copy(rows=result.visible(retained))
            UpdateReview.finish(ctx,saved)
            WarningResearch.followUp(ctx)
            runCatching { refreshAlerts(ctx,saved,retained) }
            Result.success()
        } catch (cancel:CancellationException) { throw cancel }
        catch (_:Exception) {
            UpdateReview.status.value="Could not complete the review. Try again."
            if (runAttemptCount<2) Result.retry() else Result.failure()
        }
    }

    private fun refreshAlerts(ctx:Context, saved:UpdateReview.Report, events:List<SecurityEvent>) {
        val manager=ctx.getSystemService(android.app.NotificationManager::class.java) ?: return
        val channels=with(app.vigil.security.VigilApp.Companion) {
            setOf(CH_ALERTS,CH_RADAR,CH_IDENTITY,CH_DEEPFAKE,CH_BEHAVIORAL)
        }
        for (entry in manager.activeNotifications) {
            val n=entry.notification
            if (entry.postTime < saved.resetBefore && entry.isClearable && !entry.isOngoing &&
                n.channelId in channels && n.category==android.app.Notification.CATEGORY_ALARM &&
                n.flags and android.app.Notification.FLAG_AUTO_CANCEL != 0 && n.actions.isNullOrEmpty())
                manager.cancel(entry.tag,entry.id)
        }
        val flagged=events.count { (saved.prior(it)?.current ?: Severity.INFO)>=Severity.MEDIUM }
        val unknown=events.count(saved::unverified)
        if (flagged+unknown>0) Notifier.alert(ctx,"Warning review complete",
            "Earlier records flagged again or newly flagged · $flagged. Older warnings needing review · $unknown.",
            Severity.MEDIUM,route="log",id=0x525657)
    }
}
