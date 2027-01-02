package app.vigil.security.update

import app.vigil.security.traffic.openObservedConnection

import android.content.Context
import androidx.work.*
import app.vigil.security.BuildConfig
import app.vigil.security.core.Prefs
import java.io.File
import java.net.URL
import java.security.SecureRandom
import javax.net.ssl.HttpsURLConnection
import kotlinx.coroutines.*

internal object PhoneUpdates {
    const val root = "https://vigil.getonthejob.com/api/phone-updates"
    const val manifest = "$root/manifest"
    const val apk = "$root/download"
    private const val work = "vigil_private_download"
    private fun file(ctx: Context) = File(ctx.noBackupFilesDir,"phone-update.key")
    fun paired(ctx: Context) = file(ctx).length() == 64L
    fun authorize(ctx:Context, conn:HttpsURLConnection) {
        conn.instanceFollowRedirects = false
        if (conn.url.toExternalForm() !in listOf(manifest,apk)) return
        check(!BuildConfig.PLAY_BUILD && paired(ctx)) { "Pair this phone in Updates first." }
        conn.setRequestProperty("Authorization","Bearer "+file(ctx).readText())
    }
    fun pair(ctx:Context, code:String) {
        require(!BuildConfig.PLAY_BUILD && code.matches(Regex("[0-9]{12}")))
        val token = ByteArray(32).also { SecureRandom().nextBytes(it) }.joinToString("") { "%02x".format(it) }
        val hash = UpdateManager.sha256(token.byteInputStream())
        val conn = URL("$root/pair").openObservedConnection("Update pairing") as HttpsURLConnection
        try {
            conn.instanceFollowRedirects=false
            conn.connectTimeout=15000
            conn.readTimeout=15000
            conn.doOutput=true
            conn.setRequestProperty("Content-Type","application/json")
            conn.outputStream.use { it.write("""{"code":"$code","hash":"$hash"}""".toByteArray()) }
            check(conn.responseCode==204)
        } finally { conn.disconnect() }
        file(ctx).writeText(token)
        Prefs.updateChannelUrl=""
        Prefs.lastUpdateCheck=0
        UpdateScheduler.ensureScheduled(ctx)
        UpdateManager.check(ctx,true)
    }
    fun forget(ctx:Context) {
        file(ctx).delete()
        WorkManager.getInstance(ctx).cancelUniqueWork(work)
        UpdateScheduler.ensureScheduled(ctx)
        UpdateManager.state.value=UpdateState.Idle
    }
    fun enqueue(ctx:Context) {
        val type=if(Prefs.updateWifiOnly) NetworkType.UNMETERED else NetworkType.CONNECTED
        val request = OneTimeWorkRequestBuilder<PhoneDownloadWorker>()
            .setConstraints(Constraints.Builder().setRequiredNetworkType(type).setRequiresStorageNotLow(true).build()).build()
        WorkManager.getInstance(ctx).enqueueUniqueWork(work,ExistingWorkPolicy.KEEP,request)
    }
}

class PhoneDownloadWorker(ctx:Context, params:WorkerParameters):CoroutineWorker(ctx,params) {
    override suspend fun doWork():Result = withContext(Dispatchers.IO) {
        if (!app.vigil.security.edition.Edition.FULL) return@withContext Result.success()
        if(!Prefs.updateAutoDownload || !PhoneUpdates.paired(applicationContext) ||
            UpdateManager.channelUrl()!=PhoneUpdates.manifest) return@withContext Result.success()
        try {
            val m = UpdateManager.check(applicationContext, backgroundTransfer=true)
            if (m!=null) UpdateManager.downloadDirect(applicationContext,m) { !isStopped && Prefs.updateAutoDownload && PhoneUpdates.paired(applicationContext) }
            if(UpdateManager.state.value is UpdateState.Error && runAttemptCount < 3) Result.retry() else Result.success()
        } catch (e:Exception) {
            UpdateManager.state.value=UpdateState.Error("Download interrupted. ShieldLark will retry on a suitable connection.")
            if(runAttemptCount<3) Result.retry() else Result.failure()
        }
    }
}
