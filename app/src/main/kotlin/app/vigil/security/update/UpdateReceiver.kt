package app.vigil.security.update

import android.app.DownloadManager
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import app.vigil.security.core.CrashReporter

/** DownloadManager finished a download: verify the APK (hash + signing cert) off the main thread. */
class UpdateReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        if (intent.action != DownloadManager.ACTION_DOWNLOAD_COMPLETE) return
        val id = intent.getLongExtra(DownloadManager.EXTRA_DOWNLOAD_ID, -1L)
        if (id < 0) return
        val app = context.applicationContext
        val pending = goAsync()
        Thread {
            try { UpdateManager.onDownloaded(app, id) }
            catch (e: Throwable) { CrashReporter.recordCaught("UpdateReceiver", e) }
            finally { pending.finish() }
        }.start()
    }
}
