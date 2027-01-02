package app.vigil.security

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import app.vigil.security.honeypot.HoneypotManager
import app.vigil.security.update.UpdateScheduler

class BootReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        if (intent.action == Intent.ACTION_MY_PACKAGE_REPLACED) {
            // Enqueue synchronously while the package replacement receiver is alive.
            if (app.vigil.security.edition.Edition.FULL)
                app.vigil.security.core.UpdateReview.schedule(context.applicationContext)
            // Vigil was just updated: the downloaded file isn't needed any more.
            runCatching { app.vigil.security.update.UpdateManager.clearPending(context) }
            runCatching { app.vigil.security.core.Notifier.alert(context, "ShieldLark is up to date", "ShieldLark updated to version ${BuildConfig.VERSION_NAME}. Tap to open it.", app.vigil.security.core.Severity.LOW) }
        }
        UpdateScheduler.ensureScheduled(context)
        app.vigil.security.enterprise.EnterpriseClient.scheduleLicenseValidation(context)
        app.vigil.security.enterprise.EnterpriseClient.schedule(context)
        HoneypotManager.startWatching(context)
        runCatching { app.vigil.security.family.CaregiverPollWorker.schedule(context) }
        // Drive detection, Cell Guard, Tracker Watch and Network Guard: started here where Android allows it, otherwise one
        // "Tap to resume" notice. (The receiver is exported, so only the two real broadcasts count.)
        if (intent.action == Intent.ACTION_BOOT_COMPLETED || intent.action == Intent.ACTION_MY_PACKAGE_REPLACED)
            {
            runCatching { app.vigil.security.guardian.Guardian.onRestart(context) }
            runCatching { app.vigil.security.motion.MotionWatchService.sync(context) }
            if (app.vigil.security.edition.Edition.FULL) runCatching { app.vigil.security.voice.BackgroundListening.offerResume(context) }
        }
    }
}
