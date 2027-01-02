package app.vigil.security.update

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.pm.PackageInstaller
import app.vigil.security.core.CrashReporter
import app.vigil.security.core.EventKind
import app.vigil.security.core.EventLog
import app.vigil.security.core.Severity

/** Receives the PackageInstaller session result. */
class InstallResultReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        try {
            when (val status = intent.getIntExtra(PackageInstaller.EXTRA_STATUS, PackageInstaller.STATUS_FAILURE)) {
                PackageInstaller.STATUS_PENDING_USER_ACTION -> {
                    @Suppress("DEPRECATION")
                    val confirm = intent.getParcelableExtra<Intent>(Intent.EXTRA_INTENT)
                    if (confirm != null) {
                        confirm.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                        val pending = UpdateState.Confirm(confirm)
                        UpdateManager.state.value = pending
                        UpdateManager.confirmInstall(context, pending)
                    } else UpdateManager.state.value = UpdateState.Error("Android did not provide an installation prompt. Check again.")
                }
                PackageInstaller.STATUS_SUCCESS -> {
                    EventLog.add(EventKind.UPDATE, Severity.INFO, "Update installed", "")
                    UpdateManager.clearPending(context)
                }
                PackageInstaller.STATUS_FAILURE_ABORTED -> {
                    // Cancelled on Android's install screen (or Android stopped it): nothing failed, it can be installed again.
                    EventLog.add(EventKind.UPDATE, Severity.INFO, "Update not installed yet", "The install was cancelled. Tap Install to try again.")
                    val p = app.vigil.security.core.Prefs.pendingUpdatePath
                    UpdateManager.state.value = if (p.isNotBlank() && java.io.File(p).exists())
                        UpdateState.Ready(app.vigil.security.core.Prefs.pendingUpdateVersion, app.vigil.security.core.Prefs.pendingUpdateNotes, p)
                    else UpdateState.Idle
                }
                else -> {
                    val msg = intent.getStringExtra(PackageInstaller.EXTRA_STATUS_MESSAGE) ?: "status $status"
                    EventLog.add(EventKind.UPDATE, Severity.MEDIUM, "Update install failed", msg)
                    UpdateManager.state.value = UpdateState.Error("Install failed: $msg")
                }
            }
        } catch (e: Throwable) {
            CrashReporter.recordCaught("InstallResultReceiver", e)
        }
    }

    companion object { const val ACTION = "app.vigil.security.update.INSTALL_RESULT" }
}
