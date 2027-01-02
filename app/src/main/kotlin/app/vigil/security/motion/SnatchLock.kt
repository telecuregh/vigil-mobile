package app.vigil.security.motion

import android.content.Context
import app.vigil.security.antitheft.DeviceAdmin
import app.vigil.security.core.CrashReporter
import app.vigil.security.core.EventKind
import app.vigil.security.core.EventLog
import app.vigil.security.core.Severity
import app.vigil.security.edition.Edition
import app.vigil.security.lock.AppLockManager
import app.vigil.security.vault.VaultStore

/** What happens after a grab: Vigil's own locks always, the screen only with a permission Vigil already holds. */
object SnatchLock {
    /** Set at app start from the Accessibility service, which can lock the screen while the person has it switched on. */
    @Volatile var accessibilityReady: () -> Boolean = { false }
    @Volatile var accessibilityLock: () -> Boolean = { false }

    fun canLockScreen(ctx: Context): Boolean = accessibilityReady() || (Edition.FULL && DeviceAdmin.isActive(ctx))

    fun lockAll(ctx: Context) {
        runCatching { VaultStore.lock() }.onFailure { CrashReporter.recordCaught("SnatchLock.vault", it) }
        AppLockManager.forgetAllSessions()
        var screen = false
        if (Edition.FULL && DeviceAdmin.isActive(ctx)) screen = DeviceAdmin.lockNow(ctx) == "device locked"
        if (!screen) screen = runCatching { accessibilityLock() }.getOrDefault(false)
        EventLog.add(EventKind.SYSTEM, Severity.MEDIUM, "Snatch lock ran",
            if (screen) "A sudden grab was felt. ShieldLark locked its vault, your locked apps and the screen."
            else "A sudden grab was felt. ShieldLark locked its vault and your locked apps. It could not lock the screen.")
    }
}
