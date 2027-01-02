package app.vigil.security.core

import android.Manifest
import android.app.role.RoleManager
import android.content.Context
import android.content.pm.PackageManager
import androidx.core.content.ContextCompat
import app.vigil.security.license.Licensing
import app.vigil.security.overlay.OverlayGuard

/**
 * The 0-100 security score shown on Home, in Ask Vigil and in the organization console. One implementation for all of
 * them, so every place shows the same number.
 *
 * A protection only counts when the thing that powers it is really running: the call-screening role is held, the SMS
 * permission is granted, the accessibility / notification-listener service is enabled, the microphone permission is
 * granted, the plan includes the feature. A switch in Settings alone is not protection.
 */
object SecurityScore {

    data class Factor(
        val label: String,
        val ok: Boolean,
        val weight: Int,
        /** False when this phone's plan doesn't include the protection: it is shown as a paid feature and doesn't lower the score. */
        val inPlan: Boolean = true,
    )

    fun compute(ctx: Context, threats7d: Int): Pair<Int, List<Factor>> {
        fun perm(p: String) = ContextCompat.checkSelfPermission(ctx, p) == PackageManager.PERMISSION_GRANTED
        val screeningRole = runCatching { ctx.getSystemService(RoleManager::class.java).isRoleHeld(RoleManager.ROLE_CALL_SCREENING) }.getOrDefault(false)
        val accessibility = runCatching { OverlayGuard.isAccessibilityEnabled(ctx) }.getOrDefault(false)
        val listener = runCatching { OverlayGuard.isNotificationListenerEnabled(ctx) }.getOrDefault(false)
        val alerts = Notifier.canAlert(ctx)
        val connected = accessibility && app.vigil.security.overlay.VigilAccessibilityService.connected.value
        val notifications = listener && app.vigil.security.screening.VigilNotificationListener.connected
        val factors = listOf(
            Factor("Call screening", Prefs.callScreening && screeningRole && alerts, 12),
            Factor("SMS screening", Prefs.smsScreening && perm(Manifest.permission.RECEIVE_SMS) && alerts, 12),
            paid("Notification screening", Licensing.Feature.NOTIFICATION_GUARD, Prefs.notifScreening && notifications && alerts, 8),
            paid("Overlay guard", Licensing.Feature.OVERLAY_GUARD, Prefs.overlayGuard && connected, 10),
            paid("Link scanning", Licensing.Feature.LINK_SCREEN_SCAN, Prefs.linkScanOnScreen && connected && alerts && !app.vigil.security.identity.PrivacyActivity.paused.value, 10),
        )
        return readiness(factors, threats7d) to factors
    }

    internal fun readiness(factors: List<Factor>, threats7d: Int): Int {
        val eligible = factors.filter { it.inPlan }
        val total = eligible.sumOf { it.weight }
        if (total == 0) return 0
        val configured = eligible.filter { it.ok }.sumOf { it.weight }
        return (100 * configured / total - threats7d.coerceIn(0, 5) * 3).coerceIn(0, 100)
    }

    private fun paid(label: String, f: Licensing.Feature, on: Boolean, weight: Int): Factor {
        val inPlan = Licensing.has(f)
        return Factor(label, inPlan && on, weight, inPlan)
    }

    /** Map a numeric score to a severity band for display colouring. */
    fun band(score: Int): Severity = when {
        score >= 80 -> Severity.LOW
        score >= 50 -> Severity.MEDIUM
        score >= 30 -> Severity.HIGH
        else -> Severity.CRITICAL
    }
}
