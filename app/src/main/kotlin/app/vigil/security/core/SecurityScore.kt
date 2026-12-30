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
        val factors = listOf(
            Factor("Call screening", Prefs.callScreening && screeningRole, 12),
            Factor("SMS screening", Prefs.smsScreening && perm(Manifest.permission.RECEIVE_SMS), 12),
            Factor("Notification screening", Prefs.notifScreening && listener, 8),
            paid("Overlay guard", Licensing.Feature.OVERLAY_GUARD, Prefs.overlayGuard && accessibility, 10),
            paid("Link scanning", Licensing.Feature.LINK_SCREEN_SCAN, Prefs.linkScanOnScreen && accessibility, 10),
        )
        var score = 100
        for (f in factors) if (f.inPlan && !f.ok) score -= f.weight
        // Recent high-risk alerts cost up to 15 points.
        score -= (threats7d * 3).coerceAtMost(15)
        return score.coerceIn(0, 100) to factors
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
