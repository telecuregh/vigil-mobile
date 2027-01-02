package app.vigil.security.guardian

import android.content.Context
import app.vigil.security.core.FeatureHealth.State as Health

/** What the Protection Hub should say, from the real state of the phone. */
object GuardianHealth {
    fun watch(ctx: Context): Pair<Health, String> {
        val stops = Guardian.stops.value
        return when {
            stops.isNotEmpty() -> Health.WARNING to "Stopped: ${GuardianText.list(stops.map { it.protection.label })}"
            !PhoneReader.has(ctx, android.Manifest.permission.POST_NOTIFICATIONS) && android.os.Build.VERSION.SDK_INT >= 33 -> Health.WARNING to "On, but Android is blocking ShieldLark's notifications"
            else -> Health.ACTIVE to "Tells you once if a protection stops working"
        }
    }

    fun bankPause(ctx: Context): Pair<Health, String> {
        val m = BankPause.missing(ctx)
        return when (m) {
            BankPause.Missing.NONE -> Health.ACTIVE
            BankPause.Missing.SWITCHED_OFF -> Health.OFF
            BankPause.Missing.PLAN -> Health.REQUIRES_LICENSE
            BankPause.Missing.ADVANCED_PROTECTION -> Health.UNAVAILABLE
            else -> Health.REQUIRES_PERMISSION
        } to BankPause.missingText(m)
    }

    /** For features that need accessibility: UNAVAILABLE with the reason, or null when Advanced Protection is not in the way. */
    fun screenFeature(ctx: Context): Pair<Health, String>? =
        if (PhoneReader.screenAccess(ctx) != true && AdvancedProtection.blocksAccessibility(ctx)) Health.UNAVAILABLE to "Android's Advanced Protection does not allow it" else null
}
