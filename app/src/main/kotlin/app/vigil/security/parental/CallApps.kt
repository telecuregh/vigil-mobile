package app.vigil.security.parental

import android.Manifest
import android.content.Context
import android.content.Intent
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.media.AudioManager
import android.telecom.TelecomManager

/** The parts of the phone that a time limit must never touch: calling and getting help. */
internal object CallApps {
    /** Call screens and emergency apps that phone makers ship beside their dialer. Android has no list of them. */
    val PACKAGES = setOf(
        "com.android.phone", "com.android.incallui", "com.android.server.telecom", "com.android.dialer", "com.google.android.dialer", "com.android.emergency",
        "com.google.android.apps.safetyhub",                     // Personal Safety (Pixel)
        "com.samsung.android.incallui", "com.samsung.android.dialer", "com.samsung.android.app.telephonyui", "com.sec.android.app.safetyassurance",
        "com.oneplus.dialer", "com.oneplus.incallui",
    )

    /** The dialer chosen on this phone, the one it came with, and whatever answers Android's "emergency information" button. */
    fun onThisPhone(ctx: Context): Set<String> = buildSet {
        runCatching {
            val t = ctx.getSystemService(TelecomManager::class.java)
            t.defaultDialerPackage?.let(::add); t.systemDialerPackage?.let(::add)
        }
        runCatching {
            // Only apps that came with the phone: an installed app could claim this to escape its limit.
            ctx.packageManager.queryIntentActivities(Intent("android.telephony.action.EMERGENCY_ASSISTANCE"), 0)
                .filter { it.activityInfo.applicationInfo.flags and ApplicationInfo.FLAG_SYSTEM != 0 }.forEach { add(it.activityInfo.packageName) }
        }
    }

    /**
     * A phone call is ringing or going on, on either SIM. Calls inside chat apps don't count where Android tells them
     * apart, or starting one would lift every limit.
     */
    fun phoneCallActive(ctx: Context): Boolean {
        if (ctx.checkSelfPermission(Manifest.permission.READ_PHONE_STATE) == PackageManager.PERMISSION_GRANTED) {
            @Suppress("MissingPermission")
            runCatching { ctx.getSystemService(TelecomManager::class.java).isInManagedCall }.getOrNull()?.let { return it }
        }
        val mode = runCatching { ctx.getSystemService(AudioManager::class.java).mode }.getOrNull()
        return mode == AudioManager.MODE_IN_CALL || mode == AudioManager.MODE_RINGTONE
    }
}
