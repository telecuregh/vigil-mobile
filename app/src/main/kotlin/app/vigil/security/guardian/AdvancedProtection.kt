package app.vigil.security.guardian

import android.content.Context
import android.os.Build
import android.security.advancedprotection.AdvancedProtectionManager
import androidx.annotation.RequiresApi
import app.vigil.security.BuildConfig

/** Reads Android's Advanced Protection (Android 16 and later). Needs the normal permission QUERY_ADVANCED_PROTECTION_MODE. */
object AdvancedProtection {
    /** null: this Android version has no such setting, or it could not be read. Never treated as "off" in text shown to the person. */
    fun isOn(ctx: Context): Boolean? = if (Build.VERSION.SDK_INT >= 36) runCatching { Api36.isOn(ctx) }.getOrNull() else null

    fun blocksAccessibility(ctx: Context) = AdvancedRules.blocksAccessibility(isOn(ctx), Build.VERSION.SDK_INT)

    /** Vigil features that do not work right now because of it. Empty when it is off, unknown, or takes nothing away. */
    fun affected(ctx: Context): List<Affected> =
        AdvancedRules.affected(isOn(ctx), Build.VERSION.SDK_INT, PhoneReader.screenAccess(ctx) == true, BuildConfig.STORE.isNotEmpty())

    internal fun watch(ctx: Context, onChange: () -> Unit) {
        if (Build.VERSION.SDK_INT >= 36) runCatching { Api36.watch(ctx, onChange) }
    }

    @RequiresApi(36)
    private object Api36 {
        fun isOn(ctx: Context): Boolean? = ctx.getSystemService(AdvancedProtectionManager::class.java)?.isAdvancedProtectionEnabled
        fun watch(ctx: Context, onChange: () -> Unit) {
            ctx.getSystemService(AdvancedProtectionManager::class.java)?.registerAdvancedProtectionCallback(ctx.mainExecutor) { onChange() }
        }
    }
}
