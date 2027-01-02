package app.vigil.security.agent

import android.content.Context
import java.io.File
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

/** The owner's "let Vigil control this phone" switch (off until they turn it on) and the plain log of every step. */
object ControlStore {
    private const val KEEP = 200
    private fun prefs(ctx: Context) = ctx.getSharedPreferences("vigil_control", Context.MODE_PRIVATE)
    fun enabled(ctx: Context) = prefs(ctx).getBoolean("on", false)
    fun setEnabled(ctx: Context, on: Boolean) {
        prefs(ctx).edit().putBoolean("on", on).apply()
        if (!on) app.vigil.security.identity.PrivacySwitches.cancelTap()
    }

    private fun file(ctx: Context) = File(ctx.filesDir, "control-log.txt")

    /** Never pass screen text of a sensitive page or the words being typed. */
    @Synchronized fun log(ctx: Context, line: String) {
        runCatching {
            val stamp = SimpleDateFormat("MM/dd HH:mm:ss", Locale.US).format(Date())
            val all = lines(ctx) + "$stamp  ${line.replace('\n', ' ').take(240)}"
            file(ctx).writeText(all.takeLast(KEEP).joinToString("\n"))
        }
    }
    @Synchronized fun lines(ctx: Context): List<String> = runCatching { file(ctx).readLines().filter { it.isNotBlank() } }.getOrDefault(emptyList())
    @Synchronized fun clear(ctx: Context) { runCatching { file(ctx).delete() } }
}
