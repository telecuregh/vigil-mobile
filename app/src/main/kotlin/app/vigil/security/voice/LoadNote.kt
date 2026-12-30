package app.vigil.security.voice

import android.app.ActivityManager
import android.app.ApplicationExitInfo
import android.content.Context
import android.os.Build

/**
 * A native library can end the whole app instead of reporting an error, so a note is left while one is being loaded. A note that is
 * still there at the next start only counts when Android says the app really crashed: an update, a swipe or too little memory in
 * that second used to leave Vigil deaf, on the phone's beeping recognizer, until the next version.
 */
class LoadNote(private val name: String, private val read: (String) -> String?, private val write: (String, String?) -> Unit) {
    private val open = "$name:open"; private val bad = "$name:crashes"
    private var settled = false

    /** [crashed]: the last run ended in a native crash. */
    @Synchronized fun settle(build: String, crashed: () -> Boolean) {
        if (settled) return
        settled = true
        if (read(open) != build) return
        write(open, null)
        if (crashed()) write(bad, "$build ${crashes(build) + 1}")
    }
    private fun crashes(build: String) = read(bad)?.split(' ')?.takeIf { it[0] == build }?.getOrNull(1)?.toIntOrNull() ?: 0
    /** Twice in the same version is no accident. */
    fun allowed(build: String) = crashes(build) < 2
    fun begin(build: String) = write(open, build)
    fun done() = write(open, null)
    /** The person asked to try once more. */
    fun again() { write(open, null); write(bad, null) }

    companion object {
        fun of(ctx: Context, name: String): LoadNote {
            val p = ctx.applicationContext.getSharedPreferences("neural_voice", Context.MODE_PRIVATE)
            return LoadNote(name, { p.getString(it, null) }, { k, v -> p.edit().putString(k, v).commit() })
        }
        fun crashed(ctx: Context): Boolean = Build.VERSION.SDK_INT >= 30 && runCatching {
            ctx.getSystemService(ActivityManager::class.java).getHistoricalProcessExitReasons(ctx.packageName, 0, 5)
                .firstOrNull { it.processName == ctx.packageName }?.reason == ApplicationExitInfo.REASON_CRASH_NATIVE
        }.getOrDefault(false)
    }
}
