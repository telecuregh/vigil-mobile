package app.vigil.security.vault

import android.content.ClipData
import android.content.ClipDescription
import android.content.ClipboardManager
import android.content.Context
import android.os.Handler
import android.os.Looper
import android.os.PersistableBundle
import android.os.SystemClock
import android.widget.Toast
import androidx.work.ExistingWorkPolicy
import androidx.work.OneTimeWorkRequestBuilder
import androidx.work.WorkManager
import androidx.work.Worker
import androidx.work.WorkerParameters
import app.vigil.security.core.CrashReporter
import app.vigil.security.i18n.tr
import java.util.UUID
import java.util.concurrent.TimeUnit

/** What the clipboard holds when Vigil looks. Android shows it only to the app in front, so [HIDDEN] is the usual answer after the person left Vigil. */
internal enum class ClipHolds { OURS, OTHER, HIDDEN }

internal object ClipRules {
    const val CLEAR_MS = 45_000L

    /** [mark] is Vigil's own mark on the copy it made. [seen]: the mark on the clip there now, null when that clip has none. An empty clipboard cannot be read either. */
    fun holds(readable: Boolean, mark: String, seen: String?): ClipHolds = when {
        !readable -> ClipHolds.HIDDEN
        seen == mark -> ClipHolds.OURS
        else -> ClipHolds.OTHER
    }

    /**
     * Something newer that Vigil can see stays. When Android hides the clipboard, it is emptied: losing a newer copy is an
     * annoyance, a bank password left there for the next app is not.
     */
    fun clear(holds: ClipHolds): Boolean = holds == ClipHolds.OURS || holds == ClipHolds.HIDDEN

    /** Whether the time of a copy made at [madeAt] is up. A time from before a restart counts as up. */
    fun due(madeAt: Long, now: Long): Boolean = madeAt <= 0 || now < madeAt || now - madeAt >= CLEAR_MS
}

/** Copies a secret from the vault, marked so keyboards hide it, and empties the clipboard after 45 seconds, also from the background. */
internal object VaultClipboard {
    private const val FILE = "vault_clip"
    private const val WORK = "vigil_vault_clip"
    private const val MARK = "app.vigil.security.clip"
    private const val SENSITIVE = "android.content.extra.IS_SENSITIVE"   // ClipDescription.EXTRA_IS_SENSITIVE, honored by some keyboards before Android 13 too

    private val main = Handler(Looper.getMainLooper())
    private var pending: Runnable? = null
    private var watching = false
    private fun p(ctx: Context) = ctx.getSharedPreferences(FILE, Context.MODE_PRIVATE)
    private fun board(ctx: Context) = ctx.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager

    fun copy(context: Context, label: String, value: String) {
        val ctx = context.applicationContext
        val cm = board(ctx) ?: return
        val mark = UUID.randomUUID().toString()
        val clip = ClipData.newPlainText(label, value)
        clip.description.extras = PersistableBundle().apply { putBoolean(SENSITIVE, true); putString(MARK, mark) }
        if (runCatching { cm.setPrimaryClip(clip) }.isFailure) { Toast.makeText(ctx, tr("Could not copy"), Toast.LENGTH_SHORT).show(); return }
        // Only the mark is written down, never the secret, so an app closed in between can still finish the job.
        p(ctx).edit().putString("mark", mark).putLong("at", SystemClock.elapsedRealtime()).apply()
        watch(ctx, cm)
        pending?.let(main::removeCallbacks)
        pending = Runnable { finish(ctx) }.also { main.postDelayed(it, ClipRules.CLEAR_MS) }
        // The timer above stands still while Android has Vigil frozen or closed. This one does not.
        runCatching { WorkManager.getInstance(ctx).enqueueUniqueWork(WORK, ExistingWorkPolicy.REPLACE,
            OneTimeWorkRequestBuilder<VaultClipWorker>().setInitialDelay(ClipRules.CLEAR_MS + 2_000, TimeUnit.MILLISECONDS).build()) }
            .onFailure { CrashReporter.recordCaught("VaultClipboard.schedule", it) }
        Toast.makeText(ctx, tr("$label copied. ShieldLark empties the clipboard in about 45 seconds."), Toast.LENGTH_SHORT).show()
    }

    private fun look(cm: ClipboardManager, mark: String): ClipHolds {
        val d: ClipDescription? = runCatching { cm.primaryClipDescription }.getOrNull()
        return ClipRules.holds(d != null, mark, d?.extras?.getString(MARK))
    }

    /** Empties the clipboard if a copy from the vault is due. False when it should be tried again. */
    @Synchronized fun finish(context: Context): Boolean {
        val ctx = context.applicationContext
        val mark = p(ctx).getString("mark", null) ?: return true
        if (!ClipRules.due(p(ctx).getLong("at", 0), SystemClock.elapsedRealtime())) return true
        val cm = board(ctx) ?: return false
        if (ClipRules.clear(look(cm, mark)) && runCatching { cm.clearPrimaryClip() }.onFailure { CrashReporter.recordCaught("VaultClipboard.clear", it) }.isFailure) return false
        done(ctx)
        return true
    }

    private fun done(ctx: Context) { pending?.let(main::removeCallbacks); pending = null; p(ctx).edit().clear().apply() }

    /** Told only while Vigil is in front: something newer was copied there, so there is nothing of the vault's left to clear. */
    private fun watch(ctx: Context, cm: ClipboardManager) {
        if (watching) return
        watching = true
        cm.addPrimaryClipChangedListener {
            val mark = p(ctx).getString("mark", null) ?: return@addPrimaryClipChangedListener
            if (runCatching { cm.primaryClipDescription }.getOrNull()?.let { ClipRules.holds(true, mark, it.extras?.getString(MARK)) } == ClipHolds.OTHER) done(ctx)
        }
    }
}

class VaultClipWorker(c: Context, p: WorkerParameters) : Worker(c, p) {
    override fun doWork(): Result = if (VaultClipboard.finish(applicationContext) || runAttemptCount >= 3) Result.success() else Result.retry()
}
