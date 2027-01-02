package app.vigil.security.core

import app.vigil.security.i18n.tr
import app.vigil.security.i18n.raw
import android.app.ActivityManager
import android.app.ApplicationExitInfo
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.os.Build
import android.os.SystemClock
import androidx.compose.material3.AlertDialog
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.ui.unit.dp
import app.vigil.security.i18n.Text
import androidx.compose.material3.TextButton
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.sp
import app.vigil.security.BuildConfig
import kotlin.concurrent.thread
import java.io.File
import java.io.PrintWriter
import java.io.StringWriter
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

/**
 * Records why Vigil stopped, so it can be read on the phone and sent on.
 *
 * Two sources. An exception in Vigil's own code is caught as it happens. What no handler in the app can see (a crash in
 * native code, "not responding", Android closing Vigil for memory) is read from Android's own record at the next start
 * (Android 11 and newer). Android keeps that record across updates, so it also shows why an earlier version stopped.
 *
 * Errors that were caught and did not close Vigil go in a separate list and never raise the dialog.
 */
object CrashReporter {
    private const val FILE = "crash_report.txt"
    private const val CAUGHT = "crash_caught.txt"
    private const val EXITS = "crash_exits.txt"
    private const val UNSEEN = "crash_unseen"
    private const val EARLY = "crash_early"
    private const val MAX_BYTES = 24_000
    /** A crash this soon after the start, twice within [LOOP_WINDOW_MS], means the screen may never come up. */
    private const val EARLY_MS = 20_000L
    private const val LOOP_WINDOW_MS = 10 * 60_000L

    @Volatile private var appCtx: Context? = null
    @Volatile private var startedAt = 0L
    /** Goes up when a report is written or dismissed, so an open screen looks again. */
    val changed = mutableIntStateOf(0)

    fun install(ctx: Context) {
        appCtx = ctx.applicationContext ?: ctx
        startedAt = SystemClock.elapsedRealtime()
        val previous = Thread.getDefaultUncaughtExceptionHandler()
        Thread.setDefaultUncaughtExceptionHandler { thread, error ->
            runCatching {
                write(FILE, "CRASH in thread '${thread.name}'", trace(error))
                file(UNSEEN)?.writeText("1")
                if (SystemClock.elapsedRealtime() - startedAt < EARLY_MS) file(EARLY)?.let { f ->
                    f.writeText((earlyCrashes(f) + System.currentTimeMillis()).takeLast(3).joinToString("\n"))
                }
            }
            previous?.uncaughtException(thread, error)
        }
    }

    /** Run [block]; if it throws, record the failure and keep the app alive. */
    inline fun guard(label: String, block: () -> Unit) {
        try { block() } catch (t: Throwable) { recordCaught(label, t) }
    }

    fun recordCaught(label: String, t: Throwable) { runCatching { write(CAUGHT, "Caught in $label (ShieldLark kept running)", trace(t)) } }

    private fun trace(t: Throwable): String {
        val sw = StringWriter(); t.printStackTrace(PrintWriter(sw))
        return CrashText.redactTrace(sw.toString())
    }

    private fun file(name: String): File? = appCtx?.let { File(it.filesDir, name) }
    private fun read(name: String): String = file(name)?.takeIf { it.exists() }?.let { runCatching { it.readText() }.getOrNull() }.orEmpty()
    private fun stamp(at: Long) = SimpleDateFormat("yyyy-MM-dd HH:mm:ss", Locale.US).format(Date(at))

    @Synchronized
    private fun write(name: String, title: String, text: String) {
        val f = file(name) ?: return
        val entry = "[${stamp(System.currentTimeMillis())}] $title (ShieldLark ${BuildConfig.VERSION_NAME})\n$text\n"
        // The end of the file is kept; one very long entry keeps its beginning, where the exception is named.
        f.writeText((read(name) + entry.take(MAX_BYTES / 2)).takeLast(MAX_BYTES))
    }

    private fun earlyCrashes(f: File): List<Long> =
        if (!f.exists()) emptyList() else f.readLines().mapNotNull { it.toLongOrNull() }

    /** Vigil crashed twice soon after starting: show the report without building the usual screens. */
    fun crashLoop(ctx: Context): Boolean = runCatching {
        val now = System.currentTimeMillis()
        earlyCrashes(File(ctx.filesDir, EARLY)).count { now - it < LOOP_WINDOW_MS } >= 2
    }.getOrDefault(false)

    fun endCrashLoop(ctx: Context) { File(ctx.filesDir, EARLY).delete() }

    /** Reads Android's record of why earlier processes ended. Off the main thread; call once at start. */
    fun collectExits(ctx: Context) {
        if (Build.VERSION.SDK_INT < 30) return
        val app = ctx.applicationContext ?: ctx
        thread(name = "vigil-exits") { guard("CrashReporter.collectExits") { readExits(app) } }
    }

    @androidx.annotation.RequiresApi(30)
    private fun readExits(ctx: Context) {
        val sp = ctx.getSharedPreferences("vigil_crash", Context.MODE_PRIVATE)
        val since = sp.getLong("exit_seen", 0L)
        val am = ctx.getSystemService(ActivityManager::class.java) ?: return
        val list = am.getHistoricalProcessExitReasons(ctx.packageName, 0, 16).filter { it.timestamp > since }.sortedBy { it.timestamp }
        if (list.isEmpty()) return
        var tell = false
        val text = StringBuilder()
        for (e in list) {
            val (exit, name) = kind(e.reason)
            if (exit == CrashText.Exit.ORDINARY) continue
            if (CrashText.worthTelling(exit, e.importance)) tell = true
            text.append('[').append(stamp(e.timestamp)).append("] Android: ").append(name)
                .append("\nprocess ").append(e.processName.substringAfter(':', "main")).append(", status ").append(e.status)
                .append(", importance ").append(e.importance).append(", memory ").append(e.pss / 1024).append(" MB pss, ")
                .append(e.rss / 1024).append(" MB rss\n")
            e.description?.let { text.append(CrashText.redact(it).take(1000)).append('\n') }
            val more = runCatching {
                if (exit == CrashText.Exit.NOT_RESPONDING) e.traceInputStream?.use { CrashText.anr(String(it.readNBytesCompat(2_000_000))) }
                else if (exit == CrashText.Exit.NATIVE_CRASH && Build.VERSION.SDK_INT >= 31) e.traceInputStream?.use { CrashText.tombstone(it.readNBytesCompat(4_000_000)) }
                else null
            }.getOrNull()
            if (!more.isNullOrBlank()) text.append(more).append('\n')
            text.append('\n')
        }
        synchronized(this) {
            if (text.isNotEmpty()) file(EXITS)?.writeText((read(EXITS) + text).takeLast(MAX_BYTES))
            if (tell) file(UNSEEN)?.writeText("1")
        }
        sp.edit().putLong("exit_seen", list.last().timestamp).apply()
        changed.intValue++
    }

    private fun java.io.InputStream.readNBytesCompat(max: Int): ByteArray {
        val out = java.io.ByteArrayOutputStream()
        val buf = ByteArray(16 * 1024)
        while (out.size() < max) { val n = read(buf, 0, minOf(buf.size, max - out.size())); if (n < 0) break; out.write(buf, 0, n) }
        return out.toByteArray()
    }

    @androidx.annotation.RequiresApi(30)
    private fun kind(reason: Int): Pair<CrashText.Exit, String> = when (reason) {
        ApplicationExitInfo.REASON_CRASH -> CrashText.Exit.JAVA_CRASH to "crash"
        ApplicationExitInfo.REASON_CRASH_NATIVE -> CrashText.Exit.NATIVE_CRASH to "crash in native code"
        ApplicationExitInfo.REASON_ANR -> CrashText.Exit.NOT_RESPONDING to "not responding (ANR)"
        ApplicationExitInfo.REASON_INITIALIZATION_FAILURE -> CrashText.Exit.START_FAILED to "failed to start"
        ApplicationExitInfo.REASON_EXCESSIVE_RESOURCE_USAGE -> CrashText.Exit.TOO_MUCH_RESOURCE to "closed for using too much"
        ApplicationExitInfo.REASON_LOW_MEMORY -> CrashText.Exit.LOW_MEMORY to "closed because memory ran low"
        ApplicationExitInfo.REASON_SIGNALED -> CrashText.Exit.KILLED_BY_SIGNAL to "killed by a signal"
        ApplicationExitInfo.REASON_OTHER -> CrashText.Exit.OTHER to "closed by the system"
        ApplicationExitInfo.REASON_DEPENDENCY_DIED -> CrashText.Exit.OTHER to "a part it relied on ended"
        else -> CrashText.Exit.ORDINARY to "ordinary"
    }

    /** True when something new happened that the person has not yet seen. */
    fun unseen(ctx: Context): Boolean = File(ctx.filesDir, UNSEEN).exists()

    /** Everything kept, newest problems first. Empty when there is nothing. */
    fun report(ctx: Context): String {
        fun part(name: String, title: String): String? {
            val f = File(ctx.filesDir, name)
            val t = if (f.exists()) runCatching { f.readText() }.getOrNull() else null
            return t?.takeIf { it.isNotBlank() }?.let { "== $title ==\n$it" }
        }
        val parts = listOfNotNull(part(FILE, "Crashes"), part(EXITS, "Why Android says ShieldLark stopped"), part(CAUGHT, "Errors ShieldLark recovered from"))
        if (parts.isEmpty()) return ""
        return "ShieldLark ${BuildConfig.VERSION_NAME} (${BuildConfig.VERSION_CODE}), Android ${Build.VERSION.RELEASE} (API ${Build.VERSION.SDK_INT}), ${Build.MANUFACTURER} ${Build.MODEL}\n\n" + parts.joinToString("\n")
    }

    fun markSeen(ctx: Context) { File(ctx.filesDir, UNSEEN).delete(); changed.intValue++ }

    fun clear(ctx: Context) {
        listOf(FILE, EXITS, CAUGHT, UNSEEN, EARLY).forEach { File(ctx.filesDir, it).delete() }
        changed.intValue++
    }

    fun copy(ctx: Context, text: String) {
        (ctx.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager).setPrimaryClip(ClipData.newPlainText("ShieldLark crash report", text))
    }

    fun share(ctx: Context, text: String) {
        val send = Intent(Intent.ACTION_SEND).apply { type = "text/plain"; putExtra(Intent.EXTRA_TEXT, text) }
        runCatching { ctx.startActivity(Intent.createChooser(send, tr("Share crash report")).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)) }
    }

    /**
     * The report in Android's plain dialog, with none of Vigil's screens behind it: used when starting keeps failing.
     * [onContinue] opens Vigil as usual.
     */
    fun showPlain(activity: android.app.Activity, onContinue: () -> Unit) {
        val text = report(activity)
        val view = android.widget.ScrollView(activity).apply {
            addView(android.widget.TextView(activity).apply { this.text = text.take(12_000); textSize = 12f; setTextIsSelectable(true); setPadding(48, 24, 48, 24) })
        }
        val dialog = android.app.AlertDialog.Builder(activity, android.R.style.Theme_DeviceDefault_Dialog_Alert)
            .setTitle(tr("ShieldLark keeps closing"))
            .setView(view)
            .setCancelable(false)
            .setPositiveButton(tr("Open ShieldLark")) { _, _ -> endCrashLoop(activity); markSeen(activity); onContinue() }
            .setNeutralButton(tr("Copy"), null)
            .setNegativeButton(tr("Share"), null)
            .show()
        // Set after showing, so Copy and Share leave the dialog open.
        dialog.getButton(android.app.AlertDialog.BUTTON_NEUTRAL).setOnClickListener { copy(activity, text) }
        dialog.getButton(android.app.AlertDialog.BUTTON_NEGATIVE).setOnClickListener { share(activity, text) }
    }
}

/** Shown on launch when Vigil stopped unexpectedly since the person last looked. */
@Composable
fun CrashReportDialog() {
    val ctx = LocalContext.current
    val tick = CrashReporter.changed.intValue
    val report = remember(tick) { if (CrashReporter.unseen(ctx)) CrashReporter.report(ctx) else "" }
    if (report.isBlank()) return
    AlertDialog(
        properties = androidx.compose.ui.window.DialogProperties(securePolicy = androidx.compose.ui.window.SecureFlagPolicy.SecureOn),
        onDismissRequest = { },
        title = { Text("ShieldLark closed unexpectedly") },
        text = {
            Column(Modifier.verticalScroll(rememberScrollState())) {
                Text("The report is also in Settings, under Crash reports.")
                Text(raw(report.take(3500)), fontFamily = FontFamily.Monospace, fontSize = 12.sp)
            }
        },
        confirmButton = { TextButton(onClick = { CrashReporter.share(ctx, report) }) { Text("Share") } },
        dismissButton = {
            Row {
                TextButton(onClick = { CrashReporter.copy(ctx, report) }) { Text("Copy") }
                TextButton(onClick = { CrashReporter.markSeen(ctx) }) { Text("Dismiss") }
            }
        },
    )
}

/** Settings > Crash reports. */
@Composable
fun CrashReportScreen() {
    val ctx = LocalContext.current
    val tick = CrashReporter.changed.intValue
    val report = remember(tick) { CrashReporter.report(ctx) }
    Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(16.dp)) {
        Text("Crash reports", fontSize = 22.sp)
        Text("Why ShieldLark stopped or ran into an error. Nothing is sent unless you share it. Email addresses, links and phone numbers are taken out.", fontSize = 14.sp)
        if (report.isBlank()) { Text("No crashes recorded."); return@Column }
        Row {
            TextButton(onClick = { CrashReporter.copy(ctx, report) }) { Text("Copy") }
            TextButton(onClick = { CrashReporter.share(ctx, report) }) { Text("Share") }
            TextButton(onClick = { CrashReporter.clear(ctx) }) { Text("Clear") }
        }
        Text(raw(report.take(40_000)), fontFamily = FontFamily.Monospace, fontSize = 12.sp)
    }
}
