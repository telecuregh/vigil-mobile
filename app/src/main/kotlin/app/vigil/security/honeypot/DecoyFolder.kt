package app.vigil.security.honeypot

import android.content.ContentUris
import android.content.ContentValues
import android.content.Context
import android.net.Uri
import android.os.Build
import android.os.Environment
import android.os.FileObserver
import android.provider.MediaStore
import android.webkit.MimeTypeMap
import app.vigil.security.core.CrashReporter
import app.vigil.security.ransomware.DecoyCopy
import app.vigil.security.ransomware.GuardRules
import app.vigil.security.ransomware.RansomwareGuard
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.launch
import java.io.File

/**
 * The decoy files in Downloads/Vigil Backup, shared by Ransomware Guard and the Honeypot.
 *
 * They have to be in shared storage: Android keeps an app's own folders (internal storage and Android/data) closed to
 * every other app, even one with All files access, so a decoy there can never be touched. Vigil needs no permission for
 * these files because it made them itself. Another app needs All files access to change them (storage access on Android 10).
 *
 * There is one watcher for both features on purpose: Android gives two FileObservers on one folder in the same app the
 * same handle, and then only the newer one is told anything.
 */
object DecoyFolder {
    private const val CURRENT_DIR = "ShieldLark Backup"
    private const val LEGACY_DIR = "Vigil Backup"
    @Volatile private var DIR = CURRENT_DIR
    val displayPath get() = "Downloads/$DIR"
    private const val PREFS = "vigil_decoys"
    private const val KEY_TESTING = "testing"
    private const val SAMPLE = 64 * 1024
    private const val CHANGES = FileObserver.MODIFY or FileObserver.CLOSE_WRITE or FileObserver.DELETE or FileObserver.MOVED_FROM or FileObserver.MOVED_TO

    private class Entry(val uri: Uri, val name: String)

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private var observer: FileObserver? = null
    @Volatile private var guard = false
    @Volatile private var honeypot = false
    @Volatile private var quietUntil = 0L

    /** True while Android lets Vigil watch the folder. Without it the decoys are only read back when Vigil starts. */
    val live = MutableStateFlow(false)

    fun path(): File = File(Environment.getExternalStoragePublicDirectory(Environment.DIRECTORY_DOWNLOADS), DIR)
    private fun prefs(ctx: Context) = ctx.getSharedPreferences(PREFS, Context.MODE_PRIVATE)

    fun useForGuard(ctx: Context, on: Boolean) { guard = on; val app = ctx.applicationContext ?: ctx; scope.launch { sync(app) } }
    fun useForHoneypot(ctx: Context, on: Boolean) { honeypot = on; val app = ctx.applicationContext ?: ctx; scope.launch { sync(app) } }

    /** Creates missing decoys and starts or stops the watcher. Reads and writes files: never call it on the main thread. */
    @Synchronized
    fun sync(ctx: Context) {
        try {
            observer?.stopWatching(); observer = null; live.value = false
            if (!guard && !honeypot) return
            // Keep watching existing owned decoys in place across the rebrand.
            DIR = if (entries(ctx, LEGACY_DIR).isNotEmpty()) LEGACY_DIR else CURRENT_DIR
            removeUnreachable(ctx)
            finishInterruptedTest(ctx)
            create(ctx)
            if (guard) RansomwareGuard.check(ctx, live = false)
            quietOver()
            val dir = path()
            if (!dir.isDirectory || !dir.canRead()) return
            observer = object : FileObserver(dir, CHANGES or OPEN or ACCESS) {
                override fun onEvent(event: Int, path: String?) {
                    if (path == null || GuardRules.baseOf(path) == null || System.currentTimeMillis() < quietUntil) return
                    try {
                        if (guard && event and CHANGES != 0) RansomwareGuard.onChanged(ctx, path)
                        else if (honeypot && event and (OPEN or ACCESS or DELETE) != 0) HoneypotManager.onFileTouched(File(dir, path), event)
                    } catch (t: Throwable) { CrashReporter.recordCaught("DecoyFolder", t) }
                }
            }.also { it.startWatching() }
            live.value = true
        } catch (t: Throwable) { CrashReporter.recordCaught("DecoyFolder", t) }
    }

    /** Every decoy Vigil can read, under its own name or a renamed one. */
    fun read(ctx: Context): List<DecoyCopy> {
        quiet()
        val own = entries(ctx).map { e -> DecoyCopy(e.name, runCatching { ctx.contentResolver.openInputStream(e.uri)?.use { it.sample() } }.getOrNull()) }
        // A renamed copy written by another app is only visible when Vigil itself has All files access (the file scanner's switch).
        val others = path().listFiles().orEmpty().filter { f -> f.isFile && GuardRules.baseOf(f.name) != null && own.none { it.name == f.name } }
            .map { f -> DecoyCopy(f.name, runCatching { f.inputStream().use { it.sample() } }.getOrNull()) }
        quietOver()
        return own + others
    }

    /** Throws the decoys away and makes new ones, for after an alert. */
    @Synchronized
    fun replace(ctx: Context) {
        quiet()
        entries(ctx).forEach { e -> runCatching { ctx.contentResolver.delete(e.uri, null, null) } }
        sync(ctx)
    }

    /** The self-test's view of the files. Until it is done, a note on disk says which decoys to repair if Vigil is closed halfway. */
    fun testDisk(ctx: Context): GuardRules.Disk = object : GuardRules.Disk {
        override fun read() = this@DecoyFolder.read(ctx).also { quietUntil = 0L }
        override fun scramble(name: String, bytes: ByteArray) {
            val p = prefs(ctx)
            p.edit().putStringSet(KEY_TESTING, p.getStringSet(KEY_TESTING, emptySet()).orEmpty() + name).commit()
            // By path, as another app would. Android 10 has no path access here, so there the write goes through its media store.
            runCatching { File(path(), name).writeBytes(bytes) }.onFailure { write(ctx, name, bytes) }
        }
        override fun restore(name: String, bytes: ByteArray) {
            quiet(); write(ctx, name, bytes); quietOver()
            val p = prefs(ctx)
            p.edit().putStringSet(KEY_TESTING, p.getStringSet(KEY_TESTING, emptySet()).orEmpty() - name).commit()
        }
    }

    /** Vigil's own reads and writes are not news. */
    private fun quiet(ms: Long = 5_000) { quietUntil = System.currentTimeMillis() + ms }
    /** After the last own access: just long enough for its events to arrive, so a real change is not missed. */
    private fun quietOver() = quiet(500)

    private fun finishInterruptedTest(ctx: Context) {
        val names = prefs(ctx).getStringSet(KEY_TESTING, emptySet()).orEmpty()
        if (names.isEmpty()) return
        quiet()
        names.forEach { n -> GuardRules.baseOf(n)?.let { runCatching { write(ctx, n, HoneypotManager.decoyFileContent(it).toByteArray()) } } }
        prefs(ctx).edit().remove(KEY_TESTING).commit()
    }

    private fun write(ctx: Context, name: String, bytes: ByteArray) {
        val e = entries(ctx).firstOrNull { it.name == name } ?: return
        ctx.contentResolver.openOutputStream(e.uri, "wt")?.use { it.write(bytes) }
    }

    /** The files in the folder that this installation of Vigil made. After a reinstall, older ones belong to nobody and new ones are made. */
    private fun entries(ctx: Context, directory: String = DIR): List<Entry> {
        val out = ArrayList<Entry>()
        val c = MediaStore.MediaColumns._ID; val n = MediaStore.MediaColumns.DISPLAY_NAME
        ctx.contentResolver.query(MediaStore.Downloads.EXTERNAL_CONTENT_URI, arrayOf(c, n),
            "${MediaStore.MediaColumns.RELATIVE_PATH} = ? AND ${MediaStore.MediaColumns.OWNER_PACKAGE_NAME} = ?",
            arrayOf("${Environment.DIRECTORY_DOWNLOADS}/$directory/", ctx.packageName), null)?.use { q ->
            while (q.moveToNext()) {
                val name = q.getString(1) ?: continue
                if (GuardRules.baseOf(name) != null) out += Entry(ContentUris.withAppendedId(MediaStore.Downloads.EXTERNAL_CONTENT_URI, q.getLong(0)), name)
            }
        }
        return out
    }

    private fun create(ctx: Context) {
        // An empty one is left over from a write that failed for lack of space.
        val (empty, whole) = entries(ctx).partition { e -> runCatching { ctx.contentResolver.openInputStream(e.uri)?.use { it.read() < 0 } }.getOrNull() == true }
        if (empty.isNotEmpty()) { quiet(); empty.forEach { e -> runCatching { ctx.contentResolver.delete(e.uri, null, null) } } }
        val have = whole.mapNotNull { GuardRules.baseOf(it.name) }.toSet()
        for (n in HoneypotManager.DECOY_NAMES) {
            if (n in have) continue
            quiet()
            val cv = ContentValues().apply {
                put(MediaStore.MediaColumns.DISPLAY_NAME, n)
                // The type must fit the extension, or Android adds a second one ("bank_logins.csv.txt").
                put(MediaStore.MediaColumns.MIME_TYPE, MimeTypeMap.getSingleton().getMimeTypeFromExtension(n.substringAfterLast('.')) ?: "text/plain")
                put(MediaStore.MediaColumns.RELATIVE_PATH, "${Environment.DIRECTORY_DOWNLOADS}/$DIR")
            }
            val uri = ctx.contentResolver.insert(MediaStore.Downloads.EXTERNAL_CONTENT_URI, cv) ?: continue
            val written = runCatching { ctx.contentResolver.openOutputStream(uri)?.use { it.write(HoneypotManager.decoyFileContent(n).toByteArray()) } != null }.getOrDefault(false)
            if (!written) runCatching { ctx.contentResolver.delete(uri, null, null) }
        }
    }

    /** Older versions also kept decoys in Vigil's own folders, where no other app can go. */
    private fun removeUnreachable(ctx: Context) {
        val old = listOfNotNull(File(ctx.filesDir, "Guard"), ctx.getExternalFilesDir(null)?.let { File(it, LEGACY_DIR) })
        for (d in old) if (d.isDirectory) { HoneypotManager.DECOY_NAMES.forEach { File(d, it).delete() }; d.delete() }
    }

    private fun java.io.InputStream.sample(): ByteArray {
        val buf = ByteArray(SAMPLE); var n = 0
        while (n < SAMPLE) { val r = read(buf, n, SAMPLE - n); if (r < 0) break; n += r }
        return buf.copyOf(n)
    }

    /** What another app needs before it can change these files. */
    fun accessNeeded(): String = if (Build.VERSION.SDK_INT >= 30) "All files access" else "storage access"
}
