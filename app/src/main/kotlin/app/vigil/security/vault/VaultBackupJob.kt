package app.vigil.security.vault

import android.content.Context
import android.net.Uri
import android.provider.DocumentsContract
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.File

/**
 * Saving and opening a vault backup, kept outside the screens so that turning the phone or a locking vault loses neither the choice
 * nor the result. The whole backup is made first, encrypted, in the vault's own folder; only then is the person asked for a place.
 * So nothing they pick is touched before there is a finished backup to put there.
 */
internal object VaultBackupJob {
    sealed interface Step {
        data object None : Step
        /** [files] attached files can go in; -1: the vault is locked and nobody can tell. */
        class Ask(val files: Int, val bytes: Long) : Step
        class Working(val text: String) : Step
        class Pick(val name: String) : Step
        data object Picking : Step
        /** [again]: the finished backup is still here and can go to another place. */
        class Told(val text: String, val again: Boolean) : Step
    }
    var step by mutableStateOf<Step>(Step.None)
        private set

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate)
    /** One at a time, so that tidying up after one backup never meets the making of the next. */
    @OptIn(kotlinx.coroutines.ExperimentalCoroutinesApi::class) private val files = Dispatchers.IO.limitedParallelism(1)
    /** In the vault's folder, so wiping the vault wipes it too. */
    private fun dir(ctx: Context) = File(ctx.filesDir, "vault/backup")
    private fun made(ctx: Context) = File(dir(ctx), "made")
    private fun about(ctx: Context) = File(dir(ctx), "about")
    /** There while a place is being written: if it is still there later, Vigil was ended in the middle. */
    private fun writing(ctx: Context) = File(dir(ctx), "writing")
    private fun clean(ctx: Context) { dir(ctx).deleteRecursively() }

    fun begin(ctx: Context) {
        if (step !is Step.None) return
        val held = if (VaultStore.unlocked.value) VaultStore.filesToBackUp() else if (VaultStore.anyFiles()) -1 to 0L else 0 to 0L
        if (held.first != 0) step = Step.Ask(held.first, held.second) else make(ctx, false)
    }

    fun make(ctx: Context, withFiles: Boolean) {
        val app = ctx.applicationContext; step = Step.Working("Making the backup…")
        scope.launch {
            val r = withContext(files) { runCatching {
                clean(app); check(dir(app).mkdirs())
                val part = File(dir(app), "part")
                val report = part.outputStream().use { o -> val n = if (withFiles) VaultStore.exportWithFiles(o) else { o.write(VaultStore.exportEncrypted()); null }; o.flush(); o.fd.sync(); n }
                about(app).writeText(if (report == null) "plain" else "${report.files},${report.left}")
                check(part.renameTo(made(app)))
            }.onFailure { clean(app) } }
            step = if (r.isSuccess) Step.Pick(name(app)) else Step.Told("The backup could not be made, so nothing was written. If the vault locked, unlock it. If the phone is almost full, free some space. Then try again.", false)
        }
    }
    private fun name(ctx: Context) = if (runCatching { about(ctx).readText() }.getOrNull() == "plain") "vigil-vault-backup.vglt" else "vigil-vault-backup-with-files.vglb"

    /** True for the one screen that may open the picker for it. */
    fun pickNow(): Boolean = (step is Step.Pick).also { if (it) step = Step.Picking }
    fun noPicker(ctx: Context) { cancel(ctx); step = Step.Told("No file picker available", false) }
    fun again(ctx: Context) { step = Step.Pick(name(ctx)) }
    fun cancel(ctx: Context) { step = Step.None; val app = ctx.applicationContext; scope.launch(files) { clean(app) } }

    /** Null: the person closed the picker. */
    fun picked(ctx: Context, uri: Uri?) {
        if (uri == null) { cancel(ctx); return }
        val app = ctx.applicationContext; step = Step.Working("Saving and checking the backup…")
        scope.launch {
            val told = withContext(files) {
                val made = made(app)
                if (!made.isFile) return@withContext Step.Told("The backup was not saved, because Android closed ShieldLark meanwhile. If an empty file is left at the place you chose, delete it. Then try again.", false)
                val about = runCatching { about(app).readText() }.getOrDefault("")
                runCatching { writing(app).writeText("") }
                val end = try { BackupCopy.put(made, place(app, uri), File(dir(app), "old"), dir(app).usableSpace - 50_000_000L) } catch (_: Exception) { BackupCopy.End.OLD_DAMAGED }
                writing(app).delete()
                val good = end == BackupCopy.End.SAVED
                if (good) clean(app)
                Step.Told(BackupWords.saved(end, about), !good)
            }
            step = told
        }
    }

    private fun place(ctx: Context, uri: Uri) = object : BackupCopy.Place {
        override fun input() = ctx.contentResolver.openInputStream(uri)
        override fun output() = ctx.contentResolver.openOutputStream(uri, "wt") ?: throw java.io.IOException("no output")
        override fun size() = ctx.contentResolver.query(uri, arrayOf(android.provider.OpenableColumns.SIZE), null, null, null)?.use { if (it.moveToFirst() && !it.isNull(0)) it.getLong(0) else null }
        override fun delete() { DocumentsContract.deleteDocument(ctx.contentResolver, uri) }
    }

    /** At the first screen that can show it: a backup that was cut off while it was written, and leftovers of one that never got a place. */
    fun look(ctx: Context) {
        if (step !is Step.None) return
        val app = ctx.applicationContext
        scope.launch {
            val cut = withContext(files) {
                val made = made(app)
                if (made.isFile && writing(app).exists()) true
                // The picker may still be open in front of a Vigil that was started again, so a fresh one is left alone.
                else { if (dir(app).exists() && System.currentTimeMillis() - maxOf(made.lastModified(), dir(app).lastModified()) > 3_600_000L) clean(app); false }
            }
            if (cut && step is Step.None) step = Step.Told("Android closed ShieldLark while it was saving a backup. The file you chose may be damaged, so do not rely on it. The finished backup is still here: save it to another place now.", true)
        }
    }

    // ---- Opening one ----------------------------------------------------------------------------------------------------------

    /** Goes up when an import changed the vault, for screens that show whether there is one. */
    var changed by mutableIntStateOf(0)
        private set
    var wantImport by mutableStateOf(false)
    var source by mutableStateOf<Uri?>(null)
        private set
    var restoring by mutableStateOf(false)
        private set
    var busy by mutableStateOf(false)
        private set
    var error by mutableStateOf<String?>(null)
    /** Files that items here had in the backup and have no more. The person is asked. */
    var offer by mutableIntStateOf(0)
        private set
    var result by mutableStateOf<String?>(null)
        private set
    /** Kept only while the question about [offer] is open. */
    private var password: CharArray? = null

    fun open(uri: Uri?) { wantImport = false; if (uri == null || busy) return; closeImport(); restoring = !VaultStore.exists(); source = uri }
    fun closeImport() { if (busy) return; password?.fill('\u0000'); password = null; source = null; error = null; offer = 0; result = null }

    fun import(ctx: Context, chars: CharArray) = run(ctx, chars, false)
    fun putBack(ctx: Context) { password?.let { run(ctx, it, true) } }
    fun leaveOut() { offer = 0; password?.fill('\u0000'); password = null; if (result == null) closeImport() }

    private fun run(ctx: Context, chars: CharArray, putBack: Boolean) {
        val uri = source ?: return; if (busy) return
        val app = ctx.applicationContext; busy = true; error = null
        scope.launch {
            val r = withContext(Dispatchers.IO) { runCatching { app.contentResolver.openInputStream(uri)?.use { VaultStore.importFrom(it, chars, putBack) } }.getOrNull() }
            busy = false; offer = 0
            when {
                r == null || r.items < 0 -> { val why = if (r == null) "Could not read that file" else VaultStore.lastError ?: "Import failed"; if (putBack) result = why else error = why; chars.fill('\u0000'); password = null }
                else -> {
                    changed++
                    result = BackupWords.opened(r, restoring, putBack)
                    if (r.offered > 0) { offer = r.offered; password = chars } else { chars.fill('\u0000'); password = null }
                }
            }
        }
    }
}
