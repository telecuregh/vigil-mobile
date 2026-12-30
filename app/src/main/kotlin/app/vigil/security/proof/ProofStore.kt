package app.vigil.security.proof

import android.content.Context
import app.vigil.security.core.CrashReporter
import app.vigil.security.core.EventLog
import app.vigil.security.core.KeystoreCrypto
import app.vigil.security.core.SecurityEvent
import app.vigil.security.core.Severity
import kotlinx.serialization.json.Json
import java.io.File
import java.util.concurrent.Executors

/**
 * The proof files, one for each alert, sealed with the key of the event log and outside backups. A proof goes when its alert
 * goes, after 90 days, or when there are too many. Nothing here is sent anywhere.
 */
internal object ProofStore {
    private const val MAX = 200
    private const val DAYS = 90L
    private val json = Json { ignoreUnknownKeys = true }
    private val worker = Executors.newSingleThreadExecutor { r -> Thread(r, "vigil-proof").apply { isDaemon = true; priority = Thread.MIN_PRIORITY } }

    fun route(e: SecurityEvent) = "proof/${e.id}"
    private fun dir(ctx: Context) = File(ctx.noBackupFilesDir, "proof").apply { mkdirs() }
    private fun file(ctx: Context, id: Long) = File(dir(ctx), "$id.sealed")

    fun save(ctx: Context, e: SecurityEvent, c: CaseFile) = keep(ctx, e) { c }

    /** Builds it in the background: finding the exact words takes up to a second. Only for what a person is told about. */
    fun keep(ctx: Context, e: SecurityEvent, build: () -> CaseFile) {
        if (e.severity < Severity.MEDIUM) return
        // Whatever goes wrong here must never hold back the alert it belongs to.
        runCatching {
            val app = ctx.applicationContext ?: ctx
            worker.execute { try { write(app, e.id, build()) } catch (t: Throwable) { runCatching { CrashReporter.recordCaught("ProofStore.keep", t) } } }
        }
    }

    private fun write(ctx: Context, id: Long, c: CaseFile) = runCatching {
        val to = file(ctx, id); val tmp = File(to.path + ".tmp")
        tmp.writeBytes(KeystoreCrypto.seal(KeystoreCrypto.KEY_LOG, json.encodeToString(CaseFile.serializer(), c).toByteArray()))
        if (!tmp.renameTo(to)) tmp.delete()
        val old = System.currentTimeMillis() - DAYS * 86_400_000
        dir(ctx).listFiles().orEmpty().sortedByDescending { it.lastModified() }.forEachIndexed { i, f -> if (i >= MAX || f.lastModified() < old) f.delete() }
    }.onFailure { CrashReporter.recordCaught("ProofStore.write", it) }

    /** Waits for one that is being made. Not on the main thread. */
    fun read(ctx: Context, id: Long): CaseFile? {
        runCatching { worker.submit {}.get(3, java.util.concurrent.TimeUnit.SECONDS) }
        return runCatching { file(ctx, id).takeIf { it.exists() }?.let { json.decodeFromString(CaseFile.serializer(), KeystoreCrypto.open(KeystoreCrypto.KEY_LOG, it.readBytes()).decodeToString()) } }
            .onFailure { CrashReporter.recordCaught("ProofStore.read", it) }.getOrNull()
    }
    fun has(ctx: Context, id: Long) = file(ctx, id).exists()

    /** Called when alerts were dismissed or the history was cleared. */
    fun follow(ctx: Context, left: Set<Long>) = worker.execute { runCatching { dir(ctx).listFiles().orEmpty().forEach { f -> if (f.name.substringBefore('.').toLongOrNull() !in left) f.delete() } } }
}
