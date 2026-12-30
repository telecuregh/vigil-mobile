package app.vigil.security.vault

import android.content.Context
import app.vigil.security.core.CrashReporter
import app.vigil.security.core.KeystoreCrypto
import java.io.File
import java.util.concurrent.Executors

/**
 * The little that Vigil keeps outside the vault so that it can warn while the vault is locked. Each [Part] keeps one
 * small file with only what its own warning needs: never a password, number, user name, note or file. The files are encrypted
 * with a key of this phone's secure storage, never leave the phone, and lie in the vault's folder, so wiping the vault
 * wipes them too.
 */
internal object VaultHints {
    interface Part {
        /** File name, and nothing else: letters only. */
        val name: String
        /** Runs on a background thread after each unlock and each saved change. Decoys are already left out. */
        fun update(ctx: Context, items: List<VaultItem>)
    }

    /** Every part, in one place. */
    private val parts: List<Part> = listOf(
        app.vigil.security.breachlist.BreachWatch,
        app.vigil.security.vault.docs.ExpiryReminders,
    )

    private val worker = Executors.newSingleThreadExecutor { Thread(it, "vault-hints").apply { isDaemon = true } }

    fun attach(ctx: Context) {
        val app = ctx.applicationContext
        VaultStore.onItems = { items ->
            val real = items.filter { !it.decoy }
            worker.execute { for (p in parts) try { p.update(app, real) } catch (e: Exception) { CrashReporter.recordCaught("VaultHints.${p.name}", e) } }
        }
    }

    private fun file(ctx: Context, name: String) = File(ctx.filesDir, "vault/hints/$name")

    sealed interface Look {
        class Found(val bytes: ByteArray) : Look
        /** Never written, or wiped with the vault: start new. */
        data object Missing : Look
        /** It is there but nothing can open it any more (its key is gone, or it is damaged): start new. */
        data object Lost : Look
        /** The phone's secure storage did not answer this time. What is in the file may be fine: do nothing now, and never write over it. */
        data object NotNow : Look
        /** Whether a part may write a new file without losing marks that can still be read later. */
        val mayStartNew get() = this === Missing || this === Lost
    }

    /** Use this, not [read], before writing anything that was built on what the file held. */
    fun look(ctx: Context, name: String): Look = synchronized(this) { look(file(ctx, name)) { KeystoreCrypto.open(KeystoreCrypto.KEY_VAULT_HINTS, it) } }

    internal fun look(f: File, open: (ByteArray) -> ByteArray): Look {
        if (!f.exists()) return Look.Missing
        val sealed = try { f.readBytes() } catch (_: java.io.IOException) { return if (f.exists()) Look.NotNow else Look.Missing }
        if (sealed.size < 28) return Look.Lost   // shorter than its own nonce and tag
        return try { Look.Found(open(sealed)) } catch (e: Exception) { if (gone(e)) Look.Lost else Look.NotNow }
    }
    /** A wrong tag, or a key that Android has retired for good. Every other error may pass. */
    private fun gone(e: Throwable) = generateSequence(e) { it.cause }.take(8).any { it is javax.crypto.AEADBadTagException || it.javaClass.simpleName == "KeyPermanentlyInvalidatedException" }

    /** Null for every case but found. Only for showing something, never as the start of a [write]. */
    fun read(ctx: Context, name: String): ByteArray? = (look(ctx, name) as? Look.Found)?.bytes

    /** True once it is saved. When it fails, by exception or false, the file is as it was. */
    fun write(ctx: Context, name: String, plain: ByteArray): Boolean = synchronized(this) {
        val f = file(ctx, name); val dir = f.parentFile!!
        if (dir.parentFile?.isDirectory != true) return false   // the vault was wiped meanwhile
        dir.mkdirs()
        val sealed = KeystoreCrypto.seal(KeystoreCrypto.KEY_VAULT_HINTS, plain)
        replace(f, File(dir, "$name.tmp"), sealed)
    }
    internal fun replace(f: File, tmp: File, bytes: ByteArray): Boolean = try { tmp.writeBytes(bytes); tmp.renameTo(f) } catch (_: java.io.IOException) { false } finally { tmp.delete() }

    fun delete(ctx: Context, name: String) { file(ctx, name).delete() }
}
