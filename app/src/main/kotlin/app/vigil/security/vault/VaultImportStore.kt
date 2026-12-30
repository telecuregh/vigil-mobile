package app.vigil.security.vault

import android.content.Context
import android.net.Uri
import android.provider.DocumentsContract
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import java.io.ByteArrayOutputStream
import java.nio.ByteBuffer
import java.nio.charset.CodingErrorAction

/** Moves items read by [VaultImport] into the vault, using only the vault's own public functions. Call from a background dispatcher. */
object VaultImportStore {
    private const val MAX_BYTES = 10 * 1024 * 1024
    private val json = Json { encodeDefaults = true }

    /** The file as text, or null when it can't be read, is larger than 10 MB, or is not text. */
    fun readText(ctx: Context, uri: Uri): String? = runCatching {
        val out = ByteArrayOutputStream()
        ctx.contentResolver.openInputStream(uri)?.use { input ->
            val buf = ByteArray(64 * 1024)
            while (true) { val n = input.read(buf); if (n < 0) break; if (out.size() + n > MAX_BYTES) return null; out.write(buf, 0, n) }
        } ?: return null
        val b = out.toByteArray()
        try {
            val charset = when {
                b.size >= 2 && b[0] == 0xFF.toByte() && b[1] == 0xFE.toByte() -> Charsets.UTF_16
                b.size >= 2 && b[0] == 0xFE.toByte() && b[1] == 0xFF.toByte() -> Charsets.UTF_16
                else -> Charsets.UTF_8
            }
            // A wrong character would silently change a password, so a file in another encoding is refused instead.
            charset.newDecoder().onMalformedInput(CodingErrorAction.REPORT).onUnmappableCharacter(CodingErrorAction.REPORT).decode(ByteBuffer.wrap(b)).toString()
        } finally { b.fill(0) }
    }.getOrNull()

    /** The entries that are not in the vault yet. The same login with another password counts as new, so nothing is overwritten. */
    fun fresh(entries: List<VaultImport.Entry>, items: List<VaultItem>): List<VaultImport.Entry> {
        val have = items.mapNotNull { i -> kind(i.type)?.let { VaultImport.keyOf(it, i.title, i.fields, i.notes) } }.toSet()
        return entries.filter { it.key !in have }
    }

    private fun kind(t: ItemType) = when (t) { ItemType.LOGIN -> VaultImport.Kind.LOGIN; ItemType.CARD -> VaultImport.Kind.CARD; ItemType.NOTE -> VaultImport.Kind.NOTE; else -> null }

    fun toItem(e: VaultImport.Entry) = VaultItem(
        type = when (e.kind) { VaultImport.Kind.LOGIN -> ItemType.LOGIN; VaultImport.Kind.CARD -> ItemType.CARD; VaultImport.Kind.NOTE -> ItemType.NOTE },
        title = e.title, fields = e.fields, notes = e.notes, favorite = e.favorite)

    /**
     * Adds everything in one write, all or nothing. Adding items one at a time would encrypt and write the whole vault again
     * for each of them. So the items are sealed in memory as a Vigil backup under a one-time random password and handed to the
     * vault's own restore function, which merges and never overwrites.
     * @return how many were added, or -1 when nothing was; [VaultStore.lastError] says why
     */
    fun save(entries: List<VaultImport.Entry>): Int {
        // Checked first: with no vault on the phone, restoring a backup would create one, under a password nobody knows.
        if (!VaultStore.exists() || !VaultStore.unlocked.value) return -1
        val plain = buildJsonObject {
            put("items", json.encodeToJsonElement(kotlinx.serialization.builtins.ListSerializer(VaultItem.serializer()), entries.map(::toItem)))
        }.toString().toByteArray(Charsets.UTF_8)
        val password = VaultCrypto.randomBytes(32).joinToString("") { "%02x".format(java.util.Locale.US, it) }.toCharArray()
        // 256 random bits need no slow key derivation, so the lightest setting the vault accepts is used.
        val logN = 10
        val salt = VaultCrypto.randomBytes(32)
        val key = VaultCrypto.deriveKey(password, salt, logN)
        return try { VaultStore.importCount(VaultCrypto.seal(key, plain, salt, logN), password) }
        finally { key.fill(0); plain.fill(0); password.fill('\u0000') }
    }

    /** Asks the app that keeps the file to delete it. False when it refuses or can't; the person must then do it. */
    fun deleteFile(ctx: Context, uri: Uri): Boolean = runCatching { DocumentsContract.deleteDocument(ctx.contentResolver, uri) }.getOrDefault(false)
}
