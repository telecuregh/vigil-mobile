package app.vigil.security.vault

import java.io.DataInputStream
import java.io.DataOutputStream
import java.io.EOFException
import java.io.InputStream
import java.io.OutputStream
import java.nio.ByteBuffer
import java.security.GeneralSecurityException
import java.security.MessageDigest
import javax.crypto.Cipher
import javax.crypto.Mac
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * A backup with the attached files in it:
 *   "VGLB" | u16 version=1 | u32 length | the vault file as it is (VaultCrypto, "VGLT")
 *   then per file:  1 | u32 length | iv[12] | AES-256-GCM(u16 name length | name | content)
 *   and at the end: 0 | u32 length | iv[12] | AES-256-GCM(u32 number of files)
 * A plain backup is still just the vault file, so old backups open here and plain ones open in old versions. The files' key comes
 * from the vault's key, so the same master password opens both. Each block is bound to this vault file and to its place, so
 * blocks can't be swapped, dropped or moved to another backup unnoticed. File names are inside the encryption.
 * One file at a time is in memory.
 */
internal object VaultBackup {
    private const val MAGIC = "VGLB"
    /** A file in the vault is at most 10 MB; the rest is for its name. */
    private const val MAX_FILE = 10 * 1024 * 1024 + 4096
    const val MAX_VAULT = 64 * 1024 * 1024
    private const val MAX_FILES = 100_000

    class Report(val files: Int, /** Damaged or missing on this phone, so not in the backup. */ val left: Int)

    private fun fileKey(vaultKey: ByteArray) = Mac.getInstance("HmacSHA256").run { init(SecretKeySpec(vaultKey, "HmacSHA256")); doFinal("vigil backup files 1".toByteArray()) }
    private fun place(vault: ByteArray, type: Int, n: Int) = ByteBuffer.allocate(37).put(MessageDigest.getInstance("SHA-256").digest(vault)).put(type.toByte()).putInt(n).array()

    private fun cipher(mode: Int, key: ByteArray, iv: ByteArray, place: ByteArray) =
        Cipher.getInstance("AES/GCM/NoPadding").apply { init(mode, SecretKeySpec(key, "AES"), GCMParameterSpec(128, iv)); updateAAD(place) }

    fun write(out: OutputStream, vault: ByteArray, vaultKey: ByteArray, ids: List<String>, read: (String) -> ByteArray?): Report {
        val o = DataOutputStream(out.buffered(64 * 1024)); val key = fileKey(vaultKey); var files = 0; var left = 0
        try {
            o.writeBytes(MAGIC); o.writeShort(1); o.writeInt(vault.size); o.write(vault)
            fun block(type: Int, n: Int, vararg parts: ByteArray) {
                val iv = VaultCrypto.randomBytes(12); val c = cipher(Cipher.ENCRYPT_MODE, key, iv, place(vault, type, n))
                o.writeByte(type); o.writeInt(12 + parts.sumOf { it.size } + 16); o.write(iv)
                // Android's GCM may hold back what it is given until the end, so the pieces are counted from what comes out.
                for (p in parts) c.update(p)?.let(o::write)
                o.write(c.doFinal())
            }
            for (id in ids) {
                val plain = read(id); val name = id.toByteArray()
                if (plain == null || plain.size > MAX_FILE - 1024 || name.size > 400) { plain?.fill(0); left++; continue }
                try { block(1, files, ByteBuffer.allocate(2 + name.size).putShort(name.size.toShort()).put(name).array(), plain) } finally { plain.fill(0) }
                files++
            }
            block(0, files, ByteBuffer.allocate(4).putInt(files).array())
            o.flush()
            return Report(files, left)
        } finally { key.fill(0) }
    }

    fun isOne(start: ByteArray) = start.size >= 4 && String(start, 0, 4, Charsets.ISO_8859_1) == MAGIC

    /** The vault file inside. Everything here may come from a stranger: lengths are checked before memory is used. */
    fun vault(input: DataInputStream): ByteArray {
        val magic = ByteArray(4); input.readFully(magic)
        require(isOne(magic)) { "Not a ShieldLark backup" }
        require(input.readUnsignedShort() == 1) { "This backup was made by a newer version of ShieldLark. Update ShieldLark and try again." }
        val n = input.readInt(); require(n in 1..MAX_VAULT) { "Damaged backup" }
        return ByteArray(n).also(input::readFully)
    }

    /**
     * Gives each file to [each], in order. False when the backup ends early or a part of it is damaged: what came before is good and
     * was already handed over.
     */
    fun files(input: DataInputStream, vault: ByteArray, vaultKey: ByteArray, each: (id: String, content: ByteArray) -> Unit): Boolean {
        val key = fileKey(vaultKey)
        try {
            for (n in 0..MAX_FILES) {
                val type = input.read(); if (type != 0 && type != 1) return false
                val size = input.readInt(); if (size !in 28..MAX_FILE + 28) return false
                val iv = ByteArray(12); input.readFully(iv)
                val sealed = ByteArray(size - 12); input.readFully(sealed)
                val plain = cipher(Cipher.DECRYPT_MODE, key, iv, place(vault, type, n)).doFinal(sealed)
                try {
                    val b = ByteBuffer.wrap(plain)
                    if (type == 0) return plain.size == 4 && b.int == n
                    if (plain.size < 2) return false
                    val len = b.short.toInt(); if (len !in 1..400 || len > b.remaining()) return false
                    val id = String(plain, 2, len); val content = plain.copyOfRange(2 + len, plain.size)
                    try { each(id, content) } finally { content.fill(0) }
                } finally { plain.fill(0) }
            }
            return false
        } catch (_: EOFException) { return false } catch (_: GeneralSecurityException) { return false } finally { key.fill(0) }
    }
}
