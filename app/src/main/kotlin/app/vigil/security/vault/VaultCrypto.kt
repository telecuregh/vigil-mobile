package app.vigil.security.vault

import org.bouncycastle.crypto.generators.SCrypt
import java.nio.ByteBuffer
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * Vault file format (all big-endian):
 *   "VGLT" | u16 version=1 | u8 logN | u8 r | u8 p | salt[32] | iv[12] | AES-256-GCM(ciphertext || tag)
 * Key = scrypt(masterPassword, salt, N=2^logN, r, p, 32). Header bytes are GCM additional authenticated data,
 * so tampering with KDF parameters is detected.
 */
object VaultCrypto {
    private const val MAGIC = "VGLT"
    const val LOG_N = 15; const val R = 8; const val P = 1
    private val rng = SecureRandom()

    fun deriveKey(password: CharArray, salt: ByteArray, logN: Int = LOG_N, r: Int = R, p: Int = P): ByteArray {
        val pw = String(password).toByteArray(Charsets.UTF_8)
        try { return SCrypt.generate(pw, salt, 1 shl logN, r, p, 32) } finally { pw.fill(0) }
    }

    fun randomBytes(n: Int) = ByteArray(n).also { rng.nextBytes(it) }

    fun seal(key: ByteArray, plain: ByteArray, salt: ByteArray, logN: Int = LOG_N, r: Int = R, p: Int = P): ByteArray {
        val iv = randomBytes(12)
        val header = ByteBuffer.allocate(4 + 2 + 3 + 32 + 12).put(MAGIC.toByteArray()).putShort(1).put(logN.toByte()).put(r.toByte()).put(p.toByte()).put(salt).put(iv).array()
        val c = Cipher.getInstance("AES/GCM/NoPadding")
        c.init(Cipher.ENCRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(128, iv))
        c.updateAAD(header)
        return header + c.doFinal(plain)
    }

    /** The most a file may ask for before its password is tried. Vigil's own files need 32 MB and one pass, so this leaves room for a stronger setting later. */
    private const val MAX_MEMORY = 64L * 1024 * 1024
    private const val MAX_WORK = 4L * (1L shl LOG_N) * R * P

    /** The file asks for more memory or time than a vault needs. The message is shown to the person. */
    class TooHeavy : IllegalArgumentException("This backup asks this phone for much more memory or time than a ShieldLark backup needs. ShieldLark did not open it.")

    data class Header(val logN: Int, val r: Int, val p: Int, val salt: ByteArray, val iv: ByteArray, val headerLen: Int)

    fun readHeader(blob: ByteArray): Header {
        require(blob.size > 4 + 2 + 3 + 32 + 12 + 16) { "Vault file too short" }
        val bb = ByteBuffer.wrap(blob)
        val magic = ByteArray(4).also { bb.get(it) }
        require(String(magic) == MAGIC) { "Not a ShieldLark vault file" }
        require(bb.short.toInt() == 1) { "Unsupported vault version" }
        val logN = bb.get().toInt() and 0xFF; val r = bb.get().toInt() and 0xFF; val p = bb.get().toInt() and 0xFF
        // Bound the KDF cost taken from the (untrusted, importable) header so a crafted file cannot exhaust memory/CPU.
        // Read as unsigned: 0x90 is 144, not a small negative number.
        require(logN >= 10 && r >= 1 && p >= 1 && !(r == 1 && logN >= 16)) { "Unsupported vault KDF parameters" }
        if (logN > 20 || 128L * r * (1L shl logN) > MAX_MEMORY || (1L shl logN) * r * p > MAX_WORK) throw TooHeavy()
        val salt = ByteArray(32).also { bb.get(it) }; val iv = ByteArray(12).also { bb.get(it) }
        return Header(logN, r, p, salt, iv, bb.position())
    }

    fun open(key: ByteArray, blob: ByteArray): ByteArray {
        val h = readHeader(blob)
        val c = Cipher.getInstance("AES/GCM/NoPadding")
        c.init(Cipher.DECRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(128, h.iv))
        c.updateAAD(blob.copyOfRange(0, h.headerLen))
        return c.doFinal(blob, h.headerLen, blob.size - h.headerLen)
    }

    /** Standalone AES-GCM for attachments: iv || ct */
    fun sealBlob(key: ByteArray, plain: ByteArray): ByteArray {
        val iv = randomBytes(12)
        val c = Cipher.getInstance("AES/GCM/NoPadding"); c.init(Cipher.ENCRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(128, iv))
        return iv + c.doFinal(plain)
    }
    fun openBlob(key: ByteArray, blob: ByteArray): ByteArray {
        require(blob.size > 12 + 16) { "Attachment blob too short" }
        val c = Cipher.getInstance("AES/GCM/NoPadding"); c.init(Cipher.DECRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(128, blob.copyOfRange(0, 12)))
        return c.doFinal(blob, 12, blob.size - 12)
    }

    private const val ALPHA = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
    private const val SYM = "!@#\$%^&*()-_=+[]{};:,.<>?"
    fun generatePassword(length: Int = 20, symbols: Boolean = true): String {
        val pool = ALPHA + if (symbols) SYM else ""
        return (1..length).map { pool[rng.nextInt(pool.length)] }.joinToString("")
    }

    /** Rough entropy-based strength 0..4 */
    fun strength(pw: String): Int {
        if (pw.isEmpty()) return 0
        var pool = 0
        if (pw.any { it.isLowerCase() }) pool += 26; if (pw.any { it.isUpperCase() }) pool += 26
        if (pw.any { it.isDigit() }) pool += 10; if (pw.any { !it.isLetterOrDigit() }) pool += 32
        val bits = pw.length * (Math.log(pool.coerceAtLeast(1).toDouble()) / Math.log(2.0))
        return when { bits < 28 -> 0; bits < 40 -> 1; bits < 60 -> 2; bits < 80 -> 3; else -> 4 }
    }
}
