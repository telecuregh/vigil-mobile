package app.vigil.security.parental

import java.security.MessageDigest
import java.security.SecureRandom
import javax.crypto.Mac
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.PBEKeySpec
import javax.crypto.spec.SecretKeySpec

/** The letters and digits used in codes people write down: no I, L, O or U, so they can't be misread. */
internal object CodeText {
    const val ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"

    /** What the person typed, tidied up: spaces and dashes ignored, any case, O read as 0, I and L read as 1. */
    fun clean(typed: String): String = typed.uppercase().mapNotNull { c ->
        when (c) {
            'O' -> '0'
            'I', 'L' -> '1'
            else -> c.takeIf { it in ALPHABET }
        }
    }.joinToString("")

    fun grouped(code: String): String = code.chunked(4).joinToString("-")

    fun encode(bytes: ByteArray): String {
        val out = StringBuilder(); var buffer = 0; var bits = 0
        for (b in bytes) {
            buffer = (buffer shl 8) or (b.toInt() and 0xFF); bits += 8
            while (bits >= 5) { bits -= 5; out.append(ALPHABET[(buffer shr bits) and 31]) }
            buffer = buffer and ((1 shl bits) - 1)
        }
        if (bits > 0) out.append(ALPHABET[(buffer shl (5 - bits)) and 31])
        return out.toString()
    }

    fun decode(text: String): ByteArray? {
        val out = ArrayList<Byte>(); var buffer = 0; var bits = 0
        for (c in text) {
            val v = ALPHABET.indexOf(c); if (v < 0) return null
            buffer = (buffer shl 5) or v; bits += 5
            if (bits >= 8) { bits -= 8; out += (buffer shr bits).toByte(); buffer = buffer and ((1 shl bits) - 1) }
        }
        return out.toByteArray()
    }
}

/**
 * The one-time recovery code. The parent sees it once and writes it down; the phone keeps only a slow, salted hash,
 * so reading the phone's storage doesn't give the code away.
 */
object RecoveryCode {
    private const val LENGTH = 20            // 20 characters of 5 bits each: 100 bits
    private const val ITERATIONS = 600_000   // OWASP's figure for PBKDF2-HMAC-SHA256
    private const val MIN_ITERATIONS = 100_000

    fun generate(random: SecureRandom = SecureRandom()): String =
        CodeText.grouped(String(CharArray(LENGTH) { CodeText.ALPHABET[random.nextInt(32)] }))

    /** "pbkdf2-sha256$rounds$salt$hash". Takes a second or so: never call it on the main thread. */
    fun hash(code: String, random: SecureRandom = SecureRandom(), iterations: Int = ITERATIONS): String {
        val salt = ByteArray(16).also { random.nextBytes(it) }
        return "pbkdf2-sha256$$iterations$${hex(salt)}$${hex(derive(CodeText.clean(code), salt, iterations))}"
    }

    fun matches(typed: String, stored: String): Boolean {
        val code = CodeText.clean(typed)
        if (code.length != LENGTH) return false
        val p = stored.split('$')
        if (p.size != 4 || p[0] != "pbkdf2-sha256") return false
        val rounds = p[1].toIntOrNull()?.takeIf { it >= MIN_ITERATIONS } ?: return false
        val salt = unhex(p[2]) ?: return false
        val want = unhex(p[3]) ?: return false
        return want.size == 32 && MessageDigest.isEqual(derive(code, salt, rounds), want)
    }

    private fun derive(code: String, salt: ByteArray, rounds: Int): ByteArray {
        val spec = PBEKeySpec(code.toCharArray(), salt, rounds, 256)
        try { return SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256").generateSecret(spec).encoded } finally { spec.clearPassword() }
    }

    private fun hex(b: ByteArray) = b.joinToString("") { "%02x".format(it) }
    private fun unhex(s: String): ByteArray? = runCatching {
        require(s.isNotEmpty() && s.length % 2 == 0)
        s.chunked(2).map { it.toInt(16).toByte() }.toByteArray()
    }.getOrNull()
}

/**
 * Pairs a parent's phone with the child's phone, then lets the parent's phone answer a "forgot PIN" request.
 *
 * Both phones hold the same random secret, passed once by QR code on a screen that needs the parental PIN. To reset, the
 * child's phone shows a random number, the parent's phone turns it into an answer with the secret, and the child's phone
 * checks the answer. Nothing goes through Vigil's server, so it works offline and a break-in there can't reset a PIN.
 */
object ParentPairing {
    private const val PREFIX = "vigil-parent:1:"
    private const val SECRET_BYTES = 15
    private const val CODE_LENGTH = 26       // 24 characters of secret and 2 that catch typing mistakes

    fun newSecret(random: SecureRandom = SecureRandom()): ByteArray = ByteArray(SECRET_BYTES).also { random.nextBytes(it) }

    fun codeFor(secret: ByteArray): String { require(secret.size == SECRET_BYTES); return CodeText.grouped(CodeText.encode(secret) + check(secret)) }
    fun qrFor(secret: ByteArray): String = PREFIX + CodeText.clean(codeFor(secret))

    /** The secret from a scanned QR code or a typed code; null when it isn't a Vigil pairing code or has a typing mistake. */
    fun parse(input: String): ByteArray? {
        val t = input.trim()
        val body = if (t.startsWith(PREFIX, ignoreCase = true)) t.substring(PREFIX.length) else t
        if (body.length > 60 || body.contains(':')) return null
        val code = CodeText.clean(body)
        if (code.length != CODE_LENGTH) return null
        val secret = CodeText.decode(code.take(24))?.takeIf { it.size == SECRET_BYTES } ?: return null
        return secret.takeIf { check(it) == code.takeLast(2) }
    }

    private fun check(secret: ByteArray): String {
        val h = MessageDigest.getInstance("SHA-256").digest("vigil-parent-check".toByteArray() + secret)
        return "" + CodeText.ALPHABET[h[0].toInt() and 31] + CodeText.ALPHABET[h[1].toInt() and 31]
    }

    /** Shown by the parent's phone after scanning and typed on the child's phone: proves the right phone has the secret. */
    fun confirmNumber(secret: ByteArray): String = number(secret, "paired")

    fun newRequest(random: SecureRandom = SecureRandom()): String = "%08d".format(java.util.Locale.ROOT, random.nextInt(100_000_000))
    fun answer(secret: ByteArray, request: String): String = number(secret, "reset-pin|" + request.filter { it in '0'..'9' })

    fun same(typed: String, expected: String): Boolean =
        MessageDigest.isEqual(typed.filter { it in '0'..'9' }.toByteArray(), expected.toByteArray())

    fun spaced(number: String): String = number.chunked(4).joinToString(" ")

    private fun number(secret: ByteArray, purpose: String): String {
        val mac = Mac.getInstance("HmacSHA256").run { init(SecretKeySpec(secret, "HmacSHA256")); doFinal("vigil-parent-v1|$purpose".toByteArray()) }
        val n = java.nio.ByteBuffer.wrap(mac).long and Long.MAX_VALUE
        return "%08d".format(java.util.Locale.ROOT, n % 100_000_000)
    }
}
