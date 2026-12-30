package app.vigil.security.passkey

import java.io.ByteArrayOutputStream
import java.math.BigInteger
import java.security.AlgorithmParameters
import java.security.KeyFactory
import java.security.PublicKey
import java.security.spec.ECGenParameterSpec
import java.security.spec.ECParameterSpec
import java.security.spec.ECPoint
import java.security.spec.ECPublicKeySpec

/** Helpers shared by the passkey tests. Everything here is written independently of the code under test. */
internal object TestBytes {
    fun hex(bytes: ByteArray): String = bytes.joinToString("") { "%02x".format(it.toInt() and 0xFF) }
    fun unhex(text: String): ByteArray {
        val clean = text.filter { !it.isWhitespace() }
        return ByteArray(clean.length / 2) { clean.substring(it * 2, it * 2 + 2).toInt(16).toByte() }
    }
}

/**
 * A throwaway P-256 key made with OpenSSL 3.0.13 for these tests only (openssl ecparam -name prime256v1 -genkey, then
 * openssl pkcs8 -topk8 -nocrypt). It protects nothing. The public values and the signature below were printed by
 * OpenSSL, so the tests compare Vigil's output against a second implementation.
 */
internal object FixedKey {
    const val PKCS8_B64URL =
        "MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgMRbvmxMerYQoKOxVnbUdD4tfRRcWpNweHA5blZz11sChRANCAAQv0EykkoxTC43WhDchya96r1mT3MhvIKrYhzZ-yGHARM0z7ZoFf8UjumtI2lm_vjERbP6TzCMTuMn-EHAZHYQG"
    const val X_HEX = "2fd04ca4928c530b8dd6843721c9af7aaf5993dcc86f20aad887367ec861c044"
    const val Y_HEX = "cd33ed9a057fc523ba6b48da59bfbe31116cfe93cc2313b8c9fe1070191d8406"
    const val SPKI_HEX =
        "3059301306072a8648ce3d020106082a8648ce3d030107034200042fd04ca4928c530b8dd6843721c9af7aaf5993dcc86f20aad887367ec861c044cd33ed9a057fc523ba6b48da59bfbe31116cfe93cc2313b8c9fe1070191d8406"
    const val MESSAGE = "vigil passkey known answer"
    /** openssl dgst -sha256 -sign over [MESSAGE]; "Verified OK" with the public key above. */
    const val OPENSSL_SIGNATURE_HEX =
        "3045022100bd639f84cb10c4b9dcbab0089c8d91355473883977b3399e60d2b01e56e3a67c0220467051ff99af475128f71abb51ddeb141422643ce4a4e07719ba2a4d5669c7b1"

    /** A public key built from the two coordinates alone, the way a site's server builds it from the COSE key. */
    fun publicKeyFromCoordinates(x: ByteArray, y: ByteArray): PublicKey {
        val params = AlgorithmParameters.getInstance("EC").apply { init(ECGenParameterSpec("secp256r1")) }.getParameterSpec(ECParameterSpec::class.java)
        return KeyFactory.getInstance("EC").generatePublic(ECPublicKeySpec(ECPoint(BigInteger(1, x), BigInteger(1, y)), params))
    }
}

/** A tiny CBOR reader for checking what the encoder wrote. Maps keep the order they were written in. */
internal object TestCbor {
    class Item(val value: Any?, val end: Int)

    fun decode(bytes: ByteArray, start: Int = 0): Item {
        val first = bytes[start].toInt() and 0xFF
        val major = first ushr 5
        val info = first and 0x1F
        var pos = start + 1
        val arg: Long = when {
            info < 24 -> info.toLong()
            info == 24 -> (bytes[pos].toLong() and 0xFF).also { pos += 1 }
            info == 25 -> (0 until 2).fold(0L) { acc, i -> (acc shl 8) or (bytes[pos + i].toLong() and 0xFF) }.also { pos += 2 }
            info == 26 -> (0 until 4).fold(0L) { acc, i -> (acc shl 8) or (bytes[pos + i].toLong() and 0xFF) }.also { pos += 4 }
            info == 27 -> (0 until 8).fold(0L) { acc, i -> (acc shl 8) or (bytes[pos + i].toLong() and 0xFF) }.also { pos += 8 }
            else -> error("unsupported additional info $info")
        }
        return when (major) {
            0 -> Item(arg, pos)
            1 -> Item(-1 - arg, pos)
            2 -> Item(bytes.copyOfRange(pos, pos + arg.toInt()), pos + arg.toInt())
            3 -> Item(String(bytes, pos, arg.toInt(), Charsets.UTF_8), pos + arg.toInt())
            4 -> { val list = ArrayList<Any?>(); repeat(arg.toInt()) { val item = decode(bytes, pos); list += item.value; pos = item.end }; Item(list, pos) }
            5 -> {
                val map = LinkedHashMap<Any?, Any?>()
                repeat(arg.toInt()) { val k = decode(bytes, pos); val v = decode(bytes, k.end); map[k.value] = v.value; pos = v.end }
                Item(map, pos)
            }
            7 -> when (info) { 20 -> Item(false, pos); 21 -> Item(true, pos); else -> error("unsupported simple value") }
            else -> error("unsupported major type $major")
        }
    }
}

/** The "limited verification algorithm" of WebAuthn Level 3 section 5.8.1.2, as a server without a JSON parser would run it. */
internal object LimitedVerification {
    fun verify(clientDataJson: ByteArray, type: String, challenge: ByteArray, origin: String): Boolean {
        val expected = ByteArrayOutputStream()
        expected.write(TestBytes.unhex("7b2274797065223a"))
        expected.write(quoted(type))
        expected.write(TestBytes.unhex("2c226368616c6c656e6765223a"))
        expected.write(quoted(java.util.Base64.getUrlEncoder().withoutPadding().encodeToString(challenge)))
        expected.write(TestBytes.unhex("2c226f726967696e223a"))
        expected.write(quoted(origin))
        expected.write(TestBytes.unhex("2c2263726f73734f726967696e223a"))
        expected.write(TestBytes.unhex("66616c7365"))
        val prefix = expected.toByteArray()
        if (clientDataJson.size < prefix.size + 1) return false
        if (!clientDataJson.copyOfRange(0, prefix.size).contentEquals(prefix)) return false
        val next = clientDataJson[prefix.size].toInt()
        return next == 0x7d || next == 0x2c
    }

    /** Only for inputs that need no escaping, which is what the algorithm assumes. */
    private fun quoted(text: String): ByteArray = ("\"" + text + "\"").toByteArray(Charsets.UTF_8)
}
