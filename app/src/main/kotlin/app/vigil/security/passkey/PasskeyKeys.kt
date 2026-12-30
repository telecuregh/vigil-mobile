package app.vigil.security.passkey

import java.math.BigInteger
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.Signature
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.security.spec.PKCS8EncodedKeySpec

/**
 * P-256 keys for ES256 passkeys, made and used with the platform's own crypto provider.
 *
 * The private key is not kept in the Android Keystore on purpose: a Keystore key can never leave the phone, so a
 * passkey held there would be lost with the phone and could not travel in the person's encrypted backup or sync.
 * Instead the key is exported as PKCS#8 and stored only inside the vault, which encrypts it like every other item.
 */
object PasskeyKeys {
    /** A fresh key pair. Wipe [privatePkcs8] with [wipe] as soon as it has been stored. */
    class Generated(val privatePkcs8: ByteArray, val x: ByteArray, val y: ByteArray, val spki: ByteArray) {
        fun wipe() = privatePkcs8.fill(0)
    }

    /** The public half in the three forms a registration needs: the two curve coordinates and SubjectPublicKeyInfo. */
    class PublicParts(val x: ByteArray, val y: ByteArray, val spki: ByteArray)

    fun generate(): Generated {
        val generator = KeyPairGenerator.getInstance("EC")
        generator.initialize(ECGenParameterSpec("secp256r1"))
        val pair = generator.generateKeyPair()
        val pub = publicParts(pair.public as ECPublicKey)
        val pkcs8 = pair.private.encoded ?: throw PasskeyException(PasskeyError.UNKNOWN, "This phone could not export the new passkey's key.")
        return Generated(pkcs8, pub.x, pub.y, pub.spki)
    }

    fun publicParts(key: ECPublicKey): PublicParts =
        PublicParts(coordinate(key.w.affineX), coordinate(key.w.affineY), key.encoded)

    /**
     * Signs [data] with SHA-256 and ECDSA. The result is the ASN.1 DER "Ecdsa-Sig-Value" that WebAuthn requires for
     * ES256 assertion signatures (Level 3, section 6.5.5); it is not the fixed-length r||s form used by COSE and JWT.
     */
    fun sign(privatePkcs8: ByteArray, data: ByteArray): ByteArray {
        val key = KeyFactory.getInstance("EC").generatePrivate(PKCS8EncodedKeySpec(privatePkcs8))
        val der = Signature.getInstance("SHA256withECDSA").run { initSign(key); update(data); sign() }
        // The provider is expected to return strict DER already. Refusing anything else keeps a provider quirk from
        // ever reaching a site as a signature it will reject.
        if (EcdsaDer.toRaw(der) == null) throw PasskeyException(PasskeyError.UNKNOWN, "This phone produced a signature in an unexpected form.")
        return der
    }

    /** A curve coordinate as exactly 32 unsigned big-endian bytes (BigInteger adds or drops leading zero bytes). */
    private fun coordinate(v: BigInteger): ByteArray {
        val raw = v.toByteArray()
        val out = ByteArray(32)
        val copy = minOf(raw.size, 32)
        System.arraycopy(raw, raw.size - copy, out, 32 - copy, copy)
        return out
    }
}

/** Reading of ECDSA signatures in ASN.1 DER: SEQUENCE { INTEGER r, INTEGER s } (RFC 3279 section 2.2.3). */
object EcdsaDer {
    /**
     * r||s as two [size]-byte values when [der] is a strictly encoded Ecdsa-Sig-Value, otherwise null. Strict means
     * minimal lengths, positive minimal integers and no bytes after the sequence.
     */
    fun toRaw(der: ByteArray, size: Int = 32): ByteArray? {
        if (der.size < 8 || der[0] != 0x30.toByte()) return null
        var pos = 1
        var seqLen = der[pos++].toInt() and 0xFF
        if (seqLen == 0x81) { seqLen = der[pos++].toInt() and 0xFF; if (seqLen < 0x80) return null } else if (seqLen >= 0x80) return null
        if (pos + seqLen != der.size) return null
        val out = ByteArray(size * 2)
        for (part in 0..1) {
            if (pos + 2 > der.size || der[pos] != 0x02.toByte()) return null
            val len = der[pos + 1].toInt() and 0xFF
            pos += 2
            if (len == 0 || len >= 0x80 || pos + len > der.size) return null
            if (der[pos].toInt() and 0x80 != 0) return null                                          // negative
            if (len > 1 && der[pos] == 0.toByte() && der[pos + 1].toInt() and 0x80 == 0) return null  // padded
            val start = if (der[pos] == 0.toByte() && len > 1) pos + 1 else pos
            val n = pos + len - start
            if (n > size) return null
            if (n == 1 && der[start] == 0.toByte()) return null                                      // zero is not a valid r or s
            System.arraycopy(der, start, out, part * size + (size - n), n)
            pos += len
        }
        return if (pos == der.size) out else null
    }
}
