package app.vigil.security.passkey

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.security.KeyFactory
import java.security.Signature
import java.security.interfaces.ECPublicKey
import java.security.spec.X509EncodedKeySpec

/** Key handling and signature form, checked against values printed by OpenSSL and against the JDK's own verifier. */
class PasskeyKeysTest {
    private val message = FixedKey.MESSAGE.toByteArray()
    private val fixedPublic = KeyFactory.getInstance("EC").generatePublic(X509EncodedKeySpec(TestBytes.unhex(FixedKey.SPKI_HEX))) as ECPublicKey

    private fun verifiesDer(publicKey: java.security.PublicKey, data: ByteArray, der: ByteArray): Boolean =
        Signature.getInstance("SHA256withECDSA").run { initVerify(publicKey); update(data); verify(der) }

    /** The fixed-length r||s form, verified by a different JDK algorithm than the one that produced the signature. */
    private fun verifiesRaw(publicKey: java.security.PublicKey, data: ByteArray, raw: ByteArray): Boolean =
        Signature.getInstance("SHA256withECDSAinP1363Format").run { initVerify(publicKey); update(data); verify(raw) }

    @Test fun publicPartsMatchWhatOpenSslPrintedForTheSameKey() {
        val parts = PasskeyKeys.publicParts(fixedPublic)
        assertEquals(FixedKey.X_HEX, TestBytes.hex(parts.x))
        assertEquals(FixedKey.Y_HEX, TestBytes.hex(parts.y))
        assertEquals(FixedKey.SPKI_HEX, TestBytes.hex(parts.spki))
    }

    @Test fun aSignatureMadeWithTheFixedKeyVerifiesUnderItsPublicKey() {
        val pkcs8 = Base64Url.decode(FixedKey.PKCS8_B64URL)!!
        val der = PasskeyKeys.sign(pkcs8, message)
        assertTrue(verifiesDer(fixedPublic, message, der))
        assertFalse(verifiesDer(fixedPublic, "another message".toByteArray(), der))
        // Also under a key rebuilt from the bare coordinates, as a server does from the COSE key.
        assertTrue(verifiesDer(FixedKey.publicKeyFromCoordinates(TestBytes.unhex(FixedKey.X_HEX), TestBytes.unhex(FixedKey.Y_HEX)), message, der))
    }

    @Test fun assertionSignaturesAreAsn1DerNotRawRS() {
        val der = PasskeyKeys.sign(Base64Url.decode(FixedKey.PKCS8_B64URL)!!, message)
        assertEquals(0x30, der[0].toInt())
        assertTrue("an Ecdsa-Sig-Value for P-256 is 8 to 72 bytes", der.size in 8..72)
        assertEquals(der.size - 2, der[1].toInt())
        val raw = EcdsaDer.toRaw(der)
        assertNotNull(raw)
        assertEquals(64, raw!!.size)
        assertTrue(verifiesRaw(fixedPublic, message, raw))
    }

    @Test fun manySignaturesAllComeOutStrictDer() {
        // r and s are sometimes 31 bytes or need a leading zero; a few hundred signatures cover those shapes.
        val pkcs8 = Base64Url.decode(FixedKey.PKCS8_B64URL)!!
        val lengths = HashSet<Int>()
        repeat(300) { i ->
            val data = "message $i".toByteArray()
            val der = PasskeyKeys.sign(pkcs8, data)
            lengths += der.size
            assertTrue(verifiesRaw(fixedPublic, data, EcdsaDer.toRaw(der)!!))
        }
        assertTrue("expected signatures of more than one length, got $lengths", lengths.size > 1)
    }

    @Test fun readsTheSignatureOpenSslMadeWithTheSameKey() {
        val der = TestBytes.unhex(FixedKey.OPENSSL_SIGNATURE_HEX)
        assertTrue(verifiesDer(fixedPublic, message, der))
        val raw = EcdsaDer.toRaw(der)!!
        assertEquals("bd639f84cb10c4b9dcbab0089c8d91355473883977b3399e60d2b01e56e3a67c" + "467051ff99af475128f71abb51ddeb141422643ce4a4e07719ba2a4d5669c7b1", TestBytes.hex(raw))
        assertTrue(verifiesRaw(fixedPublic, message, raw))
    }

    @Test fun readsTheExampleSignatureFromSection655() {
        // 33-byte r with a leading zero, 30-byte s: both are left-padded or trimmed to 32 bytes.
        val der = TestBytes.unhex(
            "3043" +
                "0221" + "008990 9504e14f1e29dba8158fa7c387e888ffbe07d824bb2143205506ab159c3e" +
                "021e" + "56554fb5819b12845e85be2f78371cf3cb95e387f451cb362b9478d183d2")
        val raw = EcdsaDer.toRaw(der)!!
        assertEquals("89909504e14f1e29dba8158fa7c387e888ffbe07d824bb2143205506ab159c3e", TestBytes.hex(raw.copyOfRange(0, 32)))
        assertEquals("000056554fb5819b12845e85be2f78371cf3cb95e387f451cb362b9478d183d2", TestBytes.hex(raw.copyOfRange(32, 64)))
    }

    @Test fun anythingThatIsNotStrictDerIsRefused() {
        val good = TestBytes.unhex(FixedKey.OPENSSL_SIGNATURE_HEX)
        assertNotNull(EcdsaDer.toRaw(good))
        assertNull("raw r||s is not DER", EcdsaDer.toRaw(ByteArray(64) { 0x11 }))
        assertNull("trailing byte", EcdsaDer.toRaw(good + 0.toByte()))
        assertNull("truncated", EcdsaDer.toRaw(good.copyOfRange(0, good.size - 1)))
        assertNull("wrong outer tag", EcdsaDer.toRaw(good.copyOf().also { it[0] = 0x31 }))
        assertNull("wrong sequence length", EcdsaDer.toRaw(good.copyOf().also { it[1] = (it[1] + 1).toByte() }))
        assertNull("wrong integer tag", EcdsaDer.toRaw(good.copyOf().also { it[2] = 0x04 }))
        assertNull("empty", EcdsaDer.toRaw(ByteArray(0)))
        // 30 06 02 01 01 02 01 01 is too short to be an ES256 signature's usual shape but is valid DER: r = s = 1.
        assertEquals("00".repeat(31) + "01" + "00".repeat(31) + "01", TestBytes.hex(EcdsaDer.toRaw(TestBytes.unhex("3006020101020101"))!!))
        assertNull("zero r", EcdsaDer.toRaw(TestBytes.unhex("3006020100020101")))
        assertNull("negative r", EcdsaDer.toRaw(TestBytes.unhex("3006020180020101")))
        assertNull("needlessly padded r", EcdsaDer.toRaw(TestBytes.unhex("300702020001020101")))
        assertNull("long-form length where short form fits", EcdsaDer.toRaw(TestBytes.unhex("308106020101020101")))
        assertNull("r longer than the curve", EcdsaDer.toRaw(TestBytes.unhex("3027" + "0222" + "0100" + "11".repeat(32) + "020101")))
    }

    @Test fun generatedKeysAreP256AndRoundTripThroughPkcs8() {
        val a = PasskeyKeys.generate()
        val b = PasskeyKeys.generate()
        assertEquals(32, a.x.size); assertEquals(32, a.y.size)
        assertFalse("two keys must differ", a.x.contentEquals(b.x))
        // The SubjectPublicKeyInfo and the bare coordinates describe the same point.
        val fromSpki = KeyFactory.getInstance("EC").generatePublic(X509EncodedKeySpec(a.spki)) as ECPublicKey
        assertArrayEquals(a.x, PasskeyKeys.publicParts(fromSpki).x)
        assertArrayEquals(a.y, PasskeyKeys.publicParts(fromSpki).y)
        // The stored form (PKCS#8 as base64url text) signs after a round trip, and the public half verifies it.
        val stored = Base64Url.encode(a.privatePkcs8)
        val der = PasskeyKeys.sign(Base64Url.decode(stored)!!, message)
        assertTrue(verifiesDer(FixedKey.publicKeyFromCoordinates(a.x, a.y), message, der))
        assertFalse(verifiesDer(FixedKey.publicKeyFromCoordinates(b.x, b.y), message, der))
    }

    @Test fun wipeClearsThePrivateKeyBytes() {
        val keys = PasskeyKeys.generate()
        assertTrue(keys.privatePkcs8.any { it != 0.toByte() })
        keys.wipe()
        assertTrue(keys.privatePkcs8.all { it == 0.toByte() })
    }
}
