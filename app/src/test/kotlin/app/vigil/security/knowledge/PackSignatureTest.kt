package app.vigil.security.knowledge

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * The app's real signature check (BouncyCastle) against signatures made by an independent implementation (the JDK's
 * Ed25519). Needs BouncyCastle on the test classpath, which the app's Gradle build provides.
 */
class PackSignatureTest {
    private val key = PackFixtures.newKey()
    private val message = "vigil-knowledge-v1|7|${"ab".repeat(32)}|1234|1765000000000".toByteArray()
    private fun bytes(hex: String) = PackVerifier.hex(hex)!!

    @Test fun acceptsAGenuineSignature() {
        val signature = bytes(PackFixtures.sign(key, String(message)))
        assertTrue(BouncyCastleEd25519.verify(PackFixtures.rawPublic(key), message, signature))
        assertTrue("both implementations agree", PackFixtures.JdkEd25519.verify(PackFixtures.rawPublic(key), message, signature))
    }

    @Test fun refusesAnythingElse() {
        val signature = bytes(PackFixtures.sign(key, String(message)))
        val pub = PackFixtures.rawPublic(key)
        assertFalse("other message", BouncyCastleEd25519.verify(pub, message + 1, signature))
        assertFalse("other key", BouncyCastleEd25519.verify(PackFixtures.rawPublic(PackFixtures.newKey()), message, signature))
        assertFalse("flipped bit", BouncyCastleEd25519.verify(pub, message, signature.copyOf().also { it[5] = (it[5].toInt() xor 1).toByte() }))
        assertFalse("short signature", BouncyCastleEd25519.verify(pub, message, signature.copyOf(63)))
        assertFalse("short key", BouncyCastleEd25519.verify(pub.copyOf(31), message, signature))
        assertFalse("empty", BouncyCastleEd25519.verify(ByteArray(0), message, ByteArray(0)))
        assertFalse("all zero", BouncyCastleEd25519.verify(ByteArray(32), message, ByteArray(64)))
    }

    @Test fun theVerifierWorksEndToEndWithTheAppsCheck() {
        val verifier = PackVerifier(PackFixtures.publicHex(key), 121, BouncyCastleEd25519)
        val pack = PackFixtures.pack(3)
        val data = PackFixtures.bytes(pack)
        val manifest = PackFixtures.manifest(key, pack, data)
        assertTrue(verifier.checkPack(manifest, data, 0) is PackCheck.Accepted)
        val forged = PackFixtures.manifest(PackFixtures.newKey(), pack, data)
        assertEquals(Refusal.BAD_SIGNATURE, (verifier.checkPack(forged, data, 0) as PackCheck.Refused).reason)
    }
}
