package app.vigil.security.honeypot

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.security.SecureRandom

/** The ransomware alarm needs proof: a decoy saved again with its content intact is not encryption. */
class DecoyCheckTest {
    @Test fun whatVigilWritesIsIntact() {
        for (n in HoneypotManager.DECOY_NAMES) assertTrue(n, HoneypotManager.decoyIntact(n, HoneypotManager.decoyFileContent(n).toByteArray()))
    }

    @Test fun encryptedOrScrambledContentIsNot() {
        val rnd = ByteArray(240).also { SecureRandom().nextBytes(it) }
        val b64 = java.util.Base64.getEncoder().encode(rnd)        // ransomware that writes text-safe ciphertext
        for (n in HoneypotManager.DECOY_NAMES) {
            assertFalse(HoneypotManager.decoyIntact(n, rnd))
            assertFalse(HoneypotManager.decoyIntact(n, b64))
            assertFalse(HoneypotManager.decoyIntact(n, ByteArray(0)))
        }
    }
}
