package app.vigil.security.vault

import org.junit.Assert.*
import org.junit.Test

class VaultCryptoLimitsTest {
    private val pw = "blue mango".toCharArray()
    private fun file(logN: Int, r: Int, p: Int) = VaultCrypto.seal(ByteArray(32), "{}".toByteArray(), ByteArray(32), logN, r, p)
    private fun why(logN: Int, r: Int, p: Int) = runCatching { VaultCrypto.readHeader(file(logN, r, p)) }.exceptionOrNull()

    @Test fun vigilsOwnFilesOpen() {
        for ((n, r, p) in listOf(Triple(15, 8, 1), Triple(10, 8, 1), Triple(16, 8, 2))) assertNull("$n $r $p", why(n, r, p))
        val salt = VaultCrypto.randomBytes(32); val k = VaultCrypto.deriveKey(pw, salt)
        val blob = VaultCrypto.seal(k, "hello".toByteArray(), salt); val h = VaultCrypto.readHeader(blob)
        assertEquals("hello", String(VaultCrypto.open(VaultCrypto.deriveKey(pw, h.salt, h.logN, h.r, h.p), blob)))
    }
    @Test fun aFileThatAsksForTooMuchIsRefusedBeforeAnyWork() {
        val start = System.nanoTime()
        for ((n, r, p) in listOf(Triple(22, 16, 4), Triple(17, 8, 1), Triple(16, 16, 1), Triple(15, 8, 5), Triple(15, 1, 255), Triple(31, 8, 1), Triple(255, 255, 255), Triple(10, 255, 255)))
            assertTrue("$n $r $p", why(n, r, p) is VaultCrypto.TooHeavy)
        assertTrue(System.nanoTime() - start < 2_000_000_000)
    }
    @Test fun aFileThatAsksForTooLittleIsNotAVault() {
        for ((n, r, p) in listOf(Triple(1, 8, 1), Triple(15, 0, 1), Triple(15, 8, 0), Triple(16, 1, 1))) why(n, r, p).let { assertTrue("$n $r $p", it is IllegalArgumentException && it !is VaultCrypto.TooHeavy) }
    }
}
