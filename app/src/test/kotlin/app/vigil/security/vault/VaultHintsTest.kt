package app.vigil.security.vault

import app.vigil.security.vault.VaultHints.Look
import org.junit.After
import org.junit.Assert.*
import org.junit.Before
import org.junit.Test
import java.io.File
import javax.crypto.AEADBadTagException

/** A file that can't be opened just now must not be taken for one that is not there: its marks would be written over. */
class VaultHintsTest {
    private lateinit var dir: File; private lateinit var f: File
    @Before fun start() { dir = kotlin.io.path.createTempDirectory().toFile(); f = File(dir, "part") }
    @After fun end() { dir.deleteRecursively() }

    @Test fun found() { f.writeBytes(ByteArray(40) { 1 }); val l = VaultHints.look(f) { byteArrayOf(7) }; assertArrayEquals(byteArrayOf(7), (l as Look.Found).bytes); assertFalse(l.mayStartNew) }
    @Test fun missing() { val l = VaultHints.look(f) { error("not asked") }; assertEquals(Look.Missing, l); assertTrue(l.mayStartNew) }
    @Test fun lostForGood() {
        f.writeBytes(ByteArray(40)); assertEquals(Look.Lost, VaultHints.look(f) { throw AEADBadTagException() }); assertEquals("wrapped by Android", Look.Lost, VaultHints.look(f) { throw java.security.ProviderException(AEADBadTagException()) })
        f.writeBytes(ByteArray(5)); assertEquals("cut short", Look.Lost, VaultHints.look(f) { error("not asked") }); assertTrue(Look.Lost.mayStartNew)
    }
    @Test fun anErrorThatMayPassKeepsTheFile() {
        f.writeBytes(ByteArray(40) { 3 })
        for (e in listOf(java.security.KeyStoreException("busy"), java.security.ProviderException("Keystore operation failed"), java.security.InvalidKeyException("not now"), java.security.UnrecoverableKeyException())) { val l = VaultHints.look(f) { throw e }; assertEquals(Look.NotNow, l); assertFalse(l.mayStartNew) }
        assertArrayEquals(ByteArray(40) { 3 }, f.readBytes())
    }
    @Test fun aFailedWriteLeavesTheOldFile() {
        f.writeBytes(byteArrayOf(1)); val tmp = File(dir, "part.tmp"); assertTrue(VaultHints.replace(f, tmp, byteArrayOf(2))); assertArrayEquals(byteArrayOf(2), f.readBytes()); assertFalse(tmp.exists())
        assertFalse(VaultHints.replace(f, File(dir, "no/such/folder"), byteArrayOf(3))); assertArrayEquals(byteArrayOf(2), f.readBytes())
    }
}
