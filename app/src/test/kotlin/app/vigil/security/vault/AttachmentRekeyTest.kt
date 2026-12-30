package app.vigil.security.vault

import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import java.io.File
import java.nio.file.Files

/** Attachments must open after the master password changes, whatever they are called. Uses the vault's real encryption. */
class AttachmentRekeyTest {
    private lateinit var root: File
    private val att get() = File(root, "att")
    private val stage get() = File(root, "att-rekey")
    private val old = VaultCrypto.randomBytes(32)
    private val new = VaultCrypto.randomBytes(32)
    private val openOld: (ByteArray) -> ByteArray = { VaultCrypto.openBlob(old, it) }
    private val sealNew: (ByteArray) -> ByteArray = { VaultCrypto.sealBlob(new, it) }

    @Before fun setUp() { root = Files.createTempDirectory("vault").toFile(); att.mkdirs() }
    @After fun tearDown() { root.deleteRecursively() }

    private fun add(name: String, text: String, key: ByteArray = old) = File(att, name).writeBytes(VaultCrypto.sealBlob(key, text.toByteArray()))
    private fun opens(name: String, text: String, key: ByteArray) = assertArrayEquals(name, text.toByteArray(), VaultCrypto.openBlob(key, File(att, name).readBytes()))

    @Test fun `every attachment opens with the new key, also one named new`() {
        add("1_passport.pdf", "scan"); add("2_notes.new", "my notes"); add("2_notes", "other notes")
        val staged = AttachmentRekey.stage(att, stage, att.list().orEmpty().toSet(), emptySet(), openOld, sealNew)
        opens("2_notes.new", "my notes", old)          // nothing has changed until the vault file is written
        AttachmentRekey.promote(staged, stage)
        opens("1_passport.pdf", "scan", new); opens("2_notes.new", "my notes", new); opens("2_notes", "other notes", new)
        assertFalse(stage.exists())
    }

    @Test fun `a file already lost to the old fault does not block the change, any other unreadable file does`() {
        add("1_a.txt", "a"); add("2_lost.new", "x", key = VaultCrypto.randomBytes(32))
        AttachmentRekey.promote(AttachmentRekey.stage(att, stage, setOf("1_a.txt"), emptySet(), openOld, sealNew), stage)
        opens("1_a.txt", "a", new); assertTrue(File(att, "2_lost.new").exists())

        add("3_b.txt", "b", key = VaultCrypto.randomBytes(32))
        assertTrue(runCatching { AttachmentRekey.stage(att, stage, setOf("1_a.txt", "3_b.txt"), emptySet(), { VaultCrypto.openBlob(new, it) }, sealNew) }.exceptionOrNull() is AttachmentRekey.Unreadable)
        opens("1_a.txt", "a", new)
    }

    @Test fun `closed after the vault file was written, the next unlock finishes the change`() {
        add("1_a.txt", "a"); add("2_b.new", "b")
        val staged = AttachmentRekey.stage(att, stage, att.list().orEmpty().toSet(), emptySet(), openOld, sealNew)
        staged.first().let { it.copy.renameTo(it.original) }
        AttachmentRekey.recover(att, stage) { VaultCrypto.openBlob(new, it) }
        opens("1_a.txt", "a", new); opens("2_b.new", "b", new); assertFalse(stage.exists())
    }

    @Test fun `closed before the vault file was written, the old files stay`() {
        add("1_a.txt", "a")
        AttachmentRekey.stage(att, stage, att.list().orEmpty().toSet(), emptySet(), openOld, sealNew)
        AttachmentRekey.recover(att, stage, openOld)
        opens("1_a.txt", "a", old); assertFalse(stage.exists())
    }

    @Test fun `half a file nobody owns does not block a new master password`() {
        add("1_a.txt", "a")
        File(att, "2_scan.pdf").writeBytes(VaultCrypto.sealBlob(old, ByteArray(500)).copyOf(200))   // the disk was full
        File(att, "3_tiny").writeBytes(ByteArray(3))
        AttachmentRekey.promote(AttachmentRekey.stage(att, stage, setOf("1_a.txt"), emptySet(), openOld, sealNew), stage)
        opens("1_a.txt", "a", new)
    }

    @Test fun `a damaged file an item names is told by name, and the person may go on without it`() {
        add("1_a.txt", "a"); File(att, "2_scan.pdf").writeBytes(ByteArray(200))
        val named = setOf("1_a.txt", "2_scan.pdf")
        val e = runCatching { AttachmentRekey.stage(att, stage, named, emptySet(), openOld, sealNew) }.exceptionOrNull() as AttachmentRekey.Unreadable
        assertTrue(e.ids == setOf("2_scan.pdf")); assertFalse(stage.exists()); opens("1_a.txt", "a", old)
        AttachmentRekey.promote(AttachmentRekey.stage(att, stage, named, e.ids, openOld, sealNew), stage)
        opens("1_a.txt", "a", new)
    }
}
