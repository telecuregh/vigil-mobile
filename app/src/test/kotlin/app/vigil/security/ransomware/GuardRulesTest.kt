package app.vigil.security.ransomware

import app.vigil.security.honeypot.HoneypotManager
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.security.SecureRandom

class GuardRulesTest {
    private fun noise(n: Int) = ByteArray(n).also { SecureRandom().nextBytes(it) }
    private fun good(name: String) = HoneypotManager.decoyFileContent(name).toByteArray()

    /** Files in memory, with a watcher that decides exactly as the guard does. */
    private class FakeDisk : GuardRules.Disk {
        val files = LinkedHashMap<String, ByteArray>()
        var restores = 0
        override fun read() = files.map { DecoyCopy(it.key, it.value) }
        override fun scramble(name: String, bytes: ByteArray) { files[name] = bytes }
        override fun restore(name: String, bytes: ByteArray) { files[name] = bytes; restores++ }
    }
    private fun disk(vararg names: String) = FakeDisk().apply { names.forEach { files[it] = good(it) } }
    private val all = HoneypotManager.DECOY_NAMES.toTypedArray()

    @Test fun `a file saved again or added to is not damage, and a missing one proves nothing`() {
        val copies = listOf(DecoyCopy("passwords_backup.txt", good("passwords_backup.txt") + "\n".toByteArray()),
            DecoyCopy("bank_logins.csv", good("bank_logins.csv")), DecoyCopy("passport_scan_notes.txt", null))
        assertTrue(GuardRules.damaged(copies).isEmpty())
    }

    @Test fun `scrambled and renamed files are damage, and other files in the folder are not ours`() {
        val copies = listOf(DecoyCopy("bank_logins.csv", noise(200)), DecoyCopy("passwords_backup (1).txt.locked", noise(200)), DecoyCopy("holiday.jpg", noise(200)))
        assertEquals(listOf("bank_logins.csv", "passwords_backup (1).txt.locked"), GuardRules.damaged(copies))
        assertTrue(GuardRules.intact(DecoyCopy("passwords_backup (1).txt", good("passwords_backup.txt"))))
    }

    @Test fun `one decoy scrambled twice counts once`() {
        assertEquals(1, GuardRules.damaged(listOf(DecoyCopy("bank_logins.csv", noise(99)), DecoyCopy("bank_logins.csv.enc", noise(99)))).size)
    }

    @Test fun `only two different decoys within ten seconds are a burst`() {
        val b = GuardRules.Burst()
        assertFalse(b.touch("bank_logins.csv", 0)); assertFalse(b.touch("bank_logins.csv.locked", 100)); assertFalse(b.touch("holiday.jpg", 200))
        assertFalse(b.touch("passwords_backup.txt", 10_500))
        assertTrue(b.touch("passport_scan_notes.txt", 11_000))
    }

    @Test fun `the self-test makes real damage, gets its alert and puts everything back`() = runBlocking {
        val d = disk(*all); val before = d.files.mapValues { it.value.copyOf() }
        val r = GuardRules.selfTest(d, ::noise) { names, scramble ->
            scramble()
            GuardRules.damaged(d.read()).let { it.size >= GuardRules.MIN_FILES && names.containsAll(it) }
        }
        assertEquals(GuardRules.SelfTest(ran = true, alertRaised = true, restored = true), r)
        assertEquals(before.keys, d.files.keys)
        before.forEach { (n, b) -> assertTrue(n, b.contentEquals(d.files[n])) }
    }

    @Test fun `no alert is reported as a failure, and the files still come back`() = runBlocking {
        val d = disk(*all)
        assertEquals(GuardRules.SelfTest(ran = true, alertRaised = false, restored = true), GuardRules.selfTest(d, ::noise) { _, s -> s(); false })
        assertTrue(d.read().all(GuardRules::intact))
    }

    @Test fun `leaving the screen halfway still puts the files back`() {
        val d = disk(*all)
        runCatching { runBlocking { GuardRules.selfTest(d, ::noise) { _, s -> s(); throw CancellationException("left") } } }
        assertEquals(2, d.restores); assertTrue(d.read().all(GuardRules::intact))
    }

    @Test fun `with fewer than two good decoys nothing is touched`() = runBlocking {
        val d = disk("bank_logins.csv")
        assertFalse(GuardRules.selfTest(d, ::noise) { _, s -> s(); true }.ran)
        assertTrue(d.read().all(GuardRules::intact))
    }

    @Test fun `empty files left by a full phone are not damage`() {
        val copies = all.map { DecoyCopy(it, ByteArray(0)) }
        assertTrue(GuardRules.damaged(copies).isEmpty()); assertTrue(GuardRules.leftovers(copies).isEmpty())
    }

    @Test fun `files left from an earlier alert do not spoil the self-test`() = runBlocking {
        val d = disk(*all); d.files["bank_logins.csv.locked"] = noise(99); d.files["passport_scan_notes.txt.locked"] = noise(99)
        val r = GuardRules.selfTest(d, ::noise) { names, s -> s(); GuardRules.testDamage(d.read(), names).size >= GuardRules.MIN_FILES }
        assertEquals(GuardRules.SelfTest(ran = true, alertRaised = true, restored = true), r)
        assertEquals(listOf("bank_logins.csv.locked", "passport_scan_notes.txt.locked"), GuardRules.leftovers(d.read()))
    }
}
