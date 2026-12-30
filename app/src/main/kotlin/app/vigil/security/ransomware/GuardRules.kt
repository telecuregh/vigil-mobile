package app.vigil.security.ransomware

import app.vigil.security.honeypot.HoneypotManager
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.withContext

/** A decoy as it is on disk now. [bytes] is its beginning, or null when it can't be read. */
class DecoyCopy(val name: String, val bytes: ByteArray?)

/** What Ransomware Guard decides, without Android, so it can be unit tested. */
object GuardRules {
    const val MIN_FILES = 2
    const val BURST_WINDOW_MS = 10_000L

    /** Which decoy a file name stands for: also "passwords_backup (1).txt" and "passwords_backup.txt.locked". */
    fun baseOf(fileName: String): String? = HoneypotManager.DECOY_NAMES.firstOrNull { fileName.startsWith(it.substringBeforeLast('.')) }

    fun intact(copy: DecoyCopy): Boolean = copy.bytes != null && baseOf(copy.name) != null && HoneypotManager.decoyIntact(copy.name, copy.bytes)

    /**
     * Decoys that hold something other than what Vigil wrote, under their own name or a renamed one (.locked, .enc).
     * A deleted, unreadable or empty file proves nothing (a full phone leaves empty ones), so it is not in the list.
     */
    fun damaged(copies: List<DecoyCopy>): List<String> =
        copies.filter { it.bytes?.isNotEmpty() == true && baseOf(it.name) != null && !intact(it) }.distinctBy { baseOf(it.name) }.map { it.name }

    /** During a self-test: the decoys the test itself scrambled. Files left over from an earlier alert are not part of it. */
    fun testDamage(copies: List<DecoyCopy>, names: Set<String>): List<String> = damaged(copies.filter { it.name in names })

    /** Damaged files that Vigil's own decoys are no longer, such as "bank_logins.csv.locked": only the person can delete those. */
    fun leftovers(copies: List<DecoyCopy>): List<String> = copies.filter { it.bytes?.isNotEmpty() == true && baseOf(it.name) != null && !intact(it) }.map { it.name }

    /** Changes to decoys. [touch] is true once [MIN_FILES] different decoys changed within [BURST_WINDOW_MS]. */
    class Burst {
        private val recent = ArrayDeque<Pair<String, Long>>()
        @Synchronized fun touch(fileName: String, now: Long): Boolean {
            val decoy = baseOf(fileName) ?: return false
            recent.addLast(decoy to now)
            while (recent.isNotEmpty() && now - recent.first().second > BURST_WINDOW_MS) recent.removeFirst()
            return recent.distinctBy { it.first }.size >= MIN_FILES
        }
        @Synchronized fun clear() = recent.clear()
    }

    /** The decoy files, as the self-test needs them. */
    interface Disk {
        fun read(): List<DecoyCopy>
        /** Overwrites a decoy the way another app would, so that the guard's own watcher has to notice it. */
        fun scramble(name: String, bytes: ByteArray)
        /** Puts Vigil's own content back without setting the watcher off. */
        fun restore(name: String, bytes: ByteArray)
    }

    /** [ran] is false when fewer than two decoys were there to test with, and then nothing was changed. */
    data class SelfTest(val ran: Boolean, val alertRaised: Boolean, val restored: Boolean)

    /**
     * Scrambles two decoys with random bytes, waits for the real detection ([awaitAlert], given the names it should
     * report) and always puts the original content back, also when the wait fails or is canceled.
     */
    suspend fun selfTest(disk: Disk, random: (Int) -> ByteArray, awaitAlert: suspend (Set<String>, scramble: () -> Unit) -> Boolean): SelfTest {
        val chosen = disk.read().filter(::intact).distinctBy { baseOf(it.name) }.take(MIN_FILES)
        if (chosen.size < MIN_FILES) return SelfTest(ran = false, alertRaised = false, restored = true)
        val names = chosen.map { it.name }.toSet()
        var raised = false
        try {
            raised = awaitAlert(names) { chosen.forEach { disk.scramble(it.name, random(512)) } }
        } finally {
            withContext(NonCancellable) { chosen.forEach { c -> runCatching { disk.restore(c.name, c.bytes!!) } } }
        }
        val restored = disk.read().filter { it.name in names }.let { now -> now.size == names.size && now.all(::intact) }
        return SelfTest(ran = true, alertRaised = raised, restored = restored)
    }
}
