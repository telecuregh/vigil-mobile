package app.vigil.security.threatintel

import app.vigil.security.knowledge.PackIndicator

/**
 * In-memory stand-in for the encrypted files, with write counts and switchable failures. It enforces the rule the real
 * files have (core/PrivateRecords): a file may only be written after it was read, or after it was deleted and so is
 * known to be gone. A store that writes blind would overwrite records it never loaded, and fails these tests.
 */
internal class MemBlobs : IntelBlobs {
    val data = HashMap<String, String>()
    val writes = HashMap<String, Int>()
    var failReads = HashSet<String>()
    var failWrites = HashSet<String>()
    private val known = HashSet<String>()
    override fun read(name: String): String? {
        if (name in failReads) { known.remove(name); error("unreadable") }
        known.add(name)
        return data[name]
    }
    override fun write(name: String, text: String) {
        check(name in known) { "$name was written before it was read" }
        if (name in failWrites) error("disk full")
        data[name] = text; writes[name] = (writes[name] ?: 0) + 1
    }
    override fun delete(name: String) { data.remove(name); failReads.remove(name); known.add(name) }
    /** A new process: nothing has been read yet. */
    fun restart() = known.clear()
}

/** Stand-in for the phone at start: the strike counter and the old plaintext file. */
internal class TestHost(var legacy: String? = null, var strikeCount: Int = 0) : IntelHost {
    var legacyDeleted = false
    override fun strikes(): Int = strikeCount
    override fun setStrikes(n: Int) { strikeCount = n }
    override fun readLegacy(): String? = legacy
    override fun deleteLegacy() { legacy = null; legacyDeleted = true }
}

/** A clock the test moves by hand. */
internal class TestClock(var now: Long = 1_800_000_000_000L) : () -> Long {
    override fun invoke(): Long = now
    fun advance(ms: Long) { now += ms }
}

internal const val HOUR = 3_600_000L
internal const val DAY = 24 * HOUR

internal fun ind(type: String, value: String, conf: Int, vararg sources: String, exp: Long = 0, why: String = "") =
    PackIndicator(type, value, conf, sources.toList(), exp, why)

internal val SHA_A = "a".repeat(64)
internal val SHA_B = "b".repeat(64)
