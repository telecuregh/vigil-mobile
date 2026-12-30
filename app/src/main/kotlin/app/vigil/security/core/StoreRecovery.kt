package app.vigil.security.core

import java.io.File

/**
 * What to do when a sealed store cannot be opened at start. The same rule threat intelligence follows (IntelCore.start),
 * shared here so the attack-story store and the trusted-payee store recover the same way:
 *
 *  - One failed read may be a passing fault (the Keystore was busy, the phone was short of memory), so nothing is
 *    thrown away for it. The feature works from memory for that run and the screen says it cannot save.
 *  - A store that cannot be read on two starts in a row will never open. It is set aside as "<name>.bad" and a fresh
 *    store begins, so saving works again. The caller writes one plain entry in the activity log.
 *
 * Plain Kotlin (only java.io.File), so the rule is unit-tested. The counter lives wherever the caller keeps small
 * values; on the phone that is [StoreStrikes].
 */
object StoreRecovery {
    /** How many failed starts in a row a store has had. */
    interface Strikes {
        fun get(): Int
        fun set(n: Int)
    }

    enum class Step {
        /** The store opened: any earlier strike is forgotten. */
        OPENED,
        /** First failure in a row: keep the file, work from memory for this run. */
        KEEP_AND_WAIT,
        /** Second failure in a row: the file was set aside and the way is clear for a fresh store. */
        START_FRESH,
    }

    const val BAD_SUFFIX = ".bad"
    private const val STRIKES_BEFORE_FRESH = 2

    /**
     * Call once per start with whether the store opened. On the second failure in a row the unreadable [file] is moved
     * to "<name>.bad" (replacing an older one, so at most one is ever kept). If it can be neither moved nor deleted,
     * nothing changes and the answer stays [Step.KEEP_AND_WAIT]; the next start tries again.
     */
    fun afterOpen(opened: Boolean, file: File, strikes: Strikes): Step {
        if (opened) {
            if (safeGet(strikes) != 0) safeSet(strikes, 0)
            return Step.OPENED
        }
        val n = safeGet(strikes) + 1
        if (n < STRIKES_BEFORE_FRESH) { safeSet(strikes, n); return Step.KEEP_AND_WAIT }
        if (!setAside(file)) { safeSet(strikes, n.coerceAtMost(STRIKES_BEFORE_FRESH)); return Step.KEEP_AND_WAIT }
        safeSet(strikes, 0)
        return Step.START_FRESH
    }

    /** Moves [file] to "<name>.bad". True when [file] is out of the way afterwards. */
    fun setAside(file: File): Boolean = try {
        if (!file.exists()) true else {
            val bad = File(file.parentFile, file.name + BAD_SUFFIX)
            if (bad.exists()) bad.delete()
            // If the rename is refused the file is deleted instead: an unreadable store is of no use where it is.
            if (!file.renameTo(bad)) file.delete()
            !file.exists()
        }
    } catch (_: Throwable) { false }

    private fun safeGet(s: Strikes): Int = try { s.get().coerceAtLeast(0) } catch (_: Throwable) { 0 }
    private fun safeSet(s: Strikes, n: Int) { try { s.set(n) } catch (_: Throwable) { } }
}
