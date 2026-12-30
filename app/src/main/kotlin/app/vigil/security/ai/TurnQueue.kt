package app.vigil.security.ai

import java.util.concurrent.TimeUnit
import java.util.concurrent.locks.ReentrantLock
import kotlin.concurrent.withLock

/**
 * One model answers one thing at a time. A scam check goes ahead of the next chat question, and nobody waits forever.
 * The rules that raise most scam alerts never come here: they do not use the model at all.
 */
class TurnQueue(/** A person's question or a check waits behind a live look: the look should end now. Must return at once. */ private val hurry: () -> Unit = {}) {
    enum class Who { CHECK, CHAT, WARM, /** A look at a live screen: only when nothing else is waiting or running, and it gives way. */ LIVE }
    private val lock = ReentrantLock(true)
    private val free = lock.newCondition()
    private var busy = false
    private var checksWaiting = 0
    private var chatsWaiting = 0
    private var holder: Who? = null

    /** Runs [block] when it is [who]'s turn. Null when the turn did not come within [waitMs]. */
    fun <T> run(who: Who, waitMs: Long, block: () -> T): T? {
        if (!enter(who, waitMs)) return null
        try { return block() } finally { lock.withLock { busy = false; holder = null; free.signalAll() } }
    }

    private fun enter(who: Who, waitMs: Long): Boolean = lock.withLock {
        var left = TimeUnit.MILLISECONDS.toNanos(waitMs)
        if (who == Who.CHECK) checksWaiting++
        if (who == Who.CHAT) chatsWaiting++
        try {
            while (busy || (who != Who.CHECK && checksWaiting > 0) || (who == Who.LIVE && chatsWaiting > 0)) {
                if (left <= 0) return false
                if (holder == Who.LIVE && (who == Who.CHECK || who == Who.CHAT)) hurry()
                left = free.awaitNanos(left)
            }
            busy = true
            holder = who
            return true
        } finally {
            if (who == Who.CHAT) chatsWaiting--
            if (who == Who.CHECK) { checksWaiting--; if (!busy) free.signalAll() }
        }
    }

    /** Somebody other than a live look is waiting for a turn. */
    val wanted: Boolean get() = lock.withLock { checksWaiting > 0 || chatsWaiting > 0 }
    val idle: Boolean get() = lock.withLock { !busy && checksWaiting == 0 }
}
