package app.vigil.security.parental

/**
 * A moment that can't be faked by changing the phone's clock: time since the last restart, and which restart it was.
 * A child can set the date forward in Settings, so lockouts and waiting periods never look at the date.
 */
data class PhoneTime(val sinceBootMs: Long, val boot: Int)

/** Wrong tries, and when the lock that follows them began. */
data class AttemptState(val wrong: Int = 0, val lockedSinceMs: Long = -1, val lockedBoot: Int = -1)

object AttemptRules {
    const val MAX_WRONG = 5
    const val LOCK_MS = 300_000L

    /**
     * How long until another try is allowed; 0 when it is allowed now. After a restart the time the phone was off isn't
     * known, so the full wait counts from the restart: restarting never shortens it.
     */
    fun waitMs(s: AttemptState, now: PhoneTime): Long {
        if (s.lockedSinceMs < 0) return 0
        val waited = if (s.lockedBoot == now.boot) now.sinceBootMs - s.lockedSinceMs else now.sinceBootMs
        return (LOCK_MS - waited).coerceIn(0, LOCK_MS)
    }

    fun afterWrong(s: AttemptState, now: PhoneTime): AttemptState {
        val wrong = (if (s.lockedSinceMs >= 0) 0 else s.wrong) + 1      // the last lock ran out: a new set of tries
        return if (wrong >= MAX_WRONG) AttemptState(wrong, now.sinceBootMs, now.boot) else AttemptState(wrong)
    }

    fun left(s: AttemptState): Int = (MAX_WRONG - s.wrong).coerceAtLeast(0)
}

/** Progress of the slow reset. Only time the phone was running counts, so changing the date does nothing. */
data class WaitState(val doneMs: Long, val lastMs: Long, val lastBoot: Int)

/**
 * The way back in for a phone set up before recovery codes existed, when the PIN is forgotten and no parent phone is
 * paired. The phone's own screen lock proves little here (the child knows it), so it only starts a 24-hour wait, in
 * plain view, that entering the PIN cancels. It disappears for good once a recovery code or a parent's phone exists.
 */
object SlowReset {
    const val WAIT_MS = 24 * 3_600_000L

    fun offered(pinSet: Boolean, hasRecoveryCode: Boolean, pairedParents: Int): Boolean = pinSet && !hasRecoveryCode && pairedParents == 0

    fun start(now: PhoneTime) = WaitState(0, now.sinceBootMs, now.boot)

    fun tick(w: WaitState, now: PhoneTime): WaitState {
        val more = if (w.lastBoot == now.boot) now.sinceBootMs - w.lastMs else now.sinceBootMs
        return WaitState((w.doneMs + more.coerceAtLeast(0)).coerceAtMost(WAIT_MS), now.sinceBootMs, now.boot)
    }

    fun leftMs(w: WaitState): Long = (WAIT_MS - w.doneMs).coerceAtLeast(0)
}
