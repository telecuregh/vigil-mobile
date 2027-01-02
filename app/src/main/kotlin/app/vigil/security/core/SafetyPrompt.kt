package app.vigil.security.core

/** Keep the cancel action available beyond the countdown if Android delays the timer. */
internal object SafetyPrompt {
    const val TIMEOUT_MS = 90_000L

    // Android posts asynchronously. Allow two seconds to appear, then fail closed on
    // an unavailable action or a stale timer. Explicit requests for help bypass this rule.
    fun mustPause(elapsedMs: Long, available: Boolean): Boolean =
        elapsedMs !in 0L until TIMEOUT_MS || (!available && elapsedMs >= 2_000L)
}
