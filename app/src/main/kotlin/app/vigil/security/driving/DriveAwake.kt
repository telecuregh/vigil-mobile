package app.vigil.security.driving

/**
 * Keeps the processor on during a drive, so that a jolt is felt and the 30 seconds after it are counted with the screen off.
 * Only then: every hold lapses by itself unless the drive goes on renewing it, so a drive that never ends cannot empty the battery.
 */
internal class DriveAwake(private val hold: (Long) -> Unit, private val release: () -> Unit) {
    private var held = false

    /** On each position and each change. [asking]: a possible crash waits for an answer. */
    fun update(driving: Boolean, asking: Boolean) {
        if (driving || asking) { hold(if (asking) ASKING_MS else DRIVING_MS); held = true }
        else if (held) { held = false; release() }
    }

    companion object {
        /** Positions come every two seconds during a drive. Three minutes without one covers a tunnel. */
        const val DRIVING_MS = 3 * 60_000L
        const val ASKING_MS = 3 * 60_000L
    }
}
