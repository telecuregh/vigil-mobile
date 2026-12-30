package app.vigil.security.voice.neural

import android.media.AudioRecord
import android.os.Handler
import android.os.Looper

/**
 * One microphone session for the whole time Vigil listens: the wait for "Hey Vigil" passes it to the conversation, and the conversation
 * passes it back. Closing and opening it each time is heard as a click on some phones, and leaves a gap in which nothing is heard.
 * A session that nobody takes is closed after [WAIT_MS].
 */
internal object Passing {
    private const val WAIT_MS = 3_000L
    private val clock = Handler(Looper.getMainLooper())
    private var held: AudioRecord? = null
    private val late = Runnable { drop() }

    /** [frames]: how many were read from it so far. */
    @Synchronized fun give(r: AudioRecord, frames: Long) {
        drop()
        if (runCatching { r.recordingState != AudioRecord.RECORDSTATE_RECORDING }.getOrDefault(true)) { runCatching { r.release() }; return }
        held = r; Ears.taken[r] = frames
        clock.postDelayed(late, WAIT_MS)
    }

    /** The open session, without what was recorded in between, or null. */
    @Synchronized fun take(): AudioRecord? {
        val r = held ?: return null
        held = null; clock.removeCallbacks(late)
        return runCatching {
            check(r.recordingState == AudioRecord.RECORDSTATE_RECORDING)
            val old = ShortArray(Ears.RATE / 10); var n = 0L
            while (true) { val got = r.read(old, 0, old.size, AudioRecord.READ_NON_BLOCKING); check(got >= 0); if (got == 0) break; n += got }
            old.fill(0)
            Ears.taken[r] = (Ears.taken[r] ?: 0L) + n
            r
        }.getOrElse { Ears.taken.remove(r); runCatching { r.release() }; null }
    }

    @Synchronized fun drop() {
        clock.removeCallbacks(late)
        val r = held ?: return
        held = null; Ears.taken.remove(r)
        runCatching { r.stop() }; runCatching { r.release() }
    }
}
