package app.vigil.security.looking

/*
 * "Someone's looking": when to hide the secrets, from the number of faces in each camera frame. Pure Kotlin.
 */

enum class LookingState {
    /** No usable frame yet, or frames stopped coming: nothing is being watched. */
    STARTING,
    /** Frames are arriving and at most one face is in them. */
    WATCHING,
    /** Frames are too dark to tell. Not protection. */
    CANT_SEE,
    /** A second face was seen. Stays until the person says otherwise. */
    HIDDEN,
}

/**
 * A second face hides the secrets when it is in [NEEDED] of the last [WINDOW] frames, so one false detection (a picture
 * on the wall flickering in and out) does not. Once hidden, only [showAgain] uncovers. After that the same onlooker is
 * accepted: the watch re-arms only after [CLEAR_MS] with no second face.
 * Not thread safe: call from one thread.
 */
class LookingLogic {
    companion object {
        const val WINDOW = 3
        const val NEEDED = 2
        const val WINDOW_MS = 2_000L
        const val CLEAR_MS = 3_000L
        const val STALE_MS = 3_000L
    }

    private val recent = ArrayDeque<Pair<Long, Boolean>>()
    private var hidden = false
    private var armed = true
    private var clearSince = -1L
    private var lastAt = -1L
    private var dark = false

    /** [faces] in one frame, or null when the frame was too dark to judge. */
    fun frame(faces: Int?, now: Long): LookingState {
        lastAt = now
        dark = faces == null
        if (faces == null) { clearSince = -1L; return state(now) }
        val second = faces >= 2
        recent.addLast(now to second)
        while (recent.size > WINDOW || now - recent.first().first > WINDOW_MS) recent.removeFirst()
        if (!armed) {
            if (second) clearSince = -1L
            else {
                if (clearSince < 0) clearSince = now
                if (now - clearSince >= CLEAR_MS) { armed = true; recent.clear() }
            }
        } else if (recent.count { it.second } >= NEEDED) hidden = true
        return state(now)
    }

    fun state(now: Long): LookingState = when {
        hidden -> LookingState.HIDDEN
        lastAt < 0 || now - lastAt > STALE_MS -> LookingState.STARTING
        dark -> LookingState.CANT_SEE
        else -> LookingState.WATCHING
    }

    fun showAgain() {
        if (!hidden) return
        hidden = false; armed = false; clearSince = -1L; recent.clear()
    }
}

/** Camera frames arrive as brightness values in the sensor's orientation; the face finder wants them upright. */
object Frames {
    const val TOO_DARK = 28

    fun tooDark(luma: ByteArray): Boolean {
        if (luma.isEmpty()) return true
        var sum = 0L
        var n = 0
        var i = 0
        while (i < luma.size) { sum += luma[i].toInt() and 0xff; n++; i += 16 }
        return sum / n < TOO_DARK
    }

    /** Clockwise turn that makes a front camera frame upright (Android's "relative rotation" for a front lens). */
    fun frontRotation(sensorOrientation: Int, displayDegrees: Int): Int = (sensorOrientation - displayDegrees + 360) % 360

    /** [src] is w×h; the result is h×w for a quarter turn. [degrees] is 0, 90, 180 or 270 clockwise. */
    fun rotate(src: ByteArray, w: Int, h: Int, degrees: Int, out: ByteArray = ByteArray(w * h)): ByteArray {
        for (y in 0 until h) for (x in 0 until w) {
            val v = src[y * w + x]
            when (degrees) {
                90 -> out[x * h + (h - 1 - y)] = v
                180 -> out[(h - 1 - y) * w + (w - 1 - x)] = v
                270 -> out[(w - 1 - x) * h + y] = v
                else -> out[y * w + x] = v
            }
        }
        return out
    }
}
