package app.vigil.security.deepfake

/**
 * Tells "a phone call ended" from "the phone stopped ringing". Android announces both as the idle state. Only a call
 * that was answered or placed goes through the off-hook state first.
 *
 * Android may start the app for each announcement separately, so what was seen has to be stored between them:
 * [Seen] is that small value. It carries the phone's boot count, because a phone that restarts in the middle of a call
 * never announces its end, and the next missed call must not be taken for it.
 *
 * What counts is "off-hook at any time since the phone was last idle", not only the state just before idle: when a
 * second caller rings during a call, the state just before idle can be "ringing" although a real call ended.
 */
object CallEnd {
    enum class State { IDLE, RINGING, OFFHOOK }

    data class Seen(val offHook: Boolean = false, val bootCount: Int = -1)

    /** [next] is what to store; [callEnded] is true only when an answered or placed call has just ended. */
    data class Step(val next: Seen, val callEnded: Boolean)

    fun step(seen: Seen, state: State, bootCount: Int): Step {
        val before = if (seen.bootCount == bootCount) seen.offHook else false
        return when (state) {
            State.OFFHOOK -> Step(Seen(true, bootCount), false)
            State.RINGING -> Step(Seen(before, bootCount), false)
            State.IDLE -> Step(Seen(false, bootCount), before)
        }
    }
}
