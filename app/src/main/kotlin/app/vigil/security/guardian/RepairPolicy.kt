package app.vigil.security.guardian

/** The only persistent history is timing and outcome counts per component. */
internal object RepairPolicy {
    enum class Signal { INACTIVE, NEEDS_ACCESS, READY, MISSING, UNKNOWN }
    enum class Result { INACTIVE, NEEDS_ACCESS, READY, RESTORED, WAIT, UNKNOWN, FAILED }
    data class Memory(val attempts:Int=0, val last:Long=0, val restored:Int=0)
    data class Check(val result:Result, val memory:Memory)

    fun check(memory:Memory, now:Long, read:()->Signal, repair:()->Unit):Check {
        fun observe() = runCatching(read).getOrDefault(Signal.UNKNOWN)
        fun status(signal:Signal, m:Memory):Check = when (signal) {
            Signal.INACTIVE -> Check(Result.INACTIVE,Memory(restored=m.restored))
            Signal.NEEDS_ACCESS -> Check(Result.NEEDS_ACCESS,Memory(restored=m.restored))
            Signal.UNKNOWN -> Check(Result.UNKNOWN,m)
            Signal.READY -> if (m.attempts == 0) Check(Result.READY,m)
                else Check(Result.RESTORED,Memory(restored=m.restored+1))
            Signal.MISSING -> Check(Result.FAILED,m)
        }
        val initial = observe()
        if (initial != Signal.MISSING) return status(initial,memory)
        val delay = when(memory.attempts) {
            0 -> 0L
            1 -> 15*60_000L
            2 -> 3*60*60_000L
            else -> 24*60*60_000L
        }
        if (now-memory.last in 0L until delay) return Check(Result.WAIT,memory)
        val confirm = observe()
        if (confirm != Signal.MISSING) return status(confirm,memory)
        val tried = memory.copy(attempts=(memory.attempts+1).coerceAtMost(3),last=now)
        runCatching(repair)
        return status(observe(),tried)
    }
}
