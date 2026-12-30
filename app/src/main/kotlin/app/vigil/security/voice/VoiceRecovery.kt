package app.vigil.security.voice

/** Distinguish a quiet room (frames keep arriving) from a blocked audio pipeline. */
internal object VoiceRecovery {
    fun stalled(now:Long,started:Long,lastFrame:Long,zeroSince:Long):Boolean =
        if (lastFrame==0L) now-started>=25_000L
        else now-lastFrame>=8_000L || (zeroSince>0L && now-zeroSince>=12_000L)

    fun restartable(enabled:Boolean,manualPause:Boolean,inUse:Boolean,blocked:Boolean) =
        enabled && !manualPause && !inUse && !blocked

    fun playbackLimit(chars:Int) = 10_000L + chars.coerceIn(0,4000)*160L
    fun belongs(id:Int,utterance:String?) = utterance?.substringBefore(':')==id.toString() && ':' in utterance
}
