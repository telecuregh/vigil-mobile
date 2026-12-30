package app.vigil.security.incident

/** Only detector-rated destinations. Never infer a link from the sender, brand or message prose. */
internal object RiskLinks {
    val mail = setOf(SignalType.SCAM_EMAIL, SignalType.SUSPICIOUS_EMAIL)
    val messages = setOf(SignalType.SCAM_MESSAGE, SignalType.SUSPICIOUS_MESSAGE)

    fun key(host: String): String? = Entities.hostOf(host)?.takeIf {
        Entities.host(it) != null && it.length <= 253
    }?.let { "url:$it" }

    fun keys(signal: Signal) = signal.facets.filter { it.startsWith("url:") }

    fun seen(hosts: Collection<String>, stories: List<Story>, now: Long): Boolean {
        val sites = hosts.mapNotNull(::key).toSet()
        return sites.isNotEmpty() && stories.any { s ->
            s.open && !s.muted && s.signals.any {
                it.eventId !in s.clearedEventIds && now - it.ts in 0..StoryPatterns.DAY &&
                    (it.type in mail || it.type in messages) && keys(it).any(sites::contains)
            }
        }
    }
}
