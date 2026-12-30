package app.vigil.security.incident

/** Only detector-rated destinations. Never infer a link from the sender, brand or message prose. */
internal object RiskLinks {
    val mail = setOf(SignalType.SCAM_EMAIL, SignalType.SUSPICIOUS_EMAIL)
    val messages = setOf(SignalType.SCAM_MESSAGE, SignalType.SUSPICIOUS_MESSAGE)

    fun key(host: String): String? = Entities.hostOf(host)?.takeIf {
        Entities.host(it) != null && it.length <= 253
    }?.let { "url:$it" }

    fun keys(signal: Signal) = signal.facets.filter { it.startsWith("url:") }

    fun seen(hosts: Collection<String>, stories: List<Story>, now: Long): Boolean =
        sources(hosts, stories, now).isNotEmpty()

    fun sources(hosts: Collection<String>, stories: List<Story>, now: Long): Set<ChannelContext.Channel> {
        val sites = hosts.mapNotNull(::key).toSet()
        if (sites.isEmpty()) return emptySet()
        return buildSet {
            for (story in stories) {
                if (!story.open || story.muted) continue
                for (s in story.signals) {
                    if (s.eventId in story.clearedEventIds || now - s.ts !in 0..StoryPatterns.DAY) continue
                    if ((s.type in mail || s.type in messages) && keys(s).any(sites::contains))
                        ChannelContext.channel(s)?.let { add(it) }
                }
            }
        }
    }
}
