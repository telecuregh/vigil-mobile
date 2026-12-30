package app.vigil.security.incident

/** Advice, never evidence. No message text, learned trust or probability enters a forecast. */
internal object NextRisk {
    enum class Path(val clue:String,val watch:String,val step:String) {
        ACCESS("A request for remote access was flagged.",
            "Someone may ask you to share your screen or grant control.",
            "End the conversation and check app access independently."),
        TRANSFER("A request to move money or change payment details was flagged.",
            "Watch for a follow-up call pressing you to complete the transfer.",
            "Call the recipient using a number you saved before the request."),
        DEBIT("A wallet approval request was flagged.",
            "A payment prompt may be presented as a refund.",
            "Decline unexpected prompts and check the wallet app yourself."),
        CODE("A request for a private code was flagged.",
            "Someone may ask for another code or a sign-in approval.",
            "Keep codes private and reject unexpected sign-ins."),
        QR("A request to scan a sign-in code was flagged.",
            "The scan may lead to a fake sign-in page.",
            "Skip the scan and open the official app yourself."),
        SITE("A flagged message contained a risky destination.",
            "The site may ask you to sign in or enter card details.",
            "Leave the link closed and open the service yourself.")
    }
    val reasons = setOf("remote","safeacct","bankchange","reroute","walletprompt","code","qrlogin")
    fun tags(ids:Collection<String>) = ids.filter { it in reasons }.distinct().map { "reason:$it" }
    fun path(tags:Collection<String>):Path? = when {
        "reason:remote" in tags -> Path.ACCESS
        "reason:safeacct" in tags || "reason:reroute" in tags || "reason:bankchange" in tags -> Path.TRANSFER
        "reason:walletprompt" in tags -> Path.DEBIT
        "reason:code" in tags -> Path.CODE
        "reason:qrlogin" in tags -> Path.QR
        else -> null
    }
    private fun sites(s:Signal) = RiskLinks.keys(s).mapNotNull { RiskLinks.key(it.drop(4)) }.toSet()
    private fun usable(story:Story,s:Signal) = !story.muted && s.eventId !in story.clearedEventIds &&
        s.proof && (s.type in RiskLinks.mail || s.type in RiskLinks.messages)

    data class Outlook(val storyId:String,val eventId:Long,val at:Long,val path:Path,
                       val earlier:Boolean,val crossChannel:Boolean,val learned:Boolean=false) {
        fun why()=when {
            learned -> "I saw the same kind of request in earlier warnings for this site. It could happen again."
            crossChannel -> "An email and a message were flagged for the same site. That doesn't prove they came from the same person."
            earlier -> "The same site appeared in a separate warning within the past 30 days. I can't tell whether you opened it."
            else -> path.clue
        }
        fun advice() = path.watch+" "+path.step
    }

    /** A follow-up is pinned to one event and revalidated against the current case list. */
    fun assess(stories:List<Story>,now:Long,storyId:String?=null,eventId:Long?=null):Outlook? {
        val candidates = stories.asSequence().filter { it.open && !it.muted && (storyId==null || it.id==storyId) }
            .flatMap { story -> story.signals.asSequence().filter {
                usable(story,it) && now-it.ts in 0..StoryPatterns.DAY && (eventId==null || it.eventId==eventId)
            }.mapNotNull { s ->
                val p=path(s.facets) ?: if (sites(s).isNotEmpty()) Path.SITE else return@mapNotNull null
                Outlook(story.id,s.eventId,s.ts,p,false,false) to s
            } }
        val (focus,signal)=candidates.maxWithOrNull(compareBy<Pair<Outlook,Signal>> { it.second.severity }
            .thenBy { it.second.ts }.thenBy { it.second.eventId }) ?: return null
        val keys=sites(signal)
        if (keys.isEmpty()) return focus
        var earlier=false
        var cross=false
        // A single new destination and a single repeated tactic. Do not learn from ambiguous multi-link mail.
        val history=mutableMapOf<Long,Pair<Long,Path>>()

        for (story in stories) {
            if (!story.open && story.closeReason !in setOf(CloseReason.EXPIRED,CloseReason.RESOLVED)) continue
            for (s in story.signals) {
                if (!usable(story,s) || s.eventId==signal.eventId || s.ts>=signal.ts || now-s.ts !in 1..30*StoryPatterns.DAY) continue
                val old=sites(s)
                if (old.none(keys::contains)) continue
                val across = (s.type in RiskLinks.mail) != (signal.type in RiskLinks.mail)
                if (across) cross=true
                if (signal.ts-s.ts >= StoryPatterns.HOUR) {
                    earlier=true
                    if (focus.path==Path.SITE && keys.size==1 && old==keys) {
                        path(s.facets)?.let { history[s.eventId]=s.ts to it }
                    }
                }
            }
        }
        val repeated=history.values.map { it.second }.distinct().singleOrNull()
        if (repeated!=null && history.size>=2 &&
            history.values.maxOf { it.first }-history.values.minOf { it.first } >= StoryPatterns.DAY)
            return focus.copy(path=repeated,earlier=true,crossChannel=cross,learned=true)
        return focus.copy(earlier=earlier || cross,crossChannel=cross)
    }
}
