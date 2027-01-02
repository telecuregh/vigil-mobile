package app.vigil.security.incident

import app.vigil.security.incident.SignalType.*

/** Recompute from current observations. Old scores and human-written notes never rank a case. */
internal object ReviewOrder {
    data class Entry(val story:Story,val signs:List<Signal>,val match:StoryMatcher.Match?) {
        val latest = signs.maxOf { it.ts }
        val severity = signs.maxOf { it.severity }
        val privateReview = signs.any { it.type==STALKERWARE } || match?.pattern==StoryPatterns.STALKERWARE_SETUP
        val files = signs.any { it.proof && it.type==RANSOMWARE_ACTIVITY }
        val urgent = files || signs.any { it.proof && it.type==STALKERWARE }
        val main = signs.filter { it.proof && it.type in setOf(RANSOMWARE_ACTIVITY,STALKERWARE) }
            .ifEmpty { signs }.maxWith(compareBy<Signal> { it.severity }.thenBy { it.proof }.thenBy { it.ts })
        val proof = signs.any { it.proof }
        val reason = when {
            privateReview -> "This case includes a sensitive app access warning."
            files -> "ShieldLark detected changes to its decoy files."
            severity >= 4 -> "This includes a critical alert."
            match != null -> "Separate events fit a known attack pattern."
            proof -> "A detector flagged this for closer review."
            else -> "This needs review. The evidence is limited."
        }
        val instruction = when {
            privateReview ->
                "If someone may be monitoring you, use another trusted device to seek help before changing this phone."
            files ->
                "Disconnect this device from the network and get help from a trusted device before reconnecting."
            match?.pattern==StoryPatterns.INTERCEPTION ->
                "Avoid sensitive activity on this connection. Verify your network settings independently."
            match?.pattern==StoryPatterns.REMOTE_ACCESS ->
                "If someone is guiding you, end the call and review recent app access before making payments."
            else -> signs.asReversed().firstNotNullOfOrNull {
                if (it.proof) NextRisk.path(it.facets)?.step else null
            }
        }
    }

    fun rank(stories:List<Story>,now:Long):List<Entry> = stories.asSequence()
        .filter { it.open && !it.muted }
        .mapNotNull { story ->
            val signs=story.timeline.filter { !it.type.marker && it.eventId !in story.clearedEventIds &&
                now-it.ts in 0..StoryPatterns.DAY }.distinctBy { it.eventId }
            if (signs.isEmpty()) null else Entry(story,signs,StoryMatcher.complete(signs))
        }.sortedWith(compareByDescending<Entry> { it.urgent }
            .thenByDescending { it.severity >= 4 }
            .thenByDescending { it.match != null }
            .thenByDescending { it.proof }
            .thenByDescending { it.severity }
            .thenByDescending { it.latest }
            .thenBy { it.story.id }).toList()
}
