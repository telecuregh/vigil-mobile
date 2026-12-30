package app.vigil.security.core

import java.util.Locale

/** Compare stricter similarities on an unseen suffix before allowing one to affect
 * personal matches. No neural weights, sender reports or other detectors are changed. */
internal object LessonReplay {
    const val DEFAULT = 0.62
    data class Trial(val similarity:Double,val predicted:Int?,val expected:Int)
    data class Review(val minimum:Double=DEFAULT, val tested:Int=0, val matched:Int=0,
                      val wrong:Int=0, val withheld:Int=0) {
        val adapted get() = minimum > DEFAULT
    }

    fun choose(trials:List<Trial>):Review {
        val matched = trials.filter { it.predicted!=null }
        val wrong = matched.count { it.predicted!=it.expected }
        val base = Review(DEFAULT,trials.size,matched.size,wrong)
        if (trials.size < 6 || trials.count { it.expected==0 } < 2 ||
            trials.count { it.expected==1 } < 2 || wrong < 2) return base
        // A candidate may abstain on bad matches only. Keep every correct match.
        val candidates = listOf(0.70,0.78,0.86,0.94).mapNotNull { limit ->
            val dropped = matched.filter { it.similarity < limit }
            if (dropped.size < 2 || dropped.any { it.predicted == it.expected }) null
            else base.copy(minimum=limit,withheld=dropped.size)
        }
        return candidates.maxByOrNull { it.withheld } ?: base
    }

    fun review(history:List<FeedbackEntry>):Review {
        val ordered = OwnExamples.current(history).filter { it.text.isNotBlank() && it.label in 0..1 }
        if (ordered.size < 12) return Review()
        val n = (ordered.size/2).coerceAtMost(24)
        fun key(e:FeedbackEntry) = e.text.trim().lowercase(Locale.ROOT)
        val recent = ordered.takeLast(n).distinctBy(::key)
        val excluded = recent.map(::key).toSet()
        val prior = ordered.dropLast(n).filterNot { key(it) in excluded }
        if (prior.size < 6 || prior.map { it.label }.distinct().size < 2) return Review()
        val index = OwnExamples.Known(prior)
        return choose(recent.map { e ->
            val hit = index.match(e.text)
            Trial(hit?.similarity ?: 0.0,hit?.label,e.label)
        })
    }
}
