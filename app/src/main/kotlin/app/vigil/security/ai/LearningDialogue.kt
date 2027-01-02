package app.vigil.security.ai

import app.vigil.security.core.Feedback
import app.vigil.security.core.LessonReplay
import app.vigil.security.core.OwnExamples
import app.vigil.security.voice.spokenWordsOf

/** Retrieve current evidence on every follow-up. Never put message examples in the conversation. */
internal object LearningDialogue {
    enum class Ask { SUMMARY, WHY, NEXT, LIMITS }
    private val lead = Regex("^(?:(?:hey vigil|vigil|okay|ok|so|and|um|uh|please) )+")
    fun intent(input:String, prior:Answer?):Ask? {
        if (input.length>128 || '\n' in input) return null
        val q=spokenWordsOf(input).replaceFirst(lead,"")
        return when {
            q in setOf("what have you learned from my messages","what have you learned from my corrections",
                "what did you learn from my corrections","are you learning from my messages","are you learning from me",
                "how are you learning","check your learning","review your learning","what have you learned about my messages") -> Ask.SUMMARY
            prior?.lesson == null || prior.stopped -> null
            q in setOf("why","how","why is that","how did you check","how do you know","what did you test","tell me more","explain that") -> Ask.WHY
            q in setOf("what next","what now","how can i help","how can i teach you","how do i fix that","what should i do","how can you improve") -> Ask.NEXT
            q in setOf("can i trust you","are you sure","how accurate are you","is that accurate","can i trust that") -> Ask.LIMITS
            else -> null
        }
    }

    fun answer(ask:Ask):Answer {
        val (counts,review) = synchronized(Feedback) {
            val local=OwnExamples.current(Feedback.examples())
            (local.count { it.label==0 } to local.count { it.label==1 }) to Feedback.review()
        }
        return explain(ask,counts.first,counts.second,review)
    }

    fun explain(ask:Ask, normal:Int, scams:Int, r:LessonReplay.Review):Answer {
        val text = when (ask) {
            Ask.SUMMARY -> when {
                normal+scams==0 -> "You haven't marked any message examples here yet. Want to know how to teach me?"
                r.adapted -> "I tightened what counts as a similar message. That avoided ${r.withheld} wrong matches in my local check."
                r.tested==0 -> "You've marked ${normal+scams} examples. I use those corrections, but I need more variety to test a change."
                r.matched==0 -> "None of the ${r.tested} newer examples matched the older ones closely enough. I kept the current settings."
                r.wrong>0 -> "I found ${r.wrong} wrong matches in my check. I kept the current settings because a stricter rule didn't meet my checks."
                else -> "I compared ${r.tested} recent examples with older ones. I found ${r.matched} matches and kept my existing settings."
            }
            Ask.WHY -> when {
                r.tested==0 -> "I have $normal examples marked genuine and $scams marked scam. I need separate older and newer examples of both kinds."
                else -> "I reserved ${r.tested} newer examples. Of ${r.matched} matches, ${r.wrong} disagreed with your labels. I only tighten the rule if it drops at least two mistakes and keeps every correct match in that check."
            }
            Ask.NEXT -> when {
                normal < 2 -> "In Train ShieldLark, mark a few genuine notices or ads. Leave out private details and codes."
                scams < 2 -> "In Train ShieldLark, mark a few confirmed scams. Remove personal details and codes first."
                else -> "Show me a genuine message and a scam that sounds similar. Check the labels in Train ShieldLark and remove any mistakes."
            }
            Ask.LIMITS -> "This checks how I match your examples. It can't measure accuracy on new scams or prove who sent a message."
        }
        return Answer("Local learning",text,"train",spoken=text,lesson=ask,quoted=true)
    }
}
