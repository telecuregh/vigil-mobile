package app.vigil.security.ai

import app.vigil.security.incident.*
import app.vigil.security.incident.SignalType.*
import app.vigil.security.voice.spokenWordsOf

/** A short-lived pointer, never a copy of a case, sender or message. */
internal object CaseDialogue {
    data class Turn(val id: String, val started: Long, val asking: Boolean, val forecastEvent:Long?=null,
                    val reviewed:List<String> = emptyList(),val evidenceIds:Set<Long> = emptySet(), val pairIds:Set<Long>? = null)
    enum class Intent { CHANNELS, PRIORITY, ANOTHER, CHANGE, FORECAST, REPEAT, CHECK, LATEST, WHY, NEXT, EXPECTED, UNEXPECTED, EXPOSED, PAID, SHARED, NO }

    fun intent(text: String, prior: Turn?): Intent? {
        if (text.length > 100) return null
        val words = spokenWordsOf(text).removePrefix("hey vigil ").removePrefix("okay ").removePrefix("so ")
        if (words in setOf("what should i watch for","what could happen next","what might happen next","what scams should i watch for","predict the next scam","what are they likely to do next","what might they try next","whats my biggest message risk")) return Intent.FORECAST
        if (words in setOf("have i seen this before","has this happened before","did this happen before","have you seen that site before") && prior!=null) return Intent.REPEAT
        if (words in setOf("what should i deal with first","what should i check first","prioritize my alerts",
                "whats my biggest security risk","what needs my attention","give me a security briefing",
                "review my security alerts","which alert is most urgent","what is my biggest security risk")) return Intent.PRIORITY
        if (words in setOf("compare my alerts", "compare my channels", "check across apps",
                "are my messages connected", "do any of my alerts match", "compare my recent warnings",
                "are my calls and messages connected", "check across my channels")) return Intent.CHANNELS
        if (words == "explain my latest alert") return Intent.LATEST
        if (words in setOf("connect my alerts", "connect my recent alerts", "are these alerts connected",
                "are my alerts connected", "are my alerts related", "is someone trying to scam me",
                "am i being scammed", "what do my alerts mean",
                "check my recent alerts", "is this a coordinated scam")) return Intent.CHECK
        if (prior == null) return null
        return when (words) {
            "next alert","what else","what else needs attention","the next one","next case","another warning" -> Intent.ANOTHER
            "what changed","what changed since then","anything new in this case","is there anything new" -> Intent.CHANGE
            "why this one","why first","why", "why is that", "what happened", "how do you know", "what did you find", "tell me more" -> Intent.WHY
            "what should i do", "what now", "what next", "how do i fix it", "what should i do now" -> Intent.NEXT
            "i did it", "that was me", "i started it", "i expected it" -> Intent.EXPECTED
            "i didnt start it", "i didnt initiate it", "that wasnt me", "i didnt request it" -> Intent.UNEXPECTED
            "i paid", "i already paid", "i sent money", "i sent the money" -> Intent.PAID
            "i shared a code", "i gave them the code", "i shared my password" -> Intent.SHARED
            "i approved it", "i already approved it" -> Intent.EXPOSED
            "yes", "yes i did" -> if (prior.asking) Intent.EXPOSED else null
            "no", "no i didnt" -> if (prior.asking) Intent.NO else null
            else -> null
        }
    }

    fun answer(intent: Intent, prior: Turn?, stories: List<Story>, now: Long): Answer {
        fun reply(words: String, turn: Turn? = null) =
            Answer("Local alerts", words, "incidents", spoken = words, caseTurn = turn)
        if (intent==Intent.FORECAST || intent==Intent.REPEAT ||
            (prior?.forecastEvent!=null && intent in setOf(Intent.WHY, Intent.NEXT))) {
            if (prior!=null && now-prior.started !in 0..300_000L)
                return reply("That review expired. Ask me to check your recent alerts again.")
            val risk=NextRisk.assess(stories,now,prior?.id,prior?.forecastEvent)
                ?: return reply(if (prior==null) "I don't have a recent message warning with enough evidence to predict a next step."
                    else "I can't support a prediction from that case now. Ask me to check your recent alerts again.")
            val words=when(intent) {
                Intent.REPEAT -> if (risk.earlier) risk.why() else "I couldn't confirm an earlier match in the warnings I still have."
                Intent.WHY -> risk.why()+" This is a possibility, not a confirmed next step."
                Intent.NEXT -> risk.path.step+" Have you already paid, shared a code or approved a request?"
                else -> risk.why()+" "+risk.advice()
            }
            return reply(words,Turn(risk.storyId,prior?.started ?: now,intent==Intent.NEXT,risk.eventId,
                prior?.reviewed.orEmpty().ifEmpty { listOf(risk.storyId) },prior?.evidenceIds.orEmpty().ifEmpty { setOf(risk.eventId) }))
        }
        val checking = intent in setOf(Intent.CHANNELS,Intent.CHECK,Intent.LATEST,Intent.PRIORITY)
        val current = ReviewOrder.rank(stories,now)
        val comparison = if (intent == Intent.CHANNELS) ChannelContext.latest(current)
            ?: return reply("I couldn't match a flagged site or phone number across different channels in the last 24 hours. I can only compare warnings available to ShieldLark.")
            else null
        val focus = prior?.takeIf { now-it.started in 0..300_000L }
        if (!checking && focus==null) return reply("That review expired. Ask me to check your recent alerts again.")
        val visited = if (checking) emptyList() else focus?.reviewed.orEmpty().ifEmpty { listOfNotNull(focus?.id) }
        val entry = when(intent) {
            Intent.CHANNELS -> current.firstOrNull { e -> e.signs.any { it.eventId == comparison?.last?.eventId } }
            Intent.LATEST -> current.maxByOrNull { it.latest }
            Intent.CHECK -> current.firstOrNull { it.match!=null } ?: current.firstOrNull()
            Intent.PRIORITY -> current.firstOrNull()
            Intent.ANOTHER -> current.firstOrNull { it.story.id !in visited }
            else -> current.firstOrNull { it.story.id==focus?.id }
        } ?: return reply(when {
            checking -> "I found no open warnings from the last 24 hours. I can only check what ShieldLark saw. You can ask me to check a message."
            intent==Intent.ANOTHER -> "That's all the recent open cases I can see."
            else -> "That review is no longer current. Ask me to check your recent alerts again."
        })
        val story = entry.story
        val signs = entry.signs
        val match = entry.match
        val ids = signs.map { it.eventId }.toSet()
        if (!checking && intent!=Intent.ANOTHER && focus!=null && focus.evidenceIds.isNotEmpty() &&
            ids.none(focus.evidenceIds::contains)) return reply("The earlier findings are no longer available. Ask me to review your security alerts again.")
        val outstanding = current.count { it.story.id!=story.id && it.story.id !in visited }
        val types = signs.map { it.type }.toSet()
        val remote = match?.pattern == StoryPatterns.REMOTE_ACCESS || types.any { it in setOf(REMOTE_ACCESS_APP, NEW_ACCESSIBILITY_SERVICE, NEW_DEVICE_ADMIN, OVERLAY) }
        val money = types.any { it in setOf(PAYEE_NUMBER_CHANGE, PAYEE_NEW_DESTINATION, PAYEE_IMPERSONATION, PAYMENT_ASK, FAKE_RECEIPT) }
        val request = money || signs.any { it.type in RiskLinks.mail || it.type in RiskLinks.messages ||
            it.type in setOf(FLAGGED_CALL, RISKY_LINK, DEEPFAKE_VOICE) }
        val pinned = focus?.pairIds?.takeUnless { checking || intent == Intent.ANOTHER }
        val linked = comparison ?: if (pinned != null && !entry.privateReview) {
            ChannelContext.latest(current, ids, pinned)
        } else if (!entry.privateReview && !entry.urgent && (match == null || match.pattern == StoryPatterns.REPEATED_SITE))
            ChannelContext.latest(current, ids) else null
        if (pinned != null && linked == null && intent in setOf(Intent.WHY, Intent.NEXT))
            return reply("I can no longer confirm both warnings. Ask me to compare your alerts again.")
        val evidence = when {
            linked != null -> linked.explanation
            match?.pattern == StoryPatterns.REPEATED_SITE -> "An email and a message were flagged for links to the same site. They may be copies. I can't verify who sent them."
            match?.pattern == StoryPatterns.REMOTE_ACCESS -> "A flagged contact and a phone change occurred close together. I can't tell who authorized the change."
            match?.pattern == StoryPatterns.PHISHING -> "I found a flagged message or email, a risky link and another warning in the same case. That doesn't establish that you opened the link."
            else -> {
                val trail = signs.takeLast(3).joinToString(", then ") { label(it.type) }
                "The latest signs in this case include $trail. " + if (signs.size == 1) "One warning can't establish a coordinated scam."
                    else "I can't confirm a common cause."
            }
        }
        val step = entry.instruction ?: linked?.step ?: when {
            remote -> "If someone is guiding you, end the call. Review recent app access before using this phone for payments."
            money -> "Pause the payment. Confirm the recipient using a number you already trust."
            request -> "Pause the request. Check it through the official app or a number you already trust."
            else -> "Open the case and review the flagged change before clearing it."
        }
        val ask = !entry.privateReview && request && intent in setOf(Intent.CHANNELS, Intent.CHECK, Intent.LATEST, Intent.NEXT, Intent.UNEXPECTED)
        val words = when (intent) {
            Intent.FORECAST, Intent.REPEAT -> error("Handled above")
            Intent.PRIORITY, Intent.ANOTHER -> {
                val more = if (outstanding>0) " Say ‘next alert’ for another case." else ""
                "${entry.reason} $evidence $step$more"
            }
            Intent.CHANGE -> {
                val old=focus?.evidenceIds.orEmpty()
                val new=signs.filterNot { it.eventId in old }
                when {
                    old.isEmpty() -> "I don't have the earlier findings to compare."
                    new.isNotEmpty() -> "This case now includes "+new.takeLast(3).joinToString(", then ") { label(it.type) }+". "+step
                    old!=ids -> "Some earlier findings are no longer part of the current review. $step"
                    else -> "I see no new findings in this case since our last check."
                }
            }
            Intent.CHANNELS -> "$evidence $step"
            Intent.CHECK, Intent.LATEST -> (if (current.size > 1) "I found ${current.size} open cases. Here’s one to review. " else "") + "$evidence $step"
            Intent.WHY -> "${entry.reason} $evidence Open the case to see the original findings in order."
            Intent.NEXT, Intent.UNEXPECTED -> step
            Intent.EXPECTED -> "I'll leave the warning in place. If you recognize every step, you can confirm it in the case."
            Intent.NO -> "Keep it paused. $step"
            Intent.PAID -> "Contact your bank or wallet provider immediately through a trusted channel. Report the payment and ask whether it can be reversed."
            Intent.SHARED -> "Use a trusted device to secure the affected account through its official service. Change the password and review active sessions."
            Intent.EXPOSED -> "Contact the affected provider immediately from a trusted device. Tell them what you approved or shared. You can say ‘I paid’ or ‘I shared a code’."
        } + if (ask) " Have you already paid, shared a code or approved a request?" else ""
        val answer=reply(words, Turn(story.id, if (checking) now else requireNotNull(focus).started, ask && !entry.privateReview,
            reviewed=(visited+story.id).distinct(),evidenceIds=ids,
            pairIds=linked?.let { setOf(it.first.eventId,it.last.eventId) }))
        return if (!entry.privateReview) answer else answer.copy(quoted=true,
            spoken="There's a private warning. Review it on screen when you're in a safe place.")
    }

    private fun label(type: SignalType) = when (type) {
        in RiskLinks.mail -> "a flagged email"
        in RiskLinks.messages -> "a flagged message"
        FLAGGED_CALL -> "a flagged call"
        RISKY_LINK -> "a risky link"
        DEEPFAKE_VOICE -> "a possible synthetic voice"
        NEW_ACCESSIBILITY_SERVICE, NEW_DEVICE_ADMIN, NEW_NOTIFICATION_LISTENER -> "a new app permission"
        REMOTE_ACCESS_APP -> "a remote access app"
        PAYEE_NUMBER_CHANGE, PAYEE_NEW_DESTINATION, PAYEE_IMPERSONATION -> "a payee warning"
        FAKE_RECEIPT -> "a questionable receipt"
        PAYMENT_ASK -> "a payment request"
        else -> "a " + type.name.lowercase().replace('_', ' ') + " warning"
    }
}
