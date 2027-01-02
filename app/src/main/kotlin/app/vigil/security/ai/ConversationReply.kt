package app.vigil.security.ai

import app.vigil.security.knowledge.AnswerCard
import app.vigil.security.voice.spokenWordsOf
import app.vigil.security.voice.speakable
import app.vigil.security.update.UpdateState

/** Local dialogue state. It contains only vetted guide content or a topic, never an executable request. */
internal object ConversationReply {
    data class Guide(val card: AnswerCard, val step: Int = -1, val sign: Int = -1, val showingSigns: Boolean = false)
    const val UPDATE = "ShieldLark update help"
    private fun words(input: String): String {
        if (input.length > 140 || '\n' in input || ':' in input || '"' in input) return ""
        return spokenWordsOf(input).removePrefix("hey vigil ").removePrefix("vigil ").removeSuffix(" please")
    }

    fun smallTalk(input: String, previous: Answer?): String? {
        val q = words(input)
        return when (q) {
            "how are you", "how are you doing", "hi how are you", "hello how are you", "how are you today" ->
                if (previous?.text == "I'm here and ready to talk. How's your day going?") "I'm here. What's on your mind?"
                else "I'm here and ready to talk. How's your day going?"
            "can we talk", "can i talk to you", "lets talk", "lets chat", "i just want to talk", "i need someone to talk to" ->
                "Of course. What's been on your mind?"
            "im worried", "im scared", "im stressed", "im frustrated", "im upset", "i had a bad day", "not so good" ->
                "That sounds tough. What happened?"
            "im fine", "im good", "pretty good", "good thanks", "fine thanks", "great thanks" ->
                if (previous?.source == Companion.SOURCE && previous.text.endsWith("How's your day going?"))
                    "Good to hear. What would you like to talk about?" else null
            "thanks", "thank you", "thanks vigil", "thank you vigil", "thanks a lot", "that helped", "that makes sense" ->
                if (previous?.text == "You're welcome.") "Anytime." else "You're welcome."
            "you keep repeating yourself", "you already said that", "youre repeating yourself" ->
                "I repeated myself. Which part should we go deeper into?"
            else -> null
        }
    }

    fun guide(input: String, last: Answer?): Answer? {
        if (last == null || last.quoted || last.stopped || last.action != null || last.runNow) return null
        val prior = last.guideProgress ?: last.card?.let { Guide(it) } ?: return null
        val card = prior.card
        val q = words(input)
        val more = q in setOf("more","go on","keep going","continue","tell me more","another one")
        val signs = q in setOf("why","why is that","what are the signs","what should i look for","how can i tell","what else should i look for") ||
            (more && prior.showingSigns)
        val next = q in setOf("what now","what next","what should i do","what do i do first","what should i do first","what should i do next","next","next step","then what","and then","i did that","ive done that","done")
        val short = q in setOf("short version","keep it short","in short","sum it up","what does that mean","explain it simply")
        if (!more && !signs && !next && !short) return null
        if (q in setOf("done","i did that","ive done that") && prior.step < 0) return null
        val state = when {
            short -> prior
            signs -> prior.copy(sign = prior.sign+1, showingSigns = true)
            else -> prior.copy(step = prior.step+1, showingSigns = false)
        }
        val text = when {
            short -> card.summary
            signs -> card.signs.getOrNull(state.sign) ?: if (state.sign == 0) card.summary else "That's the last warning sign in this guide. You can ask what to do next."
            else -> card.steps.getOrNull(state.step) ?: "That's all the steps in this guide. What part of your situation is still unclear?"
        }
        if (text.isBlank()) return null
        return Answer(AiAssistant.KNOWLEDGE_SOURCE,text,last.route,spoken=speakable(text),guideProgress=state)
    }

    fun updateQuestion(input: String, last: Answer?): Boolean {
        val q = words(input)
        return q in setOf("vigil wont update","i cant update vigil","vigil isnt updating","why wont vigil update",
            "my update isnt working","the update isnt working","i tap update but nothing","i tapped update and nothing happened",
            "how do i update vigil","why is vigil not updating","what version of vigil do i have") ||
            (last?.source == UPDATE && q in setOf("yes","yes i see it","yes there is","nothing","nothing happens","its not working","still nothing","what now",
                "what next","in settings","in the app apk settings","in the app","how","how do i do that","how do i pair","why"))
    }

    fun updateHelp(version: String, configured: Boolean, state: UpdateState, follow: Boolean): Answer {
        val text = when (state) {
            is UpdateState.Available -> "You're on $version. Version ${state.m.versionName} is available. Tap Update in Settings, then watch the download progress."
            is UpdateState.Downloading -> "The download is at ${(state.progress*100).toInt()}%. Keep your connection active while ShieldLark checks the file."
            is UpdateState.Ready -> "The update is ready. Open Updates and tap Install now."
            is UpdateState.NeedsPermission -> "Android is waiting for permission. Open Updates and tap Allow and install to review it."
            is UpdateState.Confirm -> "Android needs your confirmation. Tap Open installer in Updates."
            UpdateState.Checking -> "I'm checking for a newer version. The result will appear in Updates."
            UpdateState.Installing -> "Android is preparing the installation. Look for a confirmation window."
            UpdateState.UpToDate -> "You're on $version. The last check found no newer release on this channel."
            else -> when {
                !configured && follow -> "In the admin console, choose Signed Android releases, then Pair phone. Enter the code only on the phone's Updates screen."
                !configured -> "You're on $version. There's no update channel connected. Is there a Pair phone button in Settings under Updates?"
                follow -> "Look under Status in Updates. What does it say after you tap Check now?"
                state is UpdateState.Error -> "You're on $version. The update hit an error. What does Status say in Settings under Updates?"
                else -> "You're on $version. Open Settings, then Updates, and tap Check now. What appears under Status?"
            }
        }
        return Answer(UPDATE,text,"updates",spoken=text)
    }
}
