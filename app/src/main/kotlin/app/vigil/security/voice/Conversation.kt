package app.vigil.security.voice

import java.text.Normalizer
import java.util.Locale

/*
 * The rules of the spoken conversation on the home orb, with nothing from Android in them, so they can be tested.
 * VoiceTalk carries out what these functions decide.
 */

enum class Phase { IDLE, SPEAKING, LISTENING, THINKING }

data class TalkState(val phase: Phase = Phase.IDLE, val listenAfter: Boolean = false, val questions: Int = 0)

sealed interface TalkEvent {
    /** [say] is the greeting. Without [listenAfter] the conversation ends when it has been said. */
    data class Start(val say: String, val listenAfter: Boolean) : TalkEvent
    data object Spoken : TalkEvent
    data class Heard(val text: String) : TalkEvent
    data object Silence : TalkEvent
    data class Answered(val say: String) : TalkEvent
    /** The first words of an answer are ready while the rest is still being worked out. The voice has started by itself. */
    data object Begun : TalkEvent
    data object Stop : TalkEvent
    /** "Hey Vigil": listened to at once, with nothing said first. */
    data object Called : TalkEvent
    /** The person talked or tapped over Vigil, or while it was still working on the answer. */
    data object Interrupt : TalkEvent
    /** What seemed to be the person was only an echo or a noise: [say] is the rest of the reply. */
    data class Resume(val say: String) : TalkEvent
}

sealed interface TalkAction {
    data class Say(val text: String) : TalkAction
    data object Listen : TalkAction
    data class Ask(val text: String) : TalkAction
    data object End : TalkAction
}

object Conversation {
    /** A conversation nobody ends still ends. */
    const val MAX_QUESTIONS = 200

    /** An event that does not belong to the current phase is late news from a step already left behind, and is ignored. */
    fun step(s: TalkState, e: TalkEvent, goodbye: String = "Goodbye.", continuous: Boolean = true): Pair<TalkState, TalkAction?> {
        val same = s to null
        val end = TalkState() to TalkAction.End
        return when (e) {
            is TalkEvent.Start -> if (s.phase != Phase.IDLE) same else TalkState(Phase.SPEAKING, e.listenAfter) to TalkAction.Say(e.say)
            TalkEvent.Called -> if (s.phase != Phase.IDLE) same else TalkState(Phase.LISTENING, true) to TalkAction.Listen
            TalkEvent.Begun -> if (s.phase != Phase.THINKING) same else s.copy(phase = Phase.SPEAKING, listenAfter = continuous && s.questions < MAX_QUESTIONS) to null
            TalkEvent.Interrupt -> if (s.phase != Phase.SPEAKING && s.phase != Phase.THINKING) same
                else s.copy(phase = Phase.LISTENING, listenAfter = true) to TalkAction.Listen
            is TalkEvent.Resume -> if (s.phase != Phase.LISTENING) same else s.copy(phase = Phase.SPEAKING, listenAfter = s.listenAfter && (s.questions == 0 || continuous)) to TalkAction.Say(e.say)
            TalkEvent.Stop -> if (s.phase == Phase.IDLE) same else end
            TalkEvent.Spoken -> when {
                s.phase != Phase.SPEAKING -> same
                s.listenAfter -> s.copy(phase = Phase.LISTENING) to TalkAction.Listen
                else -> end
            }
            is TalkEvent.Heard -> when {
                s.phase != Phase.LISTENING -> same
                e.text.isBlank() -> end
                isGoodbye(e.text) -> s.copy(phase = Phase.SPEAKING, listenAfter = false) to TalkAction.Say(goodbye)
                else -> s.copy(phase = Phase.THINKING, questions = s.questions + 1) to TalkAction.Ask(e.text.trim())
            }
            TalkEvent.Silence -> if (s.phase != Phase.LISTENING) same else end
            is TalkEvent.Answered -> if (s.phase != Phase.THINKING) same
                else s.copy(phase = Phase.SPEAKING, listenAfter = continuous && s.questions < MAX_QUESTIONS) to TalkAction.Say(e.say)
        }
    }

    private val ENDINGS = setOf(
        "stop", "stop listening", "stop talking", "goodbye", "good bye", "bye", "bye bye", "thats all", "that is all", "im done",
        "para", "parar", "detente", "alto", "basta", "deja de escuchar", "adios", "hasta luego", "eso es todo", "terminar", "chao",
    )
    private val POLITE = setOf("shieldlark", "vigil", "please", "ok", "okay", "thanks", "por", "favor", "gracias")

    /** Only a whole utterance ends the talk: "how do I stop spam calls" is a question. */
    fun isGoodbye(said: String): Boolean {
        val words = Normalizer.normalize(said.lowercase(Locale.ROOT), Normalizer.Form.NFD)
            .replace(Regex("\\p{Mn}+|['’]"), "").split(Regex("[^\\p{L}\\p{N}]+")).filter { it.isNotEmpty() && it !in POLITE }
        return words.joinToString(" ") in ENDINGS
    }
}
