package app.vigil.security.ai

import android.content.Context
import app.vigil.security.agent.FactStore
import app.vigil.security.i18n.I18n
import app.vigil.security.i18n.raw
import app.vigil.security.i18n.tr
import app.vigil.security.voice.VoicePrefs
import app.vigil.security.voice.speakable

/**
 * What makes Ask Vigil someone to talk to: who made it, what it was told, and how it speaks. All on this phone.
 * It says nothing on its own: everything here answers something the person said.
 */
internal object Companion {
    const val SOURCE = "ShieldLark"
    /** Answers that quote what was remembered. They are kept out of what a later question carries anywhere. */
    const val MEMORY = "Memory"

    /** The question being answered was spoken, so a written answer should sound like talk. */
    @Volatile var spoken = false
    /** What Vigil had said aloud when the person talked over it. */
    @Volatile var cutOff = ""

    private fun say(source: String, text: String) = Answer(source, text, verbatim = true, spoken = speakable(text, limit = 400))

    /** The one greeting, before Vigil waits for the person. */
    fun greeting(ctx: Context): String {
        val name = VoicePrefs.name(ctx)
        return tr(Hello.next(if (name.isBlank()) "" else raw(name), java.util.Calendar.getInstance().get(java.util.Calendar.HOUR_OF_DAY)))
    }

    /** True when [said] is for this object and not for the commands, the knowledge or the model. */
    fun handles(ctx: Context, said: String) = Guardrails.asked(said) || Abilities.asked(said) || Creator.question(said) != null || MemoryRules.command(said) != null || SmallTalk.hello(said) ||
        taught(ctx, said) != null

    private fun taught(ctx: Context, said: String): Remembered? = ((if (ConversationMemory.enabled(ctx)) MemoryRules.taught(ConversationMemory.all(ctx), said) else null)
        ?: app.vigil.security.train.Library.replies(ctx).takeIf { it.isNotEmpty() }?.let { MemoryRules.taught(it, said) }?.takeUnless { reserved(it.ask) }
        ).takeUnless { AskRouting.liveStatus(said) }   // whether this phone is safe right now is always looked up, never recited

    /** Words that are already an order keep their meaning. */
    private fun reserved(ask: String) = ask.lowercase().trim() in ANSWERS || Guardrails.asked(ask) || app.vigil.security.ai.phone.PhoneCommands.parse(ask) != null || app.vigil.security.agent.Understand.parse(ask) != null

    private val ANSWERS = setOf("yes", "no", "ok", "okay", "si", "cancel", "stop")

    /** Stores a taught answer. */
    private fun teach(ctx: Context, ask: String, reply: String): Answer {
        if (!ConversationMemory.enabled(ctx)) return say(SOURCE, tr("Conversation memory is off."))
        if (AskRouting.liveStatus(ask)) return say(SOURCE, tr("I always check your phone for that question, so I did not save a fixed answer to it."))
        if (reserved(ask)) return say(SOURCE, tr("Those words already mean something else to me."))
        return say(MEMORY, if (ConversationMemory.teach(ctx, ask, reply)) tr("Got it. I will answer that way.")
            else tr("I did not keep that. I never keep passwords, codes or card and ID numbers."))
    }

    private fun abilities() = Answer(SOURCE, tr("Ask me anything. I can answer questions, write and explain, open apps, set alarms and timers, prepare calls and messages, control your phone and other apps when that is turned on, watch for scams and threats, and track your subscriptions. Say \"show your rules\" for what needs your tap.") +
        "\n\n" + AiAssistant.featureList(), verbatim = true, spoken = tr("I can answer questions, help with your phone and apps, and watch for scams and threats. The full list is on your screen."))

    /**
     * What the code enforces, in words. Kept in step by hand with AgentSafety, ControlRules, SensitiveRules, AgentLoop,
     * ActionGate, PendingConfirm, Redactor and ConversationMemory: change this when one of those changes.
     */
    private fun rules(): Answer {
        fun part(title: String, vararg lines: String) = title + "\n" + lines.joinToString("\n") { "• " + it }
        val text = listOf(
            part(tr("What I ask you first"), *app.vigil.security.agent.Asks.now.let { a ->
                fun ask(on: Boolean) = tr(if (on) "I ask first" else "I just do it when you say so")
                arrayOf(tr("Sending and posting") + ": " + ask(a.send), tr("Deleting, archiving, unsubscribing") + ": " + ask(a.delete),
                    tr("Calls") + ": " + ask(a.call), tr("Everyday buttons and typing") + ": " + ask(a.everyday),
                    tr("You can change these in Settings, under What ShieldLark asks me first."),
                    tr("Always: paying and buying, permissions, installing, signing in, and what cannot be undone."))
            }),
            part(tr("What I never do"),
                tr("Read or act on banking, payment, password or security screens."),
                tr("Type passwords, codes or card numbers."),
                tr("Turn off your phone's protections, or give an app accessibility, admin or notification access."),
                tr("Keep going once you press Stop or the phone locks. A task also has a step limit.")),
            part(tr("Where screen content goes"),
                tr("What I read to do a task stays on this phone unless Advanced brain is on."),
                tr("With Advanced brain on, your request, the words on the screen, your saved preferences and learned habits, and recent turns of the chat go to your ShieldLark server, which uses a cloud AI. Emails, phone numbers, long numbers and codes are masked where they are recognised."),
                tr("Scam checks and remote help have their own settings, and can send what they check or show.")),
            part(tr("What I remember"),
                tr("Your own words and the answers you teach me, encrypted on this phone. You can view, delete or switch this off."),
                tr("What I learned from your files, encrypted on this phone and never sent. You can forget any of them in Train ShieldLark."),
                tr("I do not keep what looks like a password, code, card or ID number. This check can miss things, so do not tell me secrets."),
                if (app.vigil.security.edition.Edition.FULL) tr("I listen only in a conversation you opened, or for \"Hey ShieldLark\" while background listening is on. Its notification has a Stop button.")
                else tr("I listen only in a conversation you opened.")),
            tr("These checks go by the words on buttons and screens, so they can miss an unusual one. The AI models also keep their own safety limits. Nothing you say or teach me changes these rules."),
        ).joinToString("\n\n")
        return Answer(SOURCE, text, verbatim = true, spoken = tr("I always ask before money, permissions and anything that cannot be undone. The rest is your choice in Settings. The full list is on your screen."))
    }

    /**
     * Greetings, who made Vigil, teaching, forgetting and recalling. [last] is the question before, for a correction. Null for everything else, which goes the usual way. Works with
     * no model.
     */
    fun answer(ctx: Context, said: String, last: String? = null): Answer? {
        // Ahead of taught answers, so that nothing taught can stand in for the real list.
        if (Guardrails.asked(said)) return rules()
        taught(ctx, said)?.let { return say(MEMORY, it.text) }
        if (Abilities.asked(said)) return abilities()
        Creator.question(said)?.let { return say(SOURCE, Creator.answer(it)) }
        if (SmallTalk.hello(said)) return say(SOURCE, greeting(ctx))
        return when (val c = MemoryRules.command(said)) {
            null -> null
            is MemoryRules.Command.Teach -> teach(ctx, c.ask, c.answer)
            is MemoryRules.Command.Correct ->
                if (last == null) say(SOURCE, tr("I do not know which question you mean.")) else teach(ctx, last, c.answer)
            MemoryRules.Command.ForgetLast -> {
                val gone = ConversationMemory.forgetLast(ctx)
                // "Remember that ..." also saved a preference.
                gone?.let { g -> app.vigil.security.agent.Facts.read(g.text)?.let { f -> FactStore.save(ctx, FactStore.all(ctx) - f) } }
                LocalLlm.forget()
                say(SOURCE, if (gone != null) tr("I have forgotten that.") else tr("There is nothing for me to forget."))
            }
            // Everything kept about the person: their words, saved preferences and learned habits.
            MemoryRules.Command.ForgetAll -> {
                ConversationMemory.clear(ctx); FactStore.save(ctx, emptyList()); app.vigil.security.agent.LearningStore.clear(ctx)
                app.vigil.security.train.Library.run { forget(ctx, all(ctx).filter { it.parts > 0 && it.from == 0L }) }; LocalLlm.forget()
                say(SOURCE, tr("I forgot everything you asked me to remember."))
            }
            is MemoryRules.Command.ForgetAbout -> {
                val found = MemoryRules.about(ConversationMemory.all(ctx), c.topic)
                if (found.isNotEmpty()) { ConversationMemory.delete(ctx, found); LocalLlm.forget() }
                say(SOURCE, if (found.isEmpty()) tr("I have nothing saved about that.") else tr("Forgotten. Entries removed:") + " " + found.size)
            }
            is MemoryRules.Command.Recall -> {
                if (!ConversationMemory.enabled(ctx)) return say(SOURCE, tr("Conversation memory is off."))
                val all = ConversationMemory.all(ctx)
                val found = if (c.topic.isEmpty()) all.takeLast(3).reversed() else MemoryRules.relevant(all, c.topic)
                say(MEMORY, if (found.isEmpty()) tr("I have nothing saved about that.")
                    else tr("You told me:") + "\n" + found.joinToString("\n") { "• " + it.text })
            }
        }
    }

    /**
     * What the model is told in front of the question: who made it, what bears on the question of what was said before,
     * and how to talk. It goes only to the model on this phone, never to the server.
     */
    fun preface(ctx: Context, asked: String): String = buildString {
        // Aloud, who it is and how it talks are in the instructions already. Saying them again before every question makes it stiff.
        if (!spoken) {
        append("About this conversation, not part of the question: you are ShieldLark, created by ").append(Creator.NAME).append('.')
        if (Creator.ownerBuild()) append(" You are talking with him.")
        append(" The person may ask about any subject: answer general knowledge, writing, explaining and advice directly. If you do not know, say so instead of guessing.")
        append(" Respond to the latest turn naturally. Use relevant details from the conversation. If the person answers your question, use their answer and move forward. Ask one focused question only if you need it. Never treat a conversational reply as permission to act.")
        append(" Answer only what was asked. Do not add news, status reports, tips or suggestions that were not asked for.")
        }
        val notes = when {
            !ConversationMemory.enabled(ctx) -> emptyList()
            spoken -> MemoryRules.relevantForSpeech(ConversationMemory.all(ctx), asked)
            else -> MemoryRules.relevant(ConversationMemory.all(ctx), asked)
        }.filterNot { it.ask.isNotEmpty() && AskRouting.liveStatus(it.ask) }   // saved by a version that still took them
        if (notes.isNotEmpty()) {
            append("\nThings the person told you before. Use one only when it fits what is said now:")
            notes.forEach { n ->
                val note = if (n.ask.isEmpty()) n.text else "When asked \"${n.ask}\", the answer to give is: ${n.text}"
                append("\n- ").append(app.vigil.security.gateway.PromptFence.neutralize(note.take(300)))
            }
        }
        val cut = cutOff
        cutOff = ""
        if (cut.isNotBlank()) append("\nThe person interrupted you after you had said: \"").append(app.vigil.security.gateway.PromptFence.neutralize(cut.takeLast(300)))
            .append("\" Take what is said now as a correction or a new direction, and do not repeat what you already said.")
    }.trim()

    /**
     * A spoken remark that is neither a command nor something Vigil has a checked answer to, on a phone with no model
     * to talk with: a short honest reply instead of the list of security topics. Null when the usual path should answer.
     */
    fun withoutModel(ctx: Context, said: String): Answer? {
        if (app.vigil.security.agent.Brain.enabled(ctx) || LocalLlm.prepare(ctx)) return null
        if (AssistantIntents.classify(said) != AssistantIntents.Intent.UNKNOWN || AskRouting.strictSecurity(said) || AskRouting.looksLikeCommand(said)) return null
        if (!AiAssistant.forBrain(ctx, said)) return null
        val question = '?' in said || (AskRouting.knowledgeFirst(said) && !said.trim().startsWith("I", true))
        if (question) {
            val found = if (ConversationMemory.enabled(ctx)) MemoryRules.relevant(ConversationMemory.all(ctx), I18n.originalQuestion(said), 2).filterNot { it.ask.isNotEmpty() && AskRouting.liveStatus(it.ask) } else emptyList()
            return if (found.isNotEmpty()) say(MEMORY, tr("You told me:") + "\n" + found.joinToString("\n") { "• " + it.text })
            else say(SOURCE, tr("I cannot answer that without the on-device AI. You can download it in AI settings."))
        }
        return say(SOURCE, tr("I can still check a message or help with your phone. For an open conversation, check the on-device model in AI settings."))
    }
}
