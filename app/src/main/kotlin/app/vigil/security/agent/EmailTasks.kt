package app.vigil.security.agent

import app.vigil.security.agent.AgentText.t
import app.vigil.security.ai.phone.PhoneCommand
import app.vigil.security.ai.phone.PhoneCommands

/*
 * Things done to the email that is open in the person's mail app, read from their own words by fixed rules (English and
 * Spanish). Nothing written in an email is ever given to these rules, so an email cannot ask for anything.
 */

sealed interface MailAction {
    /** A button the mail app itself offers. */
    enum class Press : MailAction { DELETE, ARCHIVE, UNSUBSCRIBE, SPAM, UNREAD, STAR, SEND }
    /** Writes [text] in a reply. Sending stays with the person. */
    data class Reply(val text: String) : MailAction
    /** Starts a forward and fills in [to]. Sending stays with the person. */
    data class Forward(val to: String) : MailAction
    data class Search(val query: String) : MailAction
    /** Say what the open email says. */
    data object Read : MailAction
}

sealed interface MailCommand {
    /** [app] is "gmail", "outlook" or "yahoo" when the person named one. */
    data class Steps(val actions: List<MailAction>, val app: String = "") : MailCommand
    /** An email task the rules can't do reliably: it needs a planner that can look and think. */
    data object Hard : MailCommand
}

object EmailTasks {
    private fun rx(p: String) = Regex("^(?:$p)$", RegexOption.IGNORE_CASE)

    private const val THIS = "(?:(?:this|the(?: (?:open|current))?) (?:e-?mail|mail|message)|(?:este|el) (?:correo|mensaje|e-?mail)(?: (?:abierto|actual))?)"
    private const val PRESS_END = THIS
    private val PRESSES: List<Pair<MailAction.Press, Regex>> = listOf(
        MailAction.Press.DELETE to rx("(?:delete|trash|remove|bin|borra|elimina) $PRESS_END"),
        MailAction.Press.ARCHIVE to rx("(?:archive|archiva) $PRESS_END"),
        MailAction.Press.UNSUBSCRIBE to rx("unsubscribe(?: me)?(?: from)? (?:$THIS|this (?:sender|list|newsletter))|(?:anula|cancela) (?:la|mi) suscripci[oó]n (?:de|a) $THIS|(?:date|dame) de baja de $THIS"),
        MailAction.Press.SPAM to rx("(?:mark|report) $THIS (?:as )?(?:spam|junk|phishing)|(?:marca|denuncia|reporta) $THIS como (?:spam|correo no deseado)"),
        MailAction.Press.UNREAD to rx("mark $THIS (?:as )?unread|marca $THIS como no le[ií]do"),
        MailAction.Press.STAR to rx("(?:star|flag) $THIS|(?:destaca|marca con estrella) $THIS"),
        MailAction.Press.SEND to rx("(?:send|env[ií]a|manda) $THIS"),
    )
    private const val SAY = "(?:\\s*:\\s*|\\s+(?:saying|that says|and say|diciendo|que diga)\\s+)"
    private val REPLY = rx("(?:(?:(?:hey|ok|okay)[, ]+)?(?:vigil[, ]+)?(?:please[, ]+|por favor[, ]+)?(?:(?:can|could) you (?:please )?)?)(?:(?:reply|respond|write back)(?: to (?:$THIS|this|it))?|(?:responde|contesta)(?: a (?:$THIS|esto))?)$SAY(.+)")
    private val FORWARD = rx("(?:forward|reenv[ií]a) (?:$THIS|this) (?:to|a) (.{2,80})")
    private val READ = rx("(?:read|summari[sz]e|sum up|explain) (?:me )?$THIS|what (?:does|is) $THIS (?:say|saying|about)|(?:lee|resume|res[uú]meme|explica) $THIS|qu[eé] dice $THIS")
    private val SEARCH = rx("(?:search (?:in )?(gmail|outlook|yahoo(?: mail)?) for (.+)|busca en (gmail|outlook|yahoo) (.+))")
    private val IN_APP = Regex("(?i) (?:in|on|en) (?:the |my )?(gmail|outlook|yahoo)(?: mail| app)?$")
    private val JOIN = Regex("(?i)(?:,? and then |,? and |,? then |,? y luego |,? y )(?=(?:delete|trash|archive|archiva|unsubscribe|mark|report|star|flag|borra|elimina|marca|destaca|anula|cancela)\\b)")

    private const val MAIL = "(?:e-?mails?|mails?|inbox|correos?|bandeja de entrada|newsletters?|bolet[ií]n(?:es)?)"
    private const val DO = "(?:delete|trash|remove|archive|unsubscribe|forward|reply|respond|send|move|mark|label|clean(?: up| out)?|clear(?: out)?|organi[sz]e|sort|tidy|block|borra|elimina|archiva|reenv[ií]a|responde|env[ií]a|mueve|marca|etiqueta|limpia|organiza|ordena|bloquea)"
    private val HARD_START = Regex("(?i)^$DO\\b.*\\b$MAIL\\b|^unsubscribe\\b|^(?:vac[ií]a|empty) .*\\b$MAIL\\b")
    private val HARD_CHAIN = Regex("(?i)\\b$MAIL\\b.*(?:\\band\\b|\\bthen\\b|\\by\\b|\\bluego\\b) (?:then )?$DO\\b")
    private val QUESTION = Regex("(?i)^(?:how|why|when|is|are|does|did|should|can i|c[oó]mo|por qu[eé]|es|no|don'?t|do not|never)\\b")

    fun parse(said: String): MailCommand? {
        if (said.length > 500 || '\n' in said.trim()) return null
        var t = Understand.clean(said)
        if (t.isEmpty() || QUESTION.containsMatchIn(t)) return null
        SEARCH.matchEntire(t)?.let { m ->
            val (a, q, b, c) = m.destructured
            return MailCommand.Steps(listOf(MailAction.Search(q.ifEmpty { c }.trim())), a.ifEmpty { b }.lowercase().removeSuffix(" mail"))
        }
        // The words of a reply are the person's text, not more commands, and may name an app.
        // From the words as said: a "thanks" or "gracias" at the end belongs to the reply.
        REPLY.matchEntire(said.trim())?.let { return MailCommand.Steps(listOf(MailAction.Reply(it.groupValues[1].trim()))) }
        val app = IN_APP.find(t)?.groupValues?.get(1)?.lowercase().orEmpty()
        t = IN_APP.replace(t, "")
        FORWARD.matchEntire(t)?.let { m ->
            val to = m.groupValues[1].trim()
            return if (Regex("(?i)\\b(and|then|y|luego)\\b").containsMatchIn(to)) MailCommand.Hard else MailCommand.Steps(listOf(MailAction.Forward(to)), app)
        }
        if (READ.matches(t)) return MailCommand.Steps(listOf(MailAction.Read), app)
        val pieces = JOIN.split(t)
        // "unsubscribe and delete this email": a piece that only has its verb takes the object of the last one.
        val subject = Regex("(?i)$THIS$").find(pieces.last())?.value
        val presses = pieces.map { piece ->
            val whole = if (subject != null && ' ' !in piece.trim()) "${piece.trim()} $subject" else piece.trim()
            PRESSES.firstOrNull { it.second.matches(whole) }?.first
        }
        if (presses.all { it != null }) return MailCommand.Steps(presses.filterNotNull(), app)

        // What is left: the older commands keep reading and drafting; anything else done to mail needs a planner.
        val older = PhoneCommands.parse(said)
        if (older is PhoneCommand.Draft) return null
        if (HARD_CHAIN.containsMatchIn(t)) return MailCommand.Hard
        return if ((older == null || older is PhoneCommand.Yours) && HARD_START.containsMatchIn(t)) MailCommand.Hard else null
    }

    /** The words on the buttons of Gmail, Outlook and Yahoo Mail, in English and Spanish. A button must say exactly this. */
    val LABELS: Map<MailAction.Press, Set<String>> = mapOf(
        MailAction.Press.DELETE to setOf("delete", "move to trash", "eliminar", "borrar"),
        MailAction.Press.ARCHIVE to setOf("archive", "archivar"),
        MailAction.Press.UNSUBSCRIBE to setOf("unsubscribe", "anular suscripción", "cancelar suscripción", "anular la suscripción", "cancelar la suscripción"),
        MailAction.Press.SPAM to setOf("report spam", "mark as spam", "move to junk", "report junk", "marcar como spam", "denunciar spam", "informar de spam"),
        MailAction.Press.UNREAD to setOf("mark unread", "mark as unread", "marcar como no leído", "marcar como no leídos"),
        MailAction.Press.STAR to setOf("add star", "star", "not starred", "flag", "destacar", "añadir estrella"),
        MailAction.Press.SEND to setOf("send", "enviar"),
    )
    internal val REPLY_LABELS = setOf("reply", "responder")
    internal val FORWARD_LABELS = setOf("forward", "reenviar")
    internal val MORE_LABELS = setOf("more options", "more", "más opciones", "más")
}

/**
 * Carries out [actions] in the mail app [pkg], one look at the screen at a time. It presses only buttons with exactly the
 * expected words, and gives up rather than guess. [AgentLoop] still checks every step, so delete, unsubscribe and send
 * wait for the person's tap.
 */
class EmailPlanner(private val actions: List<MailAction>, private val pkg: String, private val appName: String) : Planner {
    private var index = 0
    private var opened = false
    private var pressed = false
    private var searched = false
    private var moreTried = false
    private var scrolled = false
    private var asking: Set<String>? = null

    private companion object { val CANCEL = setOf("cancel", "cancelar") }

    override suspend fun next(goal: String, screen: ScreenState?, history: List<String>, memory: Memory): Planned = next(screen)

    fun next(screen: ScreenState?): Planned {
        if (screen?.pkg != pkg) {
            if (opened) return Planned.Cannot(t("I could not open your mail app."))
            opened = true
            return Planned.Next(AgentStep.OpenApp(appName))
        }
        // Gmail and Outlook ask again before unsubscribing or reporting: that second button needs its own tap.
        asking?.let { labels ->
            asking = null
            val again = screen.nodes.filter { it.clickable && it.text.trim().lowercase() in labels }
            if (again.size == 1 && screen.nodes.any { it.clickable && it.text.trim().lowercase() in CANCEL }) return Planned.Next(AgentStep.Tap(again[0].id))
        }
        val action = actions.getOrNull(index) ?: return Planned.Next(AgentStep.Done(done()))
        return when (action) {
            is MailAction.Press -> EmailTasks.LABELS.getValue(action).let { labels ->
                press(screen, labels) { index++; if (action != MailAction.Press.SEND) asking = labels }
            }
            is MailAction.Reply -> if (!pressed) press(screen, EmailTasks.REPLY_LABELS, atEnd = true) { pressed = true }
                else type(screen, action.text, Regex("(?i)compose|body|message|write|reply|redactar|escrib|mensaje"), last = true)
            is MailAction.Forward -> if (!pressed) press(screen, EmailTasks.FORWARD_LABELS, atEnd = true) { pressed = true }
                else type(screen, action.to, Regex("(?i)^(to|para)\\b"), last = false)
            is MailAction.Search -> if (!searched) {
                val box = screen.nodes.firstOrNull { (it.clickable || it.editable) && Regex("(?i)^(search|buscar)\\b").containsMatchIn(it.text.trim()) }
                    ?: return Planned.Cannot(t("I cannot find the search box. Open the inbox and ask again."))
                searched = true
                if (box.editable) next(screen) else Planned.Next(AgentStep.Tap(box.id))
            } else {
                val box = screen.nodes.firstOrNull { it.editable } ?: return Planned.Cannot(t("I cannot find the search box. Open the inbox and ask again."))
                index++
                Planned.Next(AgentStep.Type(box.id, action.query))
            }
            // Reading is done by the caller once the mail app is in front.
            MailAction.Read -> Planned.Next(AgentStep.Done(""))
        }
    }

    /** [atEnd]: the button sits under the message, so scrolling is tried before the menu. */
    private fun press(screen: ScreenState, labels: Set<String>, atEnd: Boolean = false, pressedIt: () -> Unit): Planned {
        fun find(words: Set<String>) = screen.nodes.filter { it.clickable && !it.editable && it.text.trim().lowercase() in words }
        val found = find(labels)
        if (found.size == 1) {
            pressedIt(); moreTried = false; scrolled = false
            return Planned.Next(AgentStep.Tap(found[0].id))
        }
        // Two buttons with the same words could be one from the app and one written in the email.
        if (found.size > 1) return Planned.Cannot(t("There is more than one such button on the screen, so I did not press any. Tap the right one yourself."))
        val more = find(EmailTasks.MORE_LABELS).firstOrNull()?.takeUnless { moreTried }
        if (atEnd && !scrolled) { scrolled = true; return Planned.Next(AgentStep.Scroll(true)) }
        if (more != null) { moreTried = true; return Planned.Next(AgentStep.Tap(more.id)) }
        if (!scrolled) { scrolled = true; return Planned.Next(AgentStep.Scroll(true)) }
        return Planned.Cannot(t("I cannot find that button. Open the email in your mail app and ask again."))
    }

    private fun type(screen: ScreenState, text: String, hint: Regex, last: Boolean): Planned {
        val boxes = screen.nodes.filter { it.editable }
        val box = boxes.firstOrNull { hint.containsMatchIn(it.text) } ?: (if (last) boxes.lastOrNull() else boxes.firstOrNull())
            ?: return Planned.Cannot(t("I cannot find where to type."))
        index++; pressed = false
        return Planned.Next(AgentStep.Type(box.id, text))
    }

    /** What to tell the person once every step has worked. */
    fun done(): String = when (actions.lastOrNull()) {
        is MailAction.Reply -> t("Your reply is typed. Nothing was sent. Check it and tap Send.")
        is MailAction.Forward -> t("The forward is started. Nothing was sent. Check the address and tap Send.")
        is MailAction.Search -> t("I typed the search. Tap the search key on your keyboard.")
        else -> t("Done. Check your mail app.")
    }
}
