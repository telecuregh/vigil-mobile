package app.vigil.security.ai.phone

import android.Manifest
import android.content.Context
import app.vigil.security.ai.Answer
import app.vigil.security.edition.Edition
import app.vigil.security.license.Licensing
import java.time.LocalDate
import java.time.ZoneId

/** Direct, read-only inbox answers. No alert records, model calls or outgoing actions. */
internal object InboxReader {
    data class Query(val email: Boolean, val sms: Boolean, val from: String, val about: String,
                     val unread: Boolean, val today: Boolean, val limit: Int)
    private const val CHANNEL = "(?:e-?mails?|mail|inbox|sms(?: messages?)?|texts?|text messages?)"
    private const val VERB = "(?:get(?: me)?|fetch|retrieve|read(?: me| out)?|show(?: me)?|check|tell me about|summari[sz]e|what(?:'s| is) in|what are|do i have|did i (?:get|receive)|what did i (?:get|receive) in|any|what about|look at|go through)"
    private const val WHICH = "(?:(?:my|the|any|a|an|new|actual|real|latest|last|most recent|recent|unread|full|whole|all|of) )*"
    private val request = Regex("^(?:$VERB )?$WHICH($CHANNEL(?: (?:and|&) (?:my )?$CHANNEL)?)" +
        "(?: from (.+?))?(?: (?:about|regarding|mentioning) (.+?))?(?: (?:from )?(today))?" +
        "(?: (?:to me|in full|out loud|aloud|not (?:the )?alerts?))?$")
    private val received = Regex("^what ($WHICH$CHANNEL) (?:did i (?:get|receive)|have i received|came in)( today)?$")
    private val says = Regex("^what (?:does|did|do) (.+) say$")
    private val explicitSms = Regex("""\b(?:sms|texts?|texted)\b""")
    fun parse(raw: String): Query? {
        if (raw.length > 180 || raw.any { it == '\n' || it == '\r' || it == ':' }) return null
        val cleaned = PhoneCommands.clean(raw).lowercase().replace(", not ", " not ")
        val q = says.matchEntire(cleaned)?.let { "read " + it.groupValues[1] }
            ?: received.matchEntire(cleaned)?.let { "read " + it.groupValues[1] + it.groupValues[2] }
            ?: cleaned
        if (q.startsWith("from ") || q.contains("yesterday")) return null
        val m = request.matchEntire(q) ?: return when (val c = PhoneCommands.parse(q)) {
            is PhoneCommand.ReadMail -> Query(true, false, c.from, c.about, c.unread, c.today, 5)
            is PhoneCommand.ReadMessages -> if (explicitSms.containsMatchIn(q))
                Query(false, true, c.from, c.about, false, c.today, 5) else null
            else -> null
        }
        val (noun, sender, topic, day) = m.destructured
        val mail = "mail" in noun || "inbox" in noun
        val sms = "sms" in noun || "text" in noun
        val one = noun in setOf("email","e-mail","text","text message","sms message") ||
            Regex("""\b(latest|last|most recent)\b""").containsMatchIn(q)
        return Query(mail, sms, sender.takeUnless { it == "today" }.orEmpty(), topic, "unread" in q.split(' '),
            day.isNotBlank() || sender == "today", if (one) 1 else 5)
    }

    fun render(q: Query, items: List<Found>, since: Long): String {
        val selected = Matching.filter(items, q.from, q.about, q.unread, since).take(q.limit)
        if (selected.isEmpty()) return "No matching new messages in the last 24 hours."
        val hidden = "This contains a code or password. Open the original to read it."
        val date = java.text.SimpleDateFormat("MMM d, h:mm a", java.util.Locale.getDefault())
        return selected.joinToString("\n\n") { msg ->
            val sender = listOf(msg.from, msg.address).filter { it.isNotBlank() }.distinct().joinToString(" · ")
            val secret = Privately.holdsSecret(msg.body) || Privately.holdsSecret(msg.subject)
            buildString {
                appendLine("From " + Privately.snippet(sender, 180, hidden).ifBlank { "unknown sender" })
                appendLine(Privately.snippet(msg.where, 160, hidden) + " · " + date.format(java.util.Date(msg.at)))
                if (!secret && msg.subject.isNotBlank()) appendLine(Privately.snippet(msg.subject, 200, hidden))
                if (secret) append(hidden)
                else {
                    if (msg.body.isNotBlank()) {
                        val reading = app.vigil.security.email.MailIntent.read(msg.subject + "\n" + msg.body, sms = msg.where == "SMS")
                        appendLine(reading.purpose + " · " + reading.action)
                        appendLine()
                    }
                    val limit = if (q.limit == 1) 12000 else 1200
                    val words = Privately.snippet(msg.body, limit, hidden)
                    append(words.ifBlank { "No readable text. Open the original to check attachments." })
                    if (words.endsWith("…")) append("\nOpen the original to continue reading.")
                }
            }
        }
    }

    fun answer(ctx: Context, q: Query): Answer {
        val sections = mutableListOf<String>()
        val updates = mutableListOf<String>()
        fun report(label: String, items: List<Found>, since: Long): String {
            val matches = Matching.filter(items, q.from, q.about, q.unread, since)
            updates += when (matches.size) {
                0 -> "I didn't find any matching new ${label}s."
                1 -> "I found one matching $label."
                else -> "I found ${matches.size} matching ${label}s."
            }
            return render(q, matches, since)
        }
        var route: String? = null
        var button: PhoneAction? = null
        val since = if (q.today) LocalDate.now().atStartOfDay(ZoneId.systemDefault()).toInstant().toEpochMilli() else 0L
        if (q.email) {
            val message = if (!Licensing.has(Licensing.Feature.EMAIL)) {
                route = "license"
                "Reading email needs a plan with email protection."
            } else {
                val result = runCatching { PhoneSources.mail(ctx, bodies = true) }.getOrNull()
                route = "email"
                when {
                    result == null -> "I couldn't open your inbox. Check Email protection."
                    result.accounts == 0 -> "Connect a mailbox in Email protection to read your email."
                    result.failed.size == result.accounts -> "I couldn't reach your mailbox. Check the connection in Email protection."
                    else -> report("email", result.items, since) +
                        (if (result.failed.isEmpty()) "" else "\nCould not read: " + result.failed.joinToString()) +
                        "\nChecked up to 40 recent emails per inbox."
                }
            }
            if (updates.isEmpty()) updates += message
            sections += "Email\n$message"
        }
        if (q.sms) {
            val before = updates.size
            val message = when {
                !Edition.FULL -> "This edition cannot read stored SMS."
                !PhoneSources.has(ctx, Manifest.permission.READ_SMS) -> {
                    button = PhoneAction(ActionKind.APP_SETTINGS, "Open ShieldLark permissions")
                    "Allow SMS in Android settings to read your texts."
                }
                else -> runCatching { report("text", PhoneSources.texts(ctx), since) }.getOrElse { "I couldn't read your SMS inbox." }
            }
            if (updates.size == before) updates += message
            sections += "SMS\n$message"
        }
        val source = when {
            q.email && q.sms -> "Your inbox"
            q.email -> "Your email inbox"
            else -> "Your SMS inbox"
        }
        return Answer(source, sections.joinToString("\n\n"), route = route, quoted = true, verbatim = true,
            action = button, spoken = updates.joinToString(" "))
    }
}
