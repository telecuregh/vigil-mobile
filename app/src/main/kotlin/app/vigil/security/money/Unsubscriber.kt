package app.vigil.security.money

import android.content.Context
import app.vigil.security.core.CrashReporter
import app.vigil.security.core.SecureHttp
import app.vigil.security.email.ImapMail
import app.vigil.security.i18n.tr
import app.vigil.security.ml.UrlAnalyzer
import java.net.InetAddress
import java.net.URLDecoder
import java.time.LocalDate
import java.util.Properties
import javax.mail.Message
import javax.mail.Session
import javax.mail.internet.InternetAddress
import javax.mail.internet.MimeMessage
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

/**
 * Takes the person off a mailing list, when they tap Unsubscribe or name the list. Three ways, best first: the one-click request
 * the sender declared for this (RFC 8058, what Gmail's own button uses); the unsubscribe email, sent from the mailbox that gets the
 * list, once the person has seen who gets it and what it says and tapped Send, because the sender wrote those words; and otherwise the sender's page, where the person finishes. Only the address in the mail's own header is ever used, and
 * lists whose mail failed the scam check are never offered: answering those only tells them that somebody reads it.
 */
object Unsubscriber {
    /** An email the sender's header asks for. Shown before it goes out in the person's name. */
    data class Letter(val from: String, val to: String, val subject: String, val body: String)

    sealed interface Result {
        /** Nothing has been sent. [letter] goes out only after the person saw it and tapped Send. */
        data class Review(val letter: Letter) : Result
        /** The sender's computer accepted it, or the email went out. */
        data class Asked(val byMail: Boolean) : Result
        /** Nothing can be done without the person: [uri] has to be opened. */
        data class Finish(val uri: String, val email: Boolean) : Result
        object Offline : Result
        object None : Result
    }

    /** [approved]: the very letter the person was shown and sent off with a tap. */
    suspend fun run(ctx: Context, list: MailList, approved: Letter? = null): Result = withContext(Dispatchers.IO) {
        val account = ImapMail.accounts(ctx).firstOrNull { it.email.equals(list.via, true) && outgoing(it.host) != null }
        val result = go(list, ::post, account?.let { a -> { to, subject, body -> send(a, to, subject, body) } }, account?.email.orEmpty(), approved)
        if (result is Result.Asked) mark(ctx, list) { it.copy(done = LocalDate.now().toString(), asked = "") }
        else if (result is Result.Finish) mark(ctx, list) { it.copy(asked = LocalDate.now().toString()) }
        result
    }

    /**
     * The order of the ways. [post] answers whether the sender accepted, null without a connection. [mail] is null when no mailbox may
     * send, and is called only for the [approved] letter, word for word.
     */
    internal fun go(list: MailList, post: (String) -> Boolean?, mail: ((String, String, String) -> Boolean)?, from: String = "", approved: Letter? = null): Result {
        var offline = false
        if (approved == null && list.oneClick && fit(list.url)) when (post(list.url)) { true -> return Result.Asked(false); null -> offline = true; false -> {} }
        val letter = letter(list.mailto)
        if (letter != null && mail != null && !offline) {
            val shown = Letter(from, letter.first, letter.second, letter.third)
            if (approved != shown) return Result.Review(shown)
            if (mail(letter.first, letter.second, letter.third)) return Result.Asked(true)
        }
        if (offline) return Result.Offline
        if (fit(list.url)) return Result.Finish(list.url, false)
        if (letter != null) return Result.Finish(CancelRoutes.mailto(letter.first, letter.second, letter.third), true)
        return Result.None
    }

    /** What to tell the person. */
    fun say(list: MailList, r: Result): String = when (r) {
        // All that is known is that the request went out or was accepted, so that is all that is said.
        is Result.Asked -> tr("Unsubscribe request sent to") + " ${CancelRoutes.clean(list.name)}. " + tr("It can take a few days until the last mail has come.")
        is Result.Review -> tr("This sender only takes an email. Vigil has not sent it. Read it first, then send it with a tap in Subscriptions, under Mailing lists.") + "\n" + shown(r.letter)
        is Result.Finish -> if (r.email) tr("This sender only takes an email. It is written: press Send in your mail app.") else tr("This sender wants it done on its own page. Finish there.")
        Result.Offline -> tr("There is no connection right now. Try again in a moment.")
        Result.None -> tr("This sender gave no working way to unsubscribe. Mark its next mail as spam, and it stops reaching your inbox.")
    }

    fun shown(l: Letter): String = tr("From:") + " ${l.from}\n" + tr("To:") + " ${l.to}\n" + tr("Subject:") + " ${l.subject}\n" + tr("Text:") + " ${l.body}"

    private fun fit(url: String): Boolean = url.startsWith("https://", true) && runCatching { java.net.URI(url).host }.getOrNull().let { !it.isNullOrBlank() && !UrlAnalyzer.isPrivateHost(it) }

    /** Address, subject and text of a "mailto:" from the header, or null when it is not one plain address. */
    internal fun letter(mailto: String): Triple<String, String, String>? {
        if (!mailto.startsWith("mailto:", true)) return null
        fun plain(s: String) = runCatching { URLDecoder.decode(s.replace("+", "%2B"), "UTF-8") }.getOrDefault("").replace(Regex("[\\r\\n]+"), " ").trim()
        val to = plain(mailto.substring(7).substringBefore('?'))
        if (!Regex("[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]{1,200}@[A-Za-z0-9.-]{3,200}").matches(to)) return null
        val fields = mailto.substringAfter('?', "").split('&').associate { it.substringBefore('=').lowercase() to plain(it.substringAfter('=', "")) }
        return Triple(to, fields["subject"].orEmpty().take(500).ifEmpty { "unsubscribe" }, fields["body"].orEmpty().take(1000).ifEmpty { "unsubscribe" })
    }

    private fun post(url: String): Boolean? = try {
        // The name must not lead into the person's own network.
        val at = InetAddress.getAllByName(java.net.URI(url).host)
        if (at.any { it.isLoopbackAddress || it.isAnyLocalAddress || it.isLinkLocalAddress || it.isSiteLocalAddress || it.isMulticastAddress }) false
        else {
            val c = SecureHttp.openConnection(url)
            try {
                c.requestMethod = "POST"; c.doOutput = true; c.instanceFollowRedirects = false
                c.setRequestProperty("Content-Type", "application/x-www-form-urlencoded"); c.setRequestProperty("User-Agent", "Vigil")
                c.outputStream.use { it.write("List-Unsubscribe=One-Click".toByteArray()) }
                c.responseCode in 200..299
            } finally { c.disconnect() }
        }
    } catch (_: java.net.UnknownHostException) { null }
    catch (_: java.net.ConnectException) { null }
    catch (_: java.net.SocketTimeoutException) { null }
    catch (e: Exception) { CrashReporter.recordCaught("Unsubscriber.post", e); false }

    /** Where a mailbox sends from, by where it is read. */
    internal fun outgoing(imap: String): Pair<String, Int>? = when (imap.lowercase()) {
        "imap.gmail.com" -> "smtp.gmail.com" to 465
        "imap.mail.yahoo.com" -> "smtp.mail.yahoo.com" to 465
        "imap.aol.com" -> "smtp.aol.com" to 465
        "imap.mail.me.com" -> "smtp.mail.me.com" to 587
        else -> null
    }

    private fun send(a: ImapMail.Account, to: String, subject: String, body: String): Boolean {
        val (host, port) = outgoing(a.host) ?: return false
        return try {
            val p = if (port == 465) "smtps" else "smtp"
            val session = Session.getInstance(Properties().apply {
                put("mail.$p.auth", "true"); put("mail.$p.ssl.checkserveridentity", "true")
                if (port == 587) { put("mail.smtp.starttls.enable", "true"); put("mail.smtp.starttls.required", "true") }
                put("mail.$p.connectiontimeout", "15000"); put("mail.$p.timeout", "20000"); put("mail.$p.writetimeout", "20000")
            })
            val m = MimeMessage(session).apply {
                setFrom(InternetAddress(a.email)); setRecipient(Message.RecipientType.TO, InternetAddress(to, true))
                setSubject(subject, "UTF-8"); setText(body, "UTF-8"); sentDate = java.util.Date(); saveChanges()
            }
            session.getTransport(p).use { t -> t.connect(host, port, a.email, a.password); t.sendMessage(m, m.allRecipients) }
            true
        } catch (e: Exception) { CrashReporter.recordCaught("Unsubscriber.send", e); false }
    }

    private fun mark(ctx: Context, list: MailList, change: (MailList) -> MailList) =
        Money.update(ctx) { s -> s.copy(lists = s.lists.map { if (it.listKey == list.listKey) change(it) else it }) }

    /** Mail that still comes a week and more after it was asked to stop. */
    fun ignored(list: MailList): Boolean = list.done.isNotEmpty() && runCatching { LocalDate.parse(list.lastSeen).isAfter(LocalDate.parse(list.done).plusDays(10)) }.getOrDefault(false)

    // ---- "Unsubscribe from Target", typed or spoken

    private val ASK = Regex("(?i)^(?:(?:hey |ok(?:ay)? )?vigil,? )?(?:(?:please|can you|could you|will you|i want (?:you )?to|go ahead and) )*(?:unsubscribe(?: me)?|take me off|get me off|remove me)(?: from| of)? (?:the |all )?(.{2,60}?)(?:['’]s)?(?: (?:mailing list|newsletters?|e-?mails?|mails?|list|promotions?))?(?: please)?[.!]?$")
    private val POINTING = Regex("(?i)^(?:this|it|that|these|those|them|him|her|everything|all|my|the)\\b.*")
    /** The sender's name in the request, or null when it points at the open email or is something else. */
    fun named(said: String): String? = ASK.find(said.trim())?.groupValues?.get(1)?.trim()?.takeUnless { POINTING.matches(it) }

    fun find(lists: List<MailList>, name: String): List<MailList> {
        fun key(s: String) = s.lowercase().replace(Regex("[^\\p{L}\\p{N}]"), "")
        val want = key(name); if (want.length < 2) return emptyList()
        val exact = lists.filter { key(it.name) == want || key(it.address.substringAfter('@').substringBeforeLast('.')) .endsWith(want) && want.length >= 4 }
        return exact.ifEmpty { lists.filter { want in key(it.name) || (want.length >= 4 && want in key(it.address)) } }
    }

    /** Answers the request. [open] shows a page or a draft; null when nothing of Vigil's is on the screen. */
    suspend fun answer(ctx: Context, name: String, open: ((String, Boolean) -> Boolean)?): String {
        val all = withContext(Dispatchers.IO) { Money.load(ctx).lists }
        val found = find(all, name)
        if (found.isEmpty()) return tr("I have not seen a mailing list called") + " \"$name\". " + tr("Open Subscriptions to see all of them.")
        if (found.size > 1) return tr("Several lists match. Choose the account in Subscriptions.") + "\n" + found.take(8).joinToString("\n") { "• ${it.name} (${it.address}) · ${it.inbox}" }
        return found.map { l ->
            val r = run(ctx, l)
            val status = if (r is Result.Finish && (open == null || !open(r.uri, r.email))) tr("Open Subscriptions to finish with") + " ${CancelRoutes.clean(l.name)}." else say(l, r)
            "$status\nFrom: ${l.address}\nReceived in: ${l.inbox}"
        }.joinToString("\n")
    }
}
