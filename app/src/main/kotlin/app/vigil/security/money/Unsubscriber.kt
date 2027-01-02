package app.vigil.security.money

import android.content.Context
import app.vigil.security.core.CrashReporter
import okhttp3.CookieJar
import okhttp3.Dns
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.HttpUrl.Companion.toHttpUrlOrNull
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.RequestBody.Companion.toRequestBody
import java.net.UnknownHostException
import java.util.concurrent.TimeUnit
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
        object Unsafe : Result
        object Offline : Result
        object None : Result
    }

    /** [approved]: the very letter the person was shown and sent off with a tap. */
    suspend fun run(ctx: Context, list: MailList, approved: Letter? = null): Result = withContext(Dispatchers.IO) {
        if (fit(list.url) && !checkedPage(list.url)) return@withContext Result.Unsafe
        val account = ImapMail.accounts(ctx).firstOrNull { it.email.equals(list.via, true) && outgoing(it.host) != null }
        // A legacy record may predate signature coverage. Use a user-driven handoff for those.
        val result = go(list.copy(oneClick = list.oneClick && list.covered), ::post, account?.let { a -> { to, subject, body -> send(a, to, subject, body) } }, account?.email.orEmpty(), approved)
        if (result is Result.Asked) withContext(kotlinx.coroutines.NonCancellable) {
            mark(ctx, list) { it.copy(done = LocalDate.now().toString(), asked = "", userFinished = "") }
        }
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

    /** Evaluate the header link locally. Never preview it with a GET, which could itself opt out. */
    private fun checkedPage(url: String): Boolean {
        val check = UrlAnalyzer.analyze(null, url)
        return check.url == url && check.safe
    }

    internal suspend fun manual(list: MailList, action: Result.Finish): Result = withContext(Dispatchers.IO) {
        when {
            action.email && action == draft(list) -> action
            !action.email && action == web(list) && checkedPage(action.uri) -> action
            else -> Result.Unsafe
        }
    }

    /** The browser or email app must actually launch before a handoff can be recorded. */
    internal suspend fun handoff(ctx: Context, list: MailList, action: Result.Finish, open: ((String, Boolean) -> Boolean)?): Boolean {
        if (open == null || !open(action.uri, action.email)) return false
        withContext(Dispatchers.IO + kotlinx.coroutines.NonCancellable) {
            mark(ctx, list) { it.copy(asked = LocalDate.now().toString()) }
        }
        return true
    }

    internal fun web(list: MailList) = list.url.takeIf(::fit)?.let { Result.Finish(it, false) }
    internal fun draft(list: MailList) = letter(list.mailto)?.let {
        Result.Finish(CancelRoutes.mailto(it.first, it.second, it.third), true)
    }

    /** What to tell the person. */
    fun say(list: MailList, r: Result): String = when (r) {
        // All that is known is that the request went out or was accepted, so that is all that is said.
        is Result.Asked -> tr("Unsubscribe request sent to") + " ${CancelRoutes.clean(list.name)}. " + tr("It can take a few days until the last mail has come.")
        is Result.Review -> tr("This sender only takes an email. ShieldLark has not sent it. Read it first, then send it with a tap in Subscriptions, under Mailing lists.") + "\n" + shown(r.letter)
        is Result.Finish -> if (r.email) tr("Check the sending account, then tap Send in your mail app.") else tr("Finish unsubscribing on the sender’s page.")
        Result.Unsafe -> tr("ShieldLark flagged the unsubscribe link. Use the provider’s official app.")
        Result.Offline -> tr("No response from the sender. Try again or use another option.")
        Result.None -> tr("No usable unsubscribe address. Check the latest email in your inbox.")
    }

    fun shown(l: Letter): String = tr("From:") + " ${l.from}\n" + tr("To:") + " ${l.to}\n" + tr("Subject:") + " ${l.subject}\n" + tr("Text:") + " ${l.body}"

    internal fun fit(url: String): Boolean {
        if (url.length !in 10..4000 || !url.startsWith("https://", true) || '\\' in url ||
            url.any { it.isWhitespace() || it.isISOControl() }) return false
        val uri = runCatching { java.net.URI(url) }.getOrNull() ?: return false
        val normalized = url.toHttpUrlOrNull() ?: return false
        val host = uri.host?.trimEnd('.') ?: return false
        return uri.rawUserInfo == null && normalized.host.equals(uri.host, true) &&
            normalized.port == 443 && host.contains('.') && host.last().isLetter() && !UrlAnalyzer.isPrivateHost(host)
    }

    /** Address, subject and text of a "mailto:" from the header, or null when it is not one plain address. */
    internal fun letter(mailto: String): Triple<String, String, String>? {
        if (!mailto.startsWith("mailto:", true)) return null
        fun plain(s: String) = runCatching { URLDecoder.decode(s.replace("+", "%2B"), "UTF-8") }.getOrDefault("").replace(Regex("[\\r\\n]+"), " ").trim()
        val to = plain(mailto.substring(7).substringBefore('?'))
        if (!Regex("[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]{1,200}@[A-Za-z0-9.-]{3,200}").matches(to)) return null
        val fields = mailto.substringAfter('?', "").split('&').associate { it.substringBefore('=').lowercase() to plain(it.substringAfter('=', "")) }
        return Triple(to, fields["subject"].orEmpty().take(500).ifEmpty { "unsubscribe" }, fields["body"].orEmpty().take(1000).ifEmpty { "unsubscribe" })
    }

    // Validate the actual DNS answers used for this connection. No second resolution,
    // automatic retry, redirect, ambient cookies or provider login data.
    private val client by lazy {
        OkHttpClient.Builder().cookieJar(CookieJar.NO_COOKIES).followRedirects(false).followSslRedirects(false)
            .proxy(java.net.Proxy.NO_PROXY).retryOnConnectionFailure(false).callTimeout(18, TimeUnit.SECONDS)
            .dns(object : Dns {
                override fun lookup(hostname: String): List<InetAddress> {
                    val addresses = Dns.SYSTEM.lookup(hostname)
                    if (addresses.isEmpty() || addresses.any { !publicAddress(it) })
                        throw UnknownHostException("Unavailable unsubscribe destination")
                    return addresses
                }
            }).build()
    }

    internal fun publicAddress(ip: InetAddress): Boolean {
        if (ip.isLoopbackAddress || ip.isAnyLocalAddress || ip.isLinkLocalAddress ||
            ip.isSiteLocalAddress || ip.isMulticastAddress) return false
        val bytes = ip.address
        val first = bytes[0].toInt() and 255
        val second = bytes[1].toInt() and 255
        return if (bytes.size == 16) first in 0x20..0x3f else first in 1..223 &&
            !(first == 100 && second in 64..127) && !(first == 198 && second in 18..19)
    }

    internal fun request(url: String): Request {
        require(fit(url))
        return Request.Builder().url(url).header("User-Agent", "ShieldLark")
            .post("List-Unsubscribe=One-Click".toRequestBody("application/x-www-form-urlencoded".toMediaType()))
            .build()
    }

    private fun post(url: String): Boolean? = try {
        val message = request(url)
        app.vigil.security.traffic.TrafficWatch.request(message.url.host, "Unsubscribe")
        client.newCall(message).execute().use { it.isSuccessful }
    } catch (_: java.io.IOException) { null }
    catch (_: IllegalArgumentException) { false }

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
        Money.update(ctx) { s -> s.copy(lists = s.lists.map { if (it.listKey == list.listKey && it.url == list.url && it.mailto == list.mailto) change(it) else it }) }

    /** Mail that still comes a week and more after it was asked to stop. */
    fun ignored(list: MailList): Boolean {
        val sent = maxOf(list.done, list.userFinished)
        return sent.isNotEmpty() && runCatching {
            LocalDate.parse(list.lastSeen).isAfter(LocalDate.parse(sent).plusDays(10))
        }.getOrDefault(false)
    }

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
            val status = if (r is Result.Finish && !handoff(ctx, l, r, open)) tr("Open Subscriptions to finish with") + " ${CancelRoutes.clean(l.name)}." else say(l, r)
            "$status\nFrom: ${l.address}\nReceived in: ${l.inbox}"
        }.joinToString("\n")
    }
}
