package app.vigil.security.email

import android.content.Context
import android.util.Log
import app.vigil.security.core.KeystoreCrypto
import kotlinx.serialization.Serializable
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import java.io.File
import javax.mail.FetchProfile
import javax.mail.UIDFolder
import java.util.Properties
import javax.mail.Folder
import javax.mail.Message
import javax.mail.Multipart
import javax.mail.Part
import javax.mail.Session

/**
 * Connect any mailbox with an app password over IMAP (Gmail, Yahoo, iCloud, AOL, most others). Needs no Google or Microsoft
 * app approval. Mail is read-only, scanned on the phone, and never uploaded; the password is stored encrypted with a Keystore key.
 */
object ImapMail {
    private const val TAG = "ImapMail"
    private const val FILE = "imap_accounts.bin"
    private const val ALIAS = "vigil_imap_v1"
    private val json = Json { ignoreUnknownKeys = true }

    @Serializable data class Account(val email: String, val host: String, val password: String, val lastCheckMs: Long = 0L,
        /** What this mail server signs its sender checks with, see [AuthResults.learn]. */
        val signs: String = "")
    @Serializable private data class Store(val accounts: List<Account> = emptyList())

    /** Where the app password is created, shown to the user. */
    fun helpFor(email: String): String = when (hostFor(email)) {
        "imap.gmail.com" -> "Gmail: 1) Turn on 2-Step Verification. 2) Tap \"Get app password\", name it Vigil, tap Create. 3) Copy the 16-letter code and paste it here. Never use your normal Gmail password."
        "imap.mail.yahoo.com" -> "Yahoo: Account security > Generate app password."
        "imap.mail.me.com" -> "iCloud: appleid.apple.com > Sign-In and Security > App-Specific Passwords."
        "outlook.office365.com" -> "Outlook.com usually needs the Microsoft button above instead; app passwords only work if your account allows them."
        else -> "Use an app password if your provider offers one."
    }

    /** Page where the user creates the app password (null if unknown provider). */
    fun appPasswordUrl(email: String): String? = when (hostFor(email)) {
        "imap.gmail.com" -> "https://myaccount.google.com/apppasswords"
        "imap.mail.yahoo.com" -> "https://login.yahoo.com/myaccount/security/app-password"
        "imap.mail.me.com" -> "https://account.apple.com/account/manage"
        "imap.aol.com" -> "https://login.aol.com/myaccount/security/app-password"
        else -> null
    }
    fun twoStepUrl(email: String): String? = if (hostFor(email) == "imap.gmail.com") "https://myaccount.google.com/signinoptions/twosv" else null

    fun hostFor(email: String): String {
        val d = email.substringAfter('@', "").lowercase().trim()
        return when {
            d == "gmail.com" || d == "googlemail.com" -> "imap.gmail.com"
            d == "yahoo.com" || d.startsWith("yahoo.") || d == "ymail.com" -> "imap.mail.yahoo.com"
            d == "icloud.com" || d == "me.com" || d == "mac.com" -> "imap.mail.me.com"
            d == "aol.com" -> "imap.aol.com"
            d == "outlook.com" || d == "hotmail.com" || d == "live.com" || d == "msn.com" -> "outlook.office365.com"
            d.isBlank() -> ""
            else -> "imap.$d"
        }
    }

    private fun load(ctx: Context): Store {
        val f = File(ctx.filesDir, FILE); if (!f.exists()) return Store()
        return runCatching { json.decodeFromString<Store>(String(KeystoreCrypto.open(ALIAS, f.readBytes()))) }.getOrElse { Store() }
    }
    @Synchronized private fun save(ctx: Context, s: Store) {
        File(ctx.filesDir, FILE).writeBytes(KeystoreCrypto.seal(ALIAS, json.encodeToString(s).toByteArray()))
    }

    fun accounts(ctx: Context): List<Account> = load(ctx).accounts
    fun isConnected(ctx: Context) = accounts(ctx).isNotEmpty()

    fun remove(ctx: Context, email: String) {
        val s = load(ctx); save(ctx, s.copy(accounts = s.accounts.filter { !it.email.equals(email, true) }))
        MailSignIn.worked(ctx, email)   // it is gone, so there is nothing to sign in to
    }

    private fun session(): Session = Session.getInstance(Properties().apply {
        put("mail.store.protocol", "imaps")
        put("mail.imaps.ssl.enable", "true")
        put("mail.imaps.ssl.checkserveridentity", "true")
        put("mail.imaps.connectiontimeout", "15000")
        put("mail.imaps.timeout", "20000")
        put("mail.imaps.peek", "true")   // reading a message must not mark it as read
    })

    private fun open(a: Account): Pair<javax.mail.Store, Folder> {
        val st = session().getStore("imaps")
        st.connect(a.host, 993, a.email, a.password)
        val f = st.getFolder("INBOX"); f.open(Folder.READ_ONLY)
        return st to f
    }

    /** Verifies the login, then saves the account. Returns an error message, or null on success. Run off the main thread. */
    fun connect(ctx: Context, email: String, password: String, hostOverride: String = ""): String? {
        val e = email.trim(); val p = password.replace(" ", "")
        if (!e.contains('@') || p.length < 6) return "Enter your full email address and the app password."
        val host = hostOverride.trim().ifBlank { hostFor(e) }
        if (host.isBlank()) return "Could not work out the mail server. Enter it below."
        val acct = Account(e, host, p, System.currentTimeMillis())
        return try {
            val (st, f) = open(acct); runCatching { f.close(false) }; runCatching { st.close() }
            val s = load(ctx)
            app.vigil.security.core.NewMessages.connected(e)
            save(ctx, s.copy(accounts = s.accounts.filter { !it.email.equals(e, true) } + acct))
            MailSignIn.worked(ctx, e)
            null
        } catch (t: javax.mail.AuthenticationFailedException) {
            "The mail server rejected the login. Use an app password (not your normal password) and make sure IMAP is enabled in your mail settings."
        } catch (t: Throwable) {
            Log.w(TAG, "connect failed", t)
            "Could not reach $host (${t.javaClass.simpleName}). Check the address and your connection."
        }
    }

    /** Fetches and scans new mail for every IMAP account. Called from EmailFetcher.fetchAll. */
    internal fun fetchAll(ctx: Context, share: () -> () -> Boolean): Int {
        var total = 0
        for (a in accounts(ctx)) {
            val inTime = share()
            total += runCatching { fetchOne(ctx, a, inTime) }.onFailure {
                Log.w(TAG, "fetch failed for ${a.host}", it)
                if (it is javax.mail.AuthenticationFailedException) MailSignIn.failed(ctx, a.email)
                else if (it !is javax.mail.MessagingException) app.vigil.security.core.CrashReporter.recordCaught("ImapMail.fetch", it)
            }.getOrDefault(0)
        }
        return total
    }

    private fun fetchOne(ctx: Context, a: Account, inTime: () -> Boolean): Int {
        val (st, f) = open(a)
        MailSignIn.worked(ctx, a.email)
        try {
            f as UIDFolder; val valid = f.uidValidity
            val signs = stampOf(ctx, a, f)
            return EmailFetcher.round(ctx, EmailFetcher.cursorKey("imap", a.email), a.email, a.lastCheckMs, inTime, { since -> newer(f, f, valid, since) }) { id ->
                try {
                    val m = f.getMessageByUID(id.substringAfter(':').toLong())
                    if (m == null || m.isExpunged) return@round MailCursor.Got.GONE
                    val (rep, body) = scan(ctx, a, m, signs) { null }
                    EmailFetcher.tell(ctx, rep, "Mail", body)
                    app.vigil.security.receipt.ReceiptScanner.scanMessageText(ctx, body.take(4000), rep.from, a.email, "Email")
                    MailCursor.Got.CHECKED
                } catch (e: javax.mail.MessageRemovedException) { MailCursor.Got.GONE
                } catch (e: Exception) {
                    Log.w(TAG, "one email could not be read", e)
                    // A closed connection is usually no fault of this email, but a server can hang up on the same one every time.
                    if (!f.isOpen || !st.isConnected) MailCursor.Got.BROKE else MailCursor.Got.FAILED
                }
            }
        } finally { runCatching { f.close(false) }; runCatching { st.close() } }
    }

    /** The emails that arrived after [since], newest first. Servers keep them in the order of arrival, so it stops at a page of older ones. */
    private fun newer(f: Folder, uids: UIDFolder, valid: Long, since: Long): MailCursor.Listing {
        val out = ArrayList<String>(); var top = f.messageCount
        while (top > 0) {
            val from = maxOf(1, top - 99)
            val page = f.getMessages(from, top)
            f.fetch(page, FetchProfile().apply { add(UIDFolder.FetchProfileItem.UID); add(FetchProfile.Item.ENVELOPE) })
            val fresh = page.reversed().filter { m -> (m.receivedDate?.time ?: 0L) > since }
            fresh.mapTo(out) { "$valid:" + uids.getUID(it) }
            if (fresh.isEmpty()) break
            if (out.size > MailCursor.LIST) return MailCursor.Listing(out.take(MailCursor.LIST), more = true)
            top = from - 1
        }
        return MailCursor.Listing(out)
    }

    /**
     * The name this mail server signs its sender checks with. The big providers are known. Any other host is judged by its own recent mail,
     * and a host that signs nothing vouches for nobody.
     */
    private fun stampOf(ctx: Context, a: Account, f: Folder): String {
        if (AuthResults.provider(a.host)) return ""
        val n = f.messageCount
        return runCatching {
            val last = if (n < 1) emptyArray() else f.getMessages(maxOf(1, n - 29), n)
            f.fetch(last, FetchProfile().apply { add("Authentication-Results") })
            AuthResults.learn(last.map { top(it, "Authentication-Results") }).orEmpty().also { now -> if (now != a.signs) keep(ctx, a.copy(signs = now)) }
        }.getOrDefault(a.signs)
    }
    @Synchronized private fun keep(ctx: Context, a: Account) { val s = load(ctx); save(ctx, s.copy(accounts = s.accounts.map { if (it.email.equals(a.email, true)) it.copy(signs = a.signs) else it })) }

    private fun top(m: Message, name: String) = AuthResults.unfold(runCatching { m.getHeader(name)?.firstOrNull() }.getOrNull().orEmpty())

    /** One email, checked with its own headers and the links as they are written in it. */
    private fun scan(ctx: Context?, a: Account, m: Message, signs: String, lookup: (() -> ((String) -> Int?)?)): Pair<EmailReport, String> {
        val (seen, html) = textOf(m); val body = seen.take(60_000)
        return EmailScanner.scanMail(ctx, m.subject.orEmpty(), m.from?.firstOrNull()?.toString().orEmpty(), body,
            m.replyTo?.firstOrNull()?.toString().orEmpty(), attachmentNames(m), html, auth = AuthResults.trusted(top(m, "Authentication-Results"), a.host, signs),
            receivedSpf = top(m, "Received-SPF"), returnPath = top(m, "Return-Path"), lookup = lookup(), mailbox = a.email, sent = (m.receivedDate ?: m.sentDate)?.time ?: 0, more = more(m)) to body
    }

    /** Emails whose subject is one of [subjects], newest first, checked with their own headers. Nothing is marked read or changed. */
    internal fun lookup(ctx: Context, subjects: List<String>, max: Int): List<Pair<EmailReport, String>> = accounts(ctx).flatMap { a ->
        runCatching {
            val (st, f) = open(a)
            try {
                val terms = subjects.map { javax.mail.search.SubjectTerm(it) as javax.mail.search.SearchTerm }.toTypedArray()
                f.search(javax.mail.search.OrTerm(terms)).takeLast(max).reversed().map { m -> scan(null, a, m, a.signs) { { d -> DomainAge.days(ctx, d) } } }
            } finally { runCatching { f.close(false) }; runCatching { st.close() } }
        }.onFailure { Log.w(TAG, "lookup failed for ${a.host}", it) }.getOrDefault(emptyList())
    }

    private fun more(m: Message): MailHeaders {
        fun all(name: String) = runCatching { m.getHeader(name)?.toList() }.getOrNull().orEmpty().map { it.replace(Regex("\\s+"), " ") }
        return MailHeaders(all("Received"), all("Message-ID").firstOrNull().orEmpty(), all("X-Mailer").firstOrNull().orEmpty(), all("X-Originating-IP").firstOrNull().orEmpty(), all("List-Unsubscribe").isNotEmpty())
    }

    /** The words as they are seen, and the designed version when there is one. Fails when the email could not be read at all. */
    private fun textOf(p: Part): Pair<String, String?> {
        val html = StringBuilder(); val plain = StringBuilder()
        // A part in an unknown alphabet or of a broken shape is read as it stands. When the connection is lost this fails too, and the
        // email is tried again: an email of which nothing was read must not count as checked.
        fun raw(x: Part) = String(x.inputStream.use { it.readBytes() }, Charsets.ISO_8859_1)
        fun words(x: Part): String = try { x.content as? String ?: "" } catch (e: java.io.UnsupportedEncodingException) { raw(x) }
        fun walk(x: Part) {
            when {
                x.isMimeType("text/plain") -> plain.append(words(x)).append('\n')
                x.isMimeType("text/html") -> html.append(words(x)).append('\n')
                x.isMimeType("multipart/*") -> try { (x.content as? Multipart)?.let { mp -> for (i in 0 until mp.count) walk(mp.getBodyPart(i)) } } catch (e: javax.mail.internet.ParseException) { plain.append(raw(x)).append('\n') }
            }
        }
        walk(p)
        return MailBody.seen(plain.toString(), html.toString()) to html.toString().ifBlank { null }
    }

    private fun attachmentNames(m: Message): List<String> {
        val out = ArrayList<String>()
        fun walk(x: Part) {
            if (x.isMimeType("multipart/*")) { val mp = runCatching { x.content as? Multipart }.getOrNull(); if (mp != null) for (i in 0 until mp.count) walk(mp.getBodyPart(i)) }
            else x.fileName?.let { out += it }
        }
        runCatching { walk(m) }
        return out
    }
}
