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
        "imap.gmail.com" -> "Gmail: 1) Turn on 2-Step Verification. 2) Tap \"Get app password\", name it ShieldLark, tap Create. 3) Copy the 16-letter code and paste it here. Never use your normal Gmail password."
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
        val file = File(ctx.filesDir, FILE)
        if (!file.exists()) return Store()
        return json.decodeFromString<Store>(String(KeystoreCrypto.open(ALIAS, file.readBytes())))
    }

    @Synchronized private fun save(ctx: Context, s: Store) {
        val part = File(ctx.filesDir, "$FILE.part")
        part.writeBytes(KeystoreCrypto.seal(ALIAS, json.encodeToString(s).toByteArray()))
        check(part.renameTo(File(ctx.filesDir, FILE))) { "Could not save mailbox connection" }
    }

    internal fun screeningAccounts(ctx: Context): List<Account> = load(ctx).accounts
    fun accounts(ctx: Context): List<Account> = runCatching { screeningAccounts(ctx) }.getOrDefault(emptyList())
    fun isConnected(ctx: Context) = accounts(ctx).isNotEmpty()

    @Synchronized fun remove(ctx: Context, email: String): Boolean = runCatching {
        val s = load(ctx)
        save(ctx, s.copy(accounts = s.accounts.filterNot { it.email.equals(email, true) }))
        MailHealth.clear(ctx, EmailFetcher.cursorKey("imap", email))
        MailSignIn.worked(ctx, email)
        true
    }.onFailure { Log.w(TAG, "Mailbox disconnect failed") }.getOrDefault(false)

    @Synchronized private fun begin(ctx: Context, a: Account): MailHealth.Attempt? {
        if (accounts(ctx).none { it.email == a.email && it.lastCheckMs == a.lastCheckMs }) return null
        return MailHealth.begin(ctx, EmailFetcher.cursorKey("imap", a.email))
    }

    private fun session(): Session = Session.getInstance(Properties().apply {
        put("mail.store.protocol", "imaps")
        put("mail.imaps.ssl.enable", "true")
        put("mail.imaps.ssl.checkserveridentity", "true")
        put("mail.imaps.connectiontimeout", "15000")
        put("mail.imaps.timeout", "20000")
        put("mail.imaps.writetimeout", "20000")
        put("mail.imaps.partialfetch", "true")
        put("mail.imaps.fetchsize", "16384")
        put("mail.imaps.peek", "true")   // reading a message must not mark it as read
    })

    private fun open(a: Account): Pair<javax.mail.Store, Folder> {
        val st = session().getStore("imaps")
        try {
            st.connect(a.host, 993, a.email, a.password)
            val f = st.getFolder("INBOX")
            f.open(Folder.READ_ONLY)
            return st to f
        } catch (e: Exception) {
            runCatching { st.close() }
            throw e
        }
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
            synchronized(this) {
                val s = load(ctx)
                save(ctx, s.copy(accounts = s.accounts.filterNot { it.email.equals(e, true) } + acct))
                MailHealth.clear(ctx, EmailFetcher.cursorKey("imap", e))
                app.vigil.security.core.NewMessages.connected(e)
                MailSignIn.worked(ctx, e)
            }
            null
        } catch (t: javax.mail.AuthenticationFailedException) {
            "The mail server rejected the login. Use an app password (not your normal password) and make sure IMAP is enabled in your mail settings."
        } catch (t: Throwable) {
            Log.w(TAG, "Mailbox connection failed")
            "Could not reach $host (${t.javaClass.simpleName}). Check the address and your connection."
        }
    }

    /** Fetches and scans new mail for every IMAP account. Called from EmailFetcher.fetchAll. */
    internal fun fetchAll(ctx: Context, accounts: List<Account>, share: () -> () -> Boolean): Boolean {
        var retry = false
        for (a in accounts) {
            val job = begin(ctx, a) ?: continue
            val inTime = share()
            val result = runCatching { fetchOne(ctx, a, job, inTime) }.onFailure {
                Log.w(TAG, "Mailbox check interrupted")
                if (it is javax.mail.AuthenticationFailedException && job.current()) MailSignIn.failed(ctx, a.email)
            }.getOrNull()
            if (MailHealth.finish(ctx, job, result)) retry = true
        }
        return retry
    }

    private fun fetchOne(ctx: Context, a: Account, job: MailHealth.Attempt, inTime: () -> Boolean): MailCursor.End? {
        if (!job.current() || !inTime()) return null
        val (st, f) = open(a)
        try {
            if (!job.current()) return null
            MailSignIn.worked(ctx, a.email)
            f as UIDFolder; val valid = f.uidValidity
            val signs = stampOf(ctx, a, f)
            return EmailFetcher.round(ctx, job, a.email, a.lastCheckMs, inTime, { since -> newer(f, f, valid, since) { job.current() && inTime() } }) { id ->
                try {
                    val m = f.getMessageByUID(id.substringAfter(':').toLong())
                    if (m == null || m.isExpunged) return@round MailCursor.Got.GONE
                    if (!job.current()) return@round MailCursor.Got.STOP
                    val downloads = MailDownloads({ job.current() && inTime() && app.vigil.security.core.Prefs.mailAttachmentDownloads })
                    val (rep, body) = scan(ctx, a, m, signs, downloads) { null }
                    if (!job.current()) return@round MailCursor.Got.STOP
                    EmailFetcher.tell(ctx, rep, "Mail", body, id)
                    app.vigil.security.receipt.ReceiptScanner.scanMessageText(ctx, body.take(4000), rep.from, a.email, "Email", app.vigil.security.core.AlertDedup.mailbox(a.email, rep.source?.sent.toString()))
                    MailCursor.Got.CHECKED
                } catch (e: javax.mail.MessageRemovedException) { MailCursor.Got.GONE
                } catch (e: Exception) {
                    Log.w(TAG, "One email could not be read")
                    // A closed connection is usually no fault of this email, but a server can hang up on the same one every time.
                    if (!f.isOpen || !st.isConnected) MailCursor.Got.BROKE else MailCursor.Got.FAILED
                }
            }
        } finally { runCatching { f.close(false) }; runCatching { st.close() } }
    }

    /** The emails that arrived after [since], newest first. Servers keep them in the order of arrival, so it stops at a page of older ones. */
    private fun newer(f: Folder, uids: UIDFolder, valid: Long, since: Long, active: () -> Boolean): MailCursor.Listing {
        val out = ArrayList<String>(); var top = f.messageCount
        while (top > 0) {
            if (!active()) return MailCursor.Listing(out, complete = false)
            val from = maxOf(1, top - 99)
            val page = f.getMessages(from, top)
            f.fetch(page, FetchProfile().apply { add(UIDFolder.FetchProfileItem.UID); add(FetchProfile.Item.ENVELOPE) })
            val fresh = page.reversed().filter { m ->
                !m.isExpunged && (m.receivedDate?.time ?: return MailCursor.Listing(out, complete = false)) >= since
            }
            for (m in fresh) {
                val uid = uids.getUID(m)
                if (uid <= 0) return MailCursor.Listing(out, complete = false)
                out += "$valid:$uid"
            }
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
    @Synchronized private fun keep(ctx: Context, a: Account) { val s = load(ctx); save(ctx, s.copy(accounts = s.accounts.map { if (it.email.equals(a.email, true) && it.lastCheckMs == a.lastCheckMs) it.copy(signs = a.signs) else it })) }

    private fun top(m: Message, name: String) = AuthResults.unfold(runCatching { m.getHeader(name)?.firstOrNull() }.getOrNull().orEmpty())

    /** One email, checked with its own headers and the links as they are written in it. */
    private fun scan(ctx: Context?, a: Account, m: Message, signs: String, downloads: MailDownloads? = null, lookup: (() -> ((String) -> Int?)?)): Pair<EmailReport, String> {
        val files = ProviderAttachments()
        val (body, html) = textOf(m, files, downloads)
        val from = ProviderSender.forScreening(m.getHeader("From")?.toList().orEmpty())
        val auth = if (ProviderSender.single(from) == null) "" else AuthResults.trusted(top(m, "Authentication-Results"), a.host, signs)
        val report = EmailScanner.scanMail(ctx, m.subject.orEmpty(), from, body,
            m.replyTo?.firstOrNull()?.toString().orEmpty(), files.names, html, auth = auth,
            receivedSpf = AuthResults.corroboratedSpf(auth, top(m, "Received-SPF")), returnPath = top(m, "Return-Path"), lookup = lookup(), mailbox = a.email, sent = (m.receivedDate ?: m.sentDate)?.time ?: 0, more = more(m))
        return files.finish(report, html) to body
    }

    /** Emails whose subject is one of [subjects], newest first, checked with their own headers. Nothing is marked read or changed. */
    internal fun lookup(ctx: Context, subjects: List<String>, max: Int): List<Pair<EmailReport, String>> = accounts(ctx).flatMap { a ->
        runCatching {
            val (st, f) = open(a)
            try {
                val terms = subjects.map { javax.mail.search.SubjectTerm(it) as javax.mail.search.SearchTerm }.toTypedArray()
                f.search(javax.mail.search.OrTerm(terms)).takeLast(max).reversed().map { m -> scan(null, a, m, a.signs) { { d -> DomainAge.days(ctx, d) } } }
            } finally { runCatching { f.close(false) }; runCatching { st.close() } }
        }.onFailure { Log.w(TAG, "Mailbox check interrupted") }.getOrDefault(emptyList())
    }

    private fun more(m: Message): MailHeaders {
        fun all(name: String) = runCatching { m.getHeader(name)?.toList() }.getOrNull().orEmpty().map { it.replace(Regex("\\s+"), " ") }
        return MailHeaders(all("Received"), all("Message-ID").firstOrNull().orEmpty(), all("X-Mailer").firstOrNull().orEmpty(), all("X-Originating-IP").firstOrNull().orEmpty(), all("List-Unsubscribe").isNotEmpty())
    }

    /** The words as they are seen, and the designed version when there is one. Fails when the email could not be read at all. */
    internal fun textOf(p: Part, files: ProviderAttachments = ProviderAttachments(), downloads: MailDownloads? = null): Pair<String, String?> {
        val html = StringBuilder(); val plain = StringBuilder()
        // Read displayed parts only. An unreadable MIME structure must be retried.
        var left = MailProviderData.MAX_RESPONSE
        fun words(x: Part): String {
            val name = runCatching { javax.mail.internet.ContentType(x.contentType).getParameter("charset") }.getOrNull()
            val charset = name?.let { runCatching { java.nio.charset.Charset.forName(it) }.getOrNull() } ?: Charsets.UTF_8
            val bytes = MailDownloads.bounded(x.inputStream, left) ?: throw java.io.IOException("IMAP body exceeds screening limit")
            left -= bytes.size
            return String(bytes, charset)
        }
        fun walk(x: Part, depth: Int) {
            require(depth <= 24)
            if (x.disposition.equals(Part.ATTACHMENT, true) || !x.fileName.isNullOrBlank()) {
                files.imap(x, downloads)
                return
            }
            when {
                x.isMimeType("text/plain") -> plain.append(words(x)).append('\n')
                x.isMimeType("text/html") -> html.append(words(x)).append('\n')
                x.isMimeType("multipart/*") -> {
                    val mp = x.content as? Multipart ?: throw java.io.IOException("Unreadable mail parts")
                    for (i in 0 until mp.count) {
                        if (!files.permitPart()) break
                        walk(mp.getBodyPart(i), depth + 1)
                    }
                }
                else -> if (!x.isMimeType("text/*")) files.imap(x, downloads)
            }
        }
        walk(p, 0)
        return MailBody.seen(plain.toString(), html.toString()) to html.toString().ifBlank { null }
    }

}
