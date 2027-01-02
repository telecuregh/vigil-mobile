package app.vigil.security.email.memory

import app.vigil.security.traffic.openObservedConnection

import android.content.Context
import android.util.Base64
import app.vigil.security.core.Severity
import app.vigil.security.email.AuthResults
import app.vigil.security.email.ProviderSender
import app.vigil.security.email.EmailOAuthManager
import app.vigil.security.email.EmailReport
import app.vigil.security.email.EmailScanner
import app.vigil.security.email.ImapMail
import com.sun.mail.imap.IMAPFolder
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import java.io.Closeable
import java.net.HttpURLConnection
import java.net.URL
import java.net.URLEncoder
import java.time.Instant
import java.util.Properties
import javax.mail.FetchProfile
import javax.mail.Flags
import javax.mail.Folder
import javax.mail.Message
import javax.mail.Multipart
import javax.mail.Part
import javax.mail.Session
import javax.mail.UIDFolder
import javax.mail.internet.InternetAddress

/** One email on the mail server. [unread] is null when the list does not say. */
internal class Ref(val id: String, val unread: Boolean? = null)

/** One folder of one mailbox, read newest first. Read-only: nothing is marked, moved or changed. */
internal interface MailBox : Closeable {
    val account: String
    /** Unique for the account and the folder. */
    val box: String
    /** The emails from [cursor] back, or the newest when null. Empty: there are no older ones. */
    fun refs(cursor: String?): List<Ref>
    fun fetch(refs: List<Ref>): List<MailItem>
    /** Where the next, older page starts. [oldestAt]: the time of the oldest email on this page. */
    fun after(page: List<Ref>, oldestAt: Long): String
}

internal object MailBoxes {
    fun accounts(ctx: Context): List<String> = (EmailOAuthManager.accounts(ctx).map { it.email } + ImapMail.accounts(ctx).map { it.email })
        .filter { it.isNotBlank() }.distinctBy { it.lowercase() }

    /** The folders to read for [account]. Blocking; throws when the mailbox can't be reached. */
    fun open(ctx: Context, account: String): List<MailBox> {
        EmailOAuthManager.accounts(ctx).firstOrNull { it.email.equals(account, true) }?.let { a ->
            val token = checkNotNull(kotlinx.coroutines.runBlocking { EmailOAuthManager.getValidToken(ctx, a.provider, a.email) }) { "sign-in expired" }
            return if (a.provider == EmailOAuthManager.Provider.GOOGLE) listOf(GmailBox(a.email, token))
            else listOf("inbox", "archive", "sentitems").map { OutlookBox(a.email, token, it) }
        }
        return ImapBox.all(ImapMail.accounts(ctx).first { it.email.equals(account, true) })
    }

    /** What is kept of an email. New mail is assessed before shortening the encrypted excerpt. */
    fun item(id: String, account: String, from: String, to: String, subject: String, body: String, at: Long, unread: Boolean, bulk: Boolean, sent: Boolean,
             replyTo: String = "", auth: String = "", spf: String = "", returnPath: String = "", attached: Boolean? = null): MailItem {
        val author = ProviderSender.single(from).orEmpty()
        val a = runCatching { InternetAddress.parseHeader(author, true).singleOrNull() }.getOrNull()
        val address = a?.address.orEmpty()
        val mine = sent || address.equals(account, true)
        val now = System.currentTimeMillis()
        val recent = app.vigil.security.core.NewMessages.fresh(at, app.vigil.security.core.NewMessages.since(account, now), now)
        val trusted = auth.takeIf { address.isNotBlank() }.orEmpty()
        val report = if (mine || body.isBlank()) null else runCatching { EmailScanner.scanMail(null, subject, author, if (recent) body else body.take(OLD_CHECK), replyTo, auth = trusted, receivedSpf = AuthResults.corroboratedSpf(trusted, spf), returnPath = returnPath, mailbox = account) }.getOrNull()
        return MailItem(id, account, (a?.personal ?: address).ifBlank { author }.take(120), address.take(160), to.take(200), subject.take(300), MailText.plain(body).take(BODY), at, unread,
            bulk || MailText.automatic(address), mine, risk(report), attached, providerSent = sent,
            review = if (recent && !mine) InboxReview.note(report) else "")
    }

    private fun risk(r: EmailReport?): Int = when {
        r == null || r.evidence.isEmpty() -> 0
        r.severity >= Severity.HIGH -> 2
        r.severity >= Severity.MEDIUM -> 1
        else -> 0
    }

    const val BODY = 3000
    /** Indexing past mail is limited to a short sample. */
    private const val OLD_CHECK = 4_000
}

/** Cleaning up email text. Pure Kotlin. */
internal object MailText {
    private val BLOCKS = Regex("(?is)<(script|style|head|title)\\b.*?</\\1>|<!--.*?-->")
    private val BREAKS = Regex("(?i)<(?:br|/p|/div|/tr|/li|/h[1-6])\\b[^>]*>")
    private val LINK = Regex("(?i)\\(?<?\\bhttps?://([^/\\s?#>)]+)[^\\s>)]*[>)]?")
    private val QUOTED = Regex("(?m)^>.*$")
    private val AUTOMATIC = Regex("(?i)^(?:no|do|donot|not)?[._-]*(?:not)?[._-]*reply|^(?:news|newsletter|marketing|promo|offers?|deals|mailer|notifications?|info|hello|digest|updates?)[@+._-]")

    fun automatic(address: String) = AUTOMATIC.containsMatchIn(address)

    fun plain(text: String): String {
        var t = text
        if (Regex("(?i)</?(?:html|body|div|table|p|br|span|a)\\b").containsMatchIn(t)) t = t.replace(BLOCKS, " ").replace(BREAKS, "\n").replace(Regex("<[^>]{1,3000}>"), " ")
        return t.replace("&nbsp;", " ").replace("&#160;", " ").replace("&#39;", "'").replace("&rsquo;", "'").replace("&quot;", "\"").replace("&lt;", "<").replace("&gt;", ">").replace("&amp;", "&")
            // The site a link goes to is worth remembering; the tracking behind it is not.
            .replace(LINK) { "[" + it.groupValues[1].lowercase() + "]" }.replace(QUOTED, "")
            .replace(Regex("[\\u00AD\\u034F\\u200B-\\u200F\\u2060\\uFEFF]"), "").replace(Regex("[ \\t\\u00A0\\u2007]+"), " ").replace(Regex("\\s*\\n\\s*"), "\n").trim()
    }
}

internal class MailHttpFailure(val status: Int) : java.io.IOException("Mail service returned $status")
internal class MissingArchive : java.io.IOException("Archive folder unavailable")

/** An explicit empty page is authoritative. A missing or partial response is not. */
internal fun outlookPage(folder: String, request: () -> JsonObject): List<JsonObject> {
    val response = try { request() } catch (e: MailHttpFailure) {
        if (folder == "archive" && e.status == 404) throw MissingArchive()
        throw e
    }
    val data = response["value"] as? kotlinx.serialization.json.JsonArray
        ?: throw java.io.IOException("Incomplete mail listing")
    if (data.isEmpty() && "@odata.nextLink" in response) throw java.io.IOException("Incomplete mail listing")
    return data.map {
        val row = it as? JsonObject ?: throw java.io.IOException("Incomplete mail listing")
        val id = row["id"] as? kotlinx.serialization.json.JsonPrimitive
        if (id?.isString != true || id.content.isBlank()) throw java.io.IOException("Incomplete mail listing")
        row
    }
}

private object Web {
    private val json = Json { ignoreUnknownKeys = true }
    fun get(url: String, token: String, prefer: String? = null): JsonObject {
        val c = URL(url).openObservedConnection("Mail check") as HttpURLConnection
        try {
            c.instanceFollowRedirects = false
            c.useCaches = false
            c.setRequestProperty("Authorization", "Bearer $token")
            if (prefer != null) c.setRequestProperty("Prefer", prefer)
            c.connectTimeout = 15_000; c.readTimeout = 25_000
            val status = c.responseCode
            if (status !in 200..299) throw MailHttpFailure(status)
            return json.parseToJsonElement(c.inputStream.bufferedReader().readText()).jsonObject
        } finally { c.disconnect() }
    }
    fun enc(s: String): String = URLEncoder.encode(s, "UTF-8").replace("+", "%20")
    fun JsonObject.str(k: String) = (this[k] as? kotlinx.serialization.json.JsonPrimitive)?.contentOrNull.orEmpty()
}

private class GmailBox(override val account: String, private val token: String) : MailBox {
    override val box = MailStore.tag(account) + ":all"
    private val base = "https://gmail.googleapis.com/gmail/v1/users/me/messages"
    private fun ids(q: String, max: Int) = with(Web) { get("$base?maxResults=$max&q=" + enc(q), token)["messages"]?.jsonArray?.map { it.jsonObject.str("id") }.orEmpty() }

    /** Everything but spam, trash and chats. */
    override fun refs(cursor: String?): List<Ref> {
        val unread = if (cursor == null) ids("is:unread -in:chats", 500).toSet() else null
        return ids("-in:chats" + if (cursor == null) "" else " before:$cursor", if (cursor == null) 300 else 100).map { Ref(ID + it, unread?.contains(it)) }
    }
    override fun after(page: List<Ref>, oldestAt: Long) = (oldestAt / 1000).toString()

    override fun fetch(refs: List<Ref>): List<MailItem> = refs.mapNotNull { r ->
        with(Web) {
            val m = get("$base/${r.id.removePrefix(ID)}?format=full&fields=internalDate,labelIds,payload", token)
            val payload = m["payload"]?.jsonObject ?: return@with null
            val headers = payload["headers"]?.jsonArray?.map { it.jsonObject }.orEmpty()
            fun h(n: String) = headers.firstOrNull { it.str("name").equals(n, true) }?.str("value").orEmpty()
            val labels = m["labelIds"]?.jsonArray?.map { it.jsonPrimitive.content }.orEmpty()
            MailBoxes.item(r.id, account, ProviderSender.fields(ProviderSender.headers(headers, "From")), h("To"), h("Subject"), text(payload), m.str("internalDate").toLongOrNull() ?: 0L, "UNREAD" in labels,
                h("List-Unsubscribe").isNotEmpty() || "CATEGORY_PROMOTIONS" in labels, "SENT" in labels, h("Reply-To"), AuthResults.trusted(h("Authentication-Results"), AuthResults.GMAIL), h("Received-SPF"), h("Return-Path"), attached(payload))
        }
    }

    private fun attached(p: JsonObject, depth: Int = 0): Boolean = with(Web) {
        p.str("filename").isNotBlank() || (depth < 6 && p["parts"]?.jsonArray?.any { attached(it.jsonObject, depth+1) } == true)
    }

    private fun text(p: JsonObject, depth: Int = 0): String = with(Web) {
        if (depth > 6) return ""
        val type = p.str("mimeType")
        if (type.startsWith("text/") && p.str("filename").isEmpty())
            return p["body"]?.jsonObject?.str("data")?.takeIf { it.isNotEmpty() }?.let { runCatching { String(Base64.decode(it, Base64.URL_SAFE)) }.getOrNull() }.orEmpty().let { if (type.startsWith("text/html")) app.vigil.security.email.MailBody.text(it) else it }
        val parts = p["parts"]?.jsonArray?.map { it.jsonObject }.orEmpty()
        val chosen = if (type == "multipart/alternative") listOfNotNull(parts.lastOrNull { text(it, depth + 1).count(Char::isLetter) >= 20 } ?: parts.firstOrNull()) else parts
        chosen.joinToString("\n") { text(it, depth + 1) }
    }
    override fun close() {}
    private companion object { const val ID = "g:" }
}

private class OutlookBox(override val account: String, private val token: String, private val folder: String) : MailBox {
    override val box = MailStore.tag(account) + ":" + folder
    private val page = HashMap<String, JsonObject>()

    override fun refs(cursor: String?): List<Ref> = with(Web) {
        page.clear()
        val list = outlookPage(folder) {
            get("https://graph.microsoft.com/v1.0/me/mailFolders/$folder/messages?\$top=50&\$orderby=" + enc("receivedDateTime desc") +
                (if (cursor == null) "" else "&\$filter=" + enc("receivedDateTime lt $cursor")) +
                "&\$select=" + enc("id,subject,from,toRecipients,replyTo,body,hasAttachments,receivedDateTime,isRead,internetMessageHeaders"), token,
                "outlook.body-content-type=\"text\", IdType=\"ImmutableId\"")
        }
        list.map { m -> page["o:" + m.str("id")] = m; Ref("o:" + m.str("id"), m["isRead"]?.jsonPrimitive?.booleanOrNull == false) }
    }
    override fun after(page: List<Ref>, oldestAt: Long): String = Instant.ofEpochMilli(oldestAt).toString()

    override fun fetch(refs: List<Ref>): List<MailItem> = refs.mapNotNull { r ->
        val m = page[r.id] ?: return@mapNotNull null
        with(Web) {
            fun person(o: JsonObject?): String { val e = o?.get("emailAddress")?.jsonObject ?: return ""; return "\"" + e.str("name").replace("\"", "") + "\" <" + e.str("address") + ">" }
            val headers = m["internetMessageHeaders"]?.jsonArray?.map { it.jsonObject }.orEmpty()
            fun h(n: String) = headers.firstOrNull { it.str("name").equals(n, true) }?.str("value").orEmpty()
            val sender = (m["from"] as? JsonObject)?.get("emailAddress") as? JsonObject
            val from = if (sender == null) "" else ProviderSender.graph(sender.str("address"), sender.str("name"), headers)
            MailBoxes.item(r.id, account, from, m["toRecipients"]?.jsonArray?.joinToString { person(it.jsonObject) }.orEmpty(), m.str("subject"),
                (m["body"] as? JsonObject)?.str("content").orEmpty().let { if (app.vigil.security.email.MailBody.looksHtml(it)) app.vigil.security.email.MailBody.text(it) else it }, runCatching { Instant.parse(m.str("receivedDateTime")).toEpochMilli() }.getOrDefault(0L),
                m["isRead"]?.jsonPrimitive?.booleanOrNull == false, h("List-Unsubscribe").isNotEmpty(), folder == "sentitems",
                person(m["replyTo"]?.jsonArray?.firstOrNull()?.jsonObject), AuthResults.trusted(h("Authentication-Results"), AuthResults.OUTLOOK), h("Received-SPF"), h("Return-Path"), m["hasAttachments"]?.jsonPrimitive?.booleanOrNull)
        }
    }
    override fun close() {}
}

internal class ImapBox(override val account: String, private val shared: Shared, private val folder: IMAPFolder, private val sentFolder: Boolean,
                       /** The sender check, when this mailbox's own server wrote it ([AuthResults.trusted]). */
                       private val stamp: (String) -> String = { "" }) : MailBox {
    class Shared(val store: javax.mail.Store, var users: Int)
    private val valid = folder.uidValidity
    override val box = MailStore.tag(account) + ":" + folder.fullName + ":" + valid
    private fun uid(id: String) = id.substringAfterLast(':').toLong()

    override fun refs(cursor: String?): List<Ref> {
        val top = if (cursor == null) folder.messageCount else {
            val uid = cursor.toLong()
            // The email the last page ended with may have been deleted since.
            folder.getMessageByUID(uid)?.let { it.messageNumber - 1 } ?: folder.getMessagesByUID(1, uid - 1).filterNotNull().maxOfOrNull { it.messageNumber } ?: 0
        }
        if (top < 1) return emptyList()
        val msgs = folder.getMessages(maxOf(1, top - (if (cursor == null) 300 else 100) + 1), top)
        folder.fetch(msgs, FetchProfile().apply { add(UIDFolder.FetchProfileItem.UID); add(FetchProfile.Item.FLAGS) })
        return msgs.reversed().map { Ref("i:$box:" + folder.getUID(it), !it.isSet(Flags.Flag.SEEN)) }
    }
    override fun after(page: List<Ref>, oldestAt: Long) = page.minOf { uid(it.id) }.toString()

    override fun fetch(refs: List<Ref>): List<MailItem> {
        val msgs = folder.getMessagesByUID(refs.map { uid(it.id) }.toLongArray()).filterNotNull().toTypedArray()
        folder.fetch(msgs, FetchProfile().apply {
            add(UIDFolder.FetchProfileItem.UID); add(FetchProfile.Item.FLAGS); add(FetchProfile.Item.ENVELOPE); add(FetchProfile.Item.CONTENT_INFO)
            for (h in listOf("From", "Authentication-Results", "Received-SPF", "Return-Path", "List-Unsubscribe")) add(h)
        })
        return msgs.mapNotNull { m ->
            runCatching {
                val unread = !m.isSet(Flags.Flag.SEEN)   // before the text is read
                fun h(n: String) = AuthResults.unfold(m.getHeader(n)?.firstOrNull().orEmpty())
                MailBoxes.item("i:$box:" + folder.getUID(m), account, ProviderSender.fields(m.getHeader("From")?.toList().orEmpty()),
                    m.getRecipients(Message.RecipientType.TO)?.joinToString { (it as? InternetAddress)?.toUnicodeString() ?: it.toString() }.orEmpty(), m.subject.orEmpty(), text(m),
                    (m.receivedDate ?: m.sentDate)?.time ?: 0L, unread, h("List-Unsubscribe").isNotEmpty(), sentFolder,
                    m.replyTo?.firstOrNull()?.toString().orEmpty(), stamp(h("Authentication-Results")), h("Received-SPF"), h("Return-Path"), if (m.isMimeType("multipart/mixed")) true else if (m.isMimeType("text/*")) false else null)
            }.onFailure { if (!folder.isOpen) throw it }.getOrNull()
        }
    }

    private fun text(p: Part, depth: Int = 0): String = when {
        depth > 6 || Part.ATTACHMENT.equals(p.disposition, true) || (p.isMimeType("text/*") && p.size > 600_000) -> ""
        p.isMimeType("text/html") -> app.vigil.security.email.MailBody.text(p.content as? String ?: "")
        p.isMimeType("text/plain") -> p.content as? String ?: ""
        p.isMimeType("multipart/*") -> (p.content as Multipart).let { mp ->
            val parts = (0 until mp.count).map { mp.getBodyPart(it) }
            if (p.isMimeType("multipart/alternative")) parts.map { text(it, depth + 1) }.let { t -> t.lastOrNull { it.count(Char::isLetter) >= 20 } ?: t.firstOrNull().orEmpty() }
            else parts.joinToString("\n") { text(it, depth + 1) }
        }
        else -> ""
    }

    override fun close() {
        runCatching { folder.close(false) }
        if (--shared.users == 0) runCatching { shared.store.close() }
    }

    companion object {
        fun all(a: ImapMail.Account): List<MailBox> {
            val session = Session.getInstance(Properties().apply {
                put("mail.imaps.ssl.enable", "true"); put("mail.imaps.ssl.checkserveridentity", "true")
                put("mail.imaps.connectiontimeout", "15000"); put("mail.imaps.timeout", "30000"); put("mail.imaps.peek", "true")
            })
            val store = session.getStore("imaps")
            store.connect(a.host, 993, a.email, a.password)
            return of(store, a.email) { AuthResults.trusted(it, a.host, a.signs) }
        }

        /** The folders of a mailbox that is already connected. */
        fun of(store: javax.mail.Store, account: String, stamp: (String) -> String = { "" }): List<MailBox> {
            try {
                val folders = store.defaultFolder.list("*").filterIsInstance<IMAPFolder>().filter { it.type and Folder.HOLDS_MESSAGES != 0 }
                fun with(attribute: String) = folders.firstOrNull { f -> runCatching { f.attributes.any { it.equals(attribute, true) } }.getOrDefault(false) }
                // Gmail's "All Mail" holds the inbox, the archive and what was sent. Elsewhere those are separate.
                val everything = with("\\All")
                val chosen = if (everything != null) listOf(everything to false)
                    else listOfNotNull((store.getFolder("INBOX") as IMAPFolder) to false, with("\\Archive")?.let { it to false }, with("\\Sent")?.let { it to true })
                val shared = Shared(store, chosen.size)
                return chosen.map { (f, sent) -> f.open(Folder.READ_ONLY); ImapBox(account, shared, f, sent, stamp) }
            } catch (t: Throwable) { runCatching { store.close() }; throw t }
        }
    }
}
