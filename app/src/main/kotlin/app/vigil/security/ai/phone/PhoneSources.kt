package app.vigil.security.ai.phone

import app.vigil.security.traffic.openObservedConnection

import android.Manifest
import android.content.Context
import android.content.pm.PackageManager
import android.net.Uri
import android.provider.ContactsContract
import androidx.core.content.ContextCompat
import app.vigil.security.email.EmailOAuthManager
import app.vigil.security.email.ImapMail
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import java.net.HttpURLConnection
import java.net.URL
import java.util.Properties
import javax.mail.FetchProfile
import javax.mail.Flags
import javax.mail.Folder
import javax.mail.Multipart
import javax.mail.Part
import javax.mail.Session
import javax.mail.internet.InternetAddress

/** Reads the person's mail, texts and contacts when they ask. Read only, and nothing is stored. Run off the main thread. */
internal object PhoneSources {
    /** How far back a search looks in each mailbox. Said to the person, so "nothing found" is not read as "never". */
    const val MAIL_DEPTH = 40

    fun has(ctx: Context, permission: String) = ContextCompat.checkSelfPermission(ctx, permission) == PackageManager.PERMISSION_GRANTED

    data class Mail(val accounts: Int, val failed: List<String>, val items: List<Found>)

    fun mail(ctx: Context, bodies: Boolean = false): Mail {
        val items = ArrayList<Found>()
        val failed = ArrayList<String>()
        var accounts = 0
        fun read(name: String, block: () -> List<Found>) {
            accounts++
            runCatching { val now = System.currentTimeMillis(); val floor = app.vigil.security.core.NewMessages.since(name, now); items += block().filter { app.vigil.security.core.NewMessages.fresh(it.at, floor, now) } }.onFailure { failed += name }
        }
        ImapMail.accounts(ctx).forEach { a -> read(a.email) { imap(a, bodies) } }
        for (a in EmailOAuthManager.accounts(ctx)) {
            val google = a.provider == EmailOAuthManager.Provider.GOOGLE
            val name = a.email.ifBlank { if (google) "Gmail" else "Outlook" }
            read(name) {
                val token = checkNotNull(kotlinx.coroutines.runBlocking { EmailOAuthManager.getValidToken(ctx, a.provider, a.email) })
                if (google) gmail(token, name, bodies) else outlook(token, name, bodies)
            }
        }
        return Mail(accounts, failed, items)
    }

    private fun imap(a: ImapMail.Account, bodies: Boolean): List<Found> {
        val session = Session.getInstance(Properties().apply {
            put("mail.imaps.ssl.enable", "true")
            put("mail.imaps.ssl.checkserveridentity", "true")
            put("mail.imaps.connectiontimeout", "15000")
            put("mail.imaps.timeout", "20000")
            // Reading a message here must not mark it as read.
            put("mail.imaps.peek", "true")
        })
        val store = session.getStore("imaps")
        store.connect(a.host, 993, a.email, a.password)
        try {
            val inbox = store.getFolder("INBOX")
            inbox.open(Folder.READ_ONLY)
            try {
                val n = inbox.messageCount
                if (n == 0) return emptyList()
                val msgs = inbox.getMessages(maxOf(1, n - MAIL_DEPTH + 1), n)
                inbox.fetch(msgs, FetchProfile().apply { add(FetchProfile.Item.ENVELOPE); add(FetchProfile.Item.FLAGS) })
                return msgs.mapNotNull { m ->
                    runCatching {
                        if (bodies && (m.receivedDate?.time ?: 0L) < app.vigil.security.core.NewMessages.since(a.email)) return@runCatching null
                        val from = m.from?.firstOrNull() as? InternetAddress
                        Found(from?.personal ?: from?.address.orEmpty(), m.subject.orEmpty(), text(m).take(if (bodies) 100_000 else 4000),
                            m.receivedDate?.time ?: 0L, a.email, from?.address.orEmpty(), !m.isSet(Flags.Flag.SEEN))
                    }.getOrNull()
                }
            } finally { runCatching { inbox.close(false) } }
        } finally { runCatching { store.close() } }
    }

    /** The plain words of a message. Attachments are not opened. */
    private fun text(p: Part, depth: Int = 0): String = when {
        depth > 6 || Part.ATTACHMENT.equals(p.disposition, true) -> ""
        p.isMimeType("text/plain") -> p.content as? String ?: ""
        p.isMimeType("text/html") -> (p.content as? String).orEmpty().replace(Regex("(?is)<(script|style).*?</\\1>|<[^>]+>"), " ")
        p.isMimeType("multipart/*") -> (p.content as Multipart).let { mp ->
            val parts = (0 until mp.count).map { mp.getBodyPart(it) }
            val chosen = if (p.isMimeType("multipart/alternative")) listOfNotNull(parts.firstOrNull { it.isMimeType("text/plain") } ?: parts.lastOrNull()) else parts
            chosen.joinToString(" ") { text(it, depth + 1) }
        }
        else -> ""
    }

    private fun get(url: String, token: String): JsonObject {
        val c = URL(url).openObservedConnection("Mail check") as HttpURLConnection
        try {
            c.setRequestProperty("Authorization", "Bearer $token")
            c.connectTimeout = 15_000
            c.readTimeout = 15_000
            check(c.responseCode in 200..299)
            return Json.parseToJsonElement(c.inputStream.bufferedReader().readText()).jsonObject
        } finally { c.disconnect() }
    }

    private fun sender(header: String): Pair<String, String> {
        val a = runCatching { InternetAddress.parseHeader(header, false).firstOrNull() }.getOrNull()
        return (a?.personal ?: a?.address ?: header) to a?.address.orEmpty()
    }

    private fun gmail(token: String, account: String, bodies: Boolean): List<Found> {
        val base = "https://gmail.googleapis.com/gmail/v1/users/me/messages"
        val after = if (bodies) "&q=after%3A" + app.vigil.security.core.NewMessages.since(account) / 1000 else ""
        val ids = get("$base?maxResults=$MAIL_DEPTH&labelIds=INBOX$after", token)["messages"]?.jsonArray ?: return emptyList()
        return ids.map { ref ->
            val id = ref.jsonObject["id"]!!.jsonPrimitive.content
            val format = if (bodies) "full&fields=internalDate,labelIds,payload" else "metadata&metadataHeaders=From&metadataHeaders=Subject"
            val m = get("$base/$id?format=$format", token)
            val headers = m["payload"]!!.jsonObject["headers"]!!.jsonArray.map { it.jsonObject }
            fun header(n: String) = headers.firstOrNull { it["name"]?.jsonPrimitive?.content.equals(n, true) }?.get("value")?.jsonPrimitive?.content.orEmpty()
            val (name, address) = sender(header("From"))
            val snippet = m["snippet"]?.jsonPrimitive?.content.orEmpty().replace("&#39;", "'").replace("&quot;", "\"").replace("&amp;", "&")
            val content = if (bodies) app.vigil.security.email.EmailFetcher.extractGmailBody(m.getValue("payload").jsonObject).first.take(100_000) else snippet
            Found(name, header("Subject"), content, m["internalDate"]?.jsonPrimitive?.content?.toLongOrNull() ?: 0L, account, address,
                m["labelIds"]?.jsonArray?.any { it.jsonPrimitive.content == "UNREAD" } == true)
        }
    }

    internal fun outlookBody(message: JsonObject): String {
        val body = message["body"] as? JsonObject ?: return ""
        val value = body["content"]?.jsonPrimitive?.content.orEmpty()
        return if (body["contentType"]?.jsonPrimitive?.content.equals("html", true))
            app.vigil.security.email.MailBody.text(value) else value
    }

    private fun outlook(token: String, account: String, bodies: Boolean): List<Found> {
        val field = if (bodies) "body" else "bodyPreview"
        val since = if (bodies) "&\$filter=receivedDateTime%20ge%20" + java.time.Instant.ofEpochMilli(app.vigil.security.core.NewMessages.since(account)) else ""
        val list = get("https://graph.microsoft.com/v1.0/me/mailFolders/inbox/messages?\$top=$MAIL_DEPTH&\$orderby=receivedDateTime%20desc" +
            "&\$select=subject,from,$field,receivedDateTime,isRead$since", token)["value"]?.jsonArray ?: return emptyList()
        return list.map { it.jsonObject }.map { m ->
            fun s(k: String) = m[k]?.jsonPrimitive?.content.orEmpty()
            val from = m["from"]?.jsonObject?.get("emailAddress")?.jsonObject
            val address = from?.get("address")?.jsonPrimitive?.content.orEmpty()
            val content = if (!bodies) s("bodyPreview") else {
                outlookBody(m)
            }
            Found(from?.get("name")?.jsonPrimitive?.content ?: address, s("subject"), content.take(100_000),
                runCatching { java.time.Instant.parse(s("receivedDateTime")).toEpochMilli() }.getOrDefault(0L), account, address,
                m["isRead"]?.jsonPrimitive?.booleanOrNull == false)
        }
    }

    /** The newest stored texts. Needs READ_SMS, which the Google Play edition does not have. */
    fun texts(ctx: Context): List<Found> {
        val out = ArrayList<Found>()
        ctx.contentResolver.query(Uri.parse("content://sms/inbox"), arrayOf("address", "body", "date", "read"), "date BETWEEN ? AND ?", arrayOf(app.vigil.security.core.NewMessages.since().toString(), System.currentTimeMillis().toString()), "date DESC")?.use { c ->
            val names = HashMap<String, String>()
            val contacts = has(ctx, Manifest.permission.READ_CONTACTS)
            while (c.moveToNext() && out.size < 300) {
                val number = c.getString(0).orEmpty()
                val name = names.getOrPut(number) { nameOf(ctx, number) ?: number }
                out += Found(name, "", c.getString(1).orEmpty(), c.getLong(2), "SMS", number, c.getInt(3) == 0, savedContact = if (contacts) name != number else null)
            }
        }
        return out
    }

    private fun nameOf(ctx: Context, number: String): String? {
        if (number.isBlank() || !has(ctx, Manifest.permission.READ_CONTACTS)) return null
        return runCatching {
            val uri = Uri.withAppendedPath(ContactsContract.PhoneLookup.CONTENT_FILTER_URI, Uri.encode(number))
            ctx.contentResolver.query(uri, arrayOf(ContactsContract.PhoneLookup.DISPLAY_NAME), null, null, null)?.use { if (it.moveToFirst()) it.getString(0) else null }
        }.getOrNull()
    }

    /** The names in the contacts, so they can be taken out of a training example. Empty without the permission. */
    fun names(ctx: Context): List<String> = if (!has(ctx, Manifest.permission.READ_CONTACTS)) emptyList() else runCatching {
        ctx.contentResolver.query(ContactsContract.Contacts.CONTENT_URI, arrayOf(ContactsContract.Contacts.DISPLAY_NAME_PRIMARY), null, null, null)?.use { c ->
            buildList { while (c.moveToNext() && size < 5_000) c.getString(0)?.let(::add) } }.orEmpty()
    }.getOrDefault(emptyList())

    data class Person(val name: String, val value: String)

    /** Contacts whose name has the words asked for, with their numbers or email addresses. A whole-name match wins. */
    fun contacts(ctx: Context, who: String, email: Boolean): List<Person> {
        if (!has(ctx, Manifest.permission.READ_CONTACTS)) return emptyList()
        val uri = if (email) ContactsContract.CommonDataKinds.Email.CONTENT_URI else ContactsContract.CommonDataKinds.Phone.CONTENT_URI
        val column = if (email) ContactsContract.CommonDataKinds.Email.ADDRESS else ContactsContract.CommonDataKinds.Phone.NUMBER
        val wanted = who.lowercase().removePrefix("my ").split(' ').filter { it.isNotEmpty() }
        val out = ArrayList<Person>()
        ctx.contentResolver.query(uri, arrayOf(ContactsContract.Contacts.DISPLAY_NAME, column), null, null, null)?.use { c ->
            while (c.moveToNext()) {
                val name = c.getString(0) ?: continue
                val value = c.getString(1) ?: continue
                val parts = name.lowercase().split(' ')
                if (wanted.isNotEmpty() && wanted.all { it in parts }) out += Person(name, value)
            }
        }
        val exact = out.filter { it.name.equals(who.removePrefix("my "), true) }
        return exact.ifEmpty { out }.distinctBy { it.name to it.value.filter { ch -> ch.isLetterOrDigit() } }
    }
}
