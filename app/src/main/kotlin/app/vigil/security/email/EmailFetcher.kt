package app.vigil.security.email

import android.content.Context
import android.util.Base64
import android.util.Log
import app.vigil.security.core.EventKind
import app.vigil.security.core.EventLog
import app.vigil.security.core.Notifier
import app.vigil.security.core.Prefs
import app.vigil.security.core.Severity
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import java.net.HttpURLConnection
import java.net.URL

/**
 * Fetches new emails from Gmail (REST API) and Microsoft Graph, then runs each through
 * [EmailScanner.scanRaw] locally. Only headers + body text are fetched; attachments are
 * referenced by name but never downloaded.
 *
 * Network is the only non-local part -- the actual scanning is fully offline.
 */
object EmailFetcher {

    private const val TAG = "EmailFetcher"
    private const val GMAIL_BASE = "https://gmail.googleapis.com/gmail/v1/users/me"
    private const val GRAPH_BASE = "https://graph.microsoft.com/v1.0/me"
    private const val LAST_CHECK_GOOGLE = "email_last_check_google"
    private const val LAST_CHECK_MS = "email_last_check_ms"

    private val json = Json { ignoreUnknownKeys = true }

    /** Sync bookkeeping (counters, last-check timestamps). Not secret; its own file so it never collides with Prefs ("vigil_prefs"). */
    private fun getEncryptedPrefs(ctx: Context): android.content.SharedPreferences =
        ctx.applicationContext.getSharedPreferences("vigil_email_sync", Context.MODE_PRIVATE)

    /**
     * Check for new emails on all connected providers. Called from [EmailSyncWorker].
     * Returns the number of new messages scanned.
     */
    fun fetchAll(ctx: Context): Int {
        var total = 0
        // One mailbox that fails must not keep the others from being checked.
        val end = System.nanoTime() + BUDGET_MS * 1_000_000
        val oauth = EmailOAuthManager.accounts(ctx); var left = oauth.size + ImapMail.accounts(ctx).size
        // What is left of the time is shared, so a full mailbox cannot use up the turn of the others.
        fun share(): () -> Boolean { val mine = System.nanoTime() + (end - System.nanoTime()).coerceAtLeast(0) / (left--).coerceAtLeast(1); return { System.nanoTime() < mine } }
        for (a in oauth) total += runCatching {
            if (a.provider == EmailOAuthManager.Provider.GOOGLE) fetchGoogle(ctx, a.email, share()) else fetchMicrosoft(ctx, a.email, share())
        }.onFailure { app.vigil.security.core.CrashReporter.recordCaught("EmailFetcher.fetch", it) }.getOrDefault(0)
        total += ImapMail.fetchAll(ctx, ::share)
        return total
    }

    /** Android stops a background job after ten minutes, and mail memory needs some of them. */
    private const val BUDGET_MS = 6 * 60_000L

    /** One run over one mailbox: reads how far it was checked, checks what is new, and keeps the place. Nothing new is lost on the way. */
    internal fun round(ctx: Context, key: String, box: String, oldMark: Long, inTime: () -> Boolean, list: (Long) -> MailCursor.Listing?, check: (String) -> MailCursor.Got): Int {
        val sp = getEncryptedPrefs(ctx)
        val start = System.currentTimeMillis()   // before the server is asked: what arrives from now on is for the next run
        val cursor = MailCursor.read(sp.getString(key, null), maxOf(oldMark, app.vigil.security.core.NewMessages.since(box, start)), start)
        val end = cursor.run(start, list(cursor.mark), inTime) { id ->
            check(id).also { if (it == MailCursor.Got.CHECKED) EmailOAuthManager.incrementStats(ctx, 1, 0) }
        }
        sp.edit().putString(key, end.next.text()).apply()
        if (end.givenUp > 0) EventLog.add(EventKind.SYSTEM, Severity.LOW, "Some email in $box could not be checked",
            "Vigil tried several times and could not read ${end.givenUp} of the new emails. Be careful with links and requests in mail you did not expect.", box)
        if (end.skippedOlder) EventLog.add(EventKind.SYSTEM, Severity.LOW, "Older email in $box was not checked",
            "More than ${MailCursor.LIST} emails arrived since the last check. Vigil checked the newest ${MailCursor.LIST}.", box)
        return end.checked
    }

    /** What is done with every checked email from a connected mailbox. */
    internal fun tell(ctx: Context, report: EmailReport, name: String, body: String?) {
        if (report.severity >= Severity.HIGH && report.evidence.isNotEmpty()) EmailScanner.confirm(ctx, report, name, body) {
            EmailOAuthManager.incrementStats(ctx, 0, 1)
            val e = EventLog.add(EventKind.EMAIL, report.severity, "$name: ${report.summary}", report.findings.joinToString("\n"), report.from, report.score, report.eventTags)
            Notifier.alert(ctx, EmailScanner.WARNING, EmailScanner.notice(report, name), report.severity, route = app.vigil.security.proof.ProofStore.route(e))
        } else EmailScanner.quietly(ctx, report, name, body)
    }

    /** What an answer of the mail server means for the email that was asked for. */
    internal fun got(code: Int): MailCursor.Got = when (code) {
        404, 410 -> MailCursor.Got.GONE
        // A sign-in that ran out, or a server that wants a pause: nothing is wrong with this one email.
        401, 403, 429 -> MailCursor.Got.STOP
        // No answer or a server error: usually the network, but one email can also cause it every time.
        0, 408 -> MailCursor.Got.BROKE
        else -> if (code >= 500) MailCursor.Got.BROKE else MailCursor.Got.FAILED
    }

    /** A token that works. When the server no longer takes the one Vigil has, a new one is asked for once. */
    private fun open(ctx: Context, provider: EmailOAuthManager.Provider, email: String, test: String): String? {
        fun token() = kotlinx.coroutines.runBlocking { EmailOAuthManager.getValidToken(ctx, provider, email) }
        val first = token() ?: return null
        val code = ask(test, first).code
        if (code != 401) return first.also { if (code in 200..299) MailSignIn.worked(ctx, email) }
        EmailOAuthManager.expire(ctx, provider, email)
        val second = token() ?: return null
        return when (ask(test, second).code) { 401 -> { MailSignIn.failed(ctx, email); null }; else -> second.also { MailSignIn.worked(ctx, email) } }
    }

    // ---------- Gmail REST API ----------

    private fun fetchGoogle(ctx: Context, email: String, inTime: () -> Boolean): Int {
        val token = open(ctx, EmailOAuthManager.Provider.GOOGLE, email, "$GMAIL_BASE/profile") ?: run { Log.w(TAG, "Google: no access"); return 0 }
        val sp = getEncryptedPrefs(ctx)
        return round(ctx, cursorKey("google", email), email.ifBlank { "Gmail" }, sp.getLong("${LAST_CHECK_GOOGLE}_$email", sp.getLong(LAST_CHECK_GOOGLE, 0L)), inTime,
            { since -> pages({ next -> "$GMAIL_BASE/messages?maxResults=100&q=after:${since / 1000}" + if (next == null) "" else "&pageToken=" + enc(next) }, { ask(it, token).body }) { o ->
                o["messages"]?.jsonArray?.mapNotNull { it.jsonObject["id"]?.jsonPrimitive?.content }.orEmpty() to o["nextPageToken"]?.jsonPrimitive?.content } },
            { id ->
                val r = ask("$GMAIL_BASE/messages/$id?format=full", token)
                // Gmail's list query rounds to seconds. Check the exact delivery
                // timestamp before running the scanner on the boundary message.
                r.body?.let { body ->
                    val received = runCatching {
                        json.decodeFromString<JsonObject>(body)["internalDate"]?.jsonPrimitive?.content?.toLongOrNull()
                    }.getOrNull() ?: return@let MailCursor.Got.FAILED
                    if (received < app.vigil.security.core.NewMessages.since(email)) return@let MailCursor.Got.GONE
                    val report = parseGmailMessage(ctx, body, mailbox = email) ?: return@let MailCursor.Got.FAILED
                    tell(ctx, report, "Gmail", null)
                    MailCursor.Got.CHECKED
                } ?: got(r.code)
            })
    }

    internal fun cursorKey(kind: String, email: String) = "cursor_${kind}_${email.lowercase()}"
    private fun enc(v: String) = java.net.URLEncoder.encode(v, "UTF-8").replace("+", "%20")

    /**
     * Every page of a list, up to [MailCursor.LIST] entries. [url] is given the mark of the next page. Null when not even the first page
     * came; not complete when a later one is missing.
     */
    internal fun pages(url: (String?) -> String, get: (String) -> String?, read: (JsonObject) -> Pair<List<String>, String?>): MailCursor.Listing? {
        val ids = ArrayList<String>(); var next: String? = null
        while (true) {
            val (page, after) = get(url(next))?.let { runCatching { read(json.decodeFromString<JsonObject>(it)) }.getOrNull() }
                ?: return if (next == null) null else MailCursor.Listing(ids, complete = false)
            ids += page
            if (after == null || after == next) return MailCursor.Listing(ids.take(MailCursor.LIST), more = ids.size > MailCursor.LIST)
            if (ids.size >= MailCursor.LIST) return MailCursor.Listing(ids.take(MailCursor.LIST), more = true)
            next = after
        }
    }

    private fun parseGmailMessage(ctx: Context?, rawJson: String, lookup: ((String) -> Int?)? = null, mailbox: String = ""): EmailReport? {
        return runCatching {
            val obj = json.decodeFromString<JsonObject>(rawJson)
            val payload = obj["payload"]?.jsonObject ?: return null
            val headers = payload["headers"]?.jsonArray ?: return null

            var subject = ""; var from = ""; var replyTo = ""; var auth = ""; var spf = ""; var returnPath = ""
            val more = more(headers.map { it.jsonObject })
            for (h in headers) {
                val name = h.jsonObject["name"]?.jsonPrimitive?.content?.lowercase() ?: continue
                val value = h.jsonObject["value"]?.jsonPrimitive?.content ?: continue
                when (name) {
                    "subject" -> subject = value
                    "from" -> from = value
                    "reply-to" -> replyTo = value
                    // Headers come top first: the top result is the one Gmail itself wrote.
                    "authentication-results" -> if (auth.isEmpty()) auth = value
                    "received-spf" -> if (spf.isEmpty()) spf = value
                    "return-path" -> if (returnPath.isEmpty()) returnPath = value
                }
            }

            val (body, html) = extractGmailBody(payload)
            val attachmentNames = extractGmailAttachmentNames(payload)
            EmailScanner.scanMail(ctx, subject, from, body, replyTo, attachmentNames, html, auth = AuthResults.trusted(auth, AuthResults.GMAIL), receivedSpf = spf, returnPath = returnPath, lookup = lookup, mailbox = mailbox, more = more, sent = obj["internalDate"]?.jsonPrimitive?.content?.toLongOrNull() ?: 0)
        }.getOrElse {
            Log.w(TAG, "Failed to parse Gmail message", it)
            null
        }
    }

    /** The lines that show how an email traveled. Both providers give headers as name and value, top first. */
    private fun more(h: List<JsonObject>): MailHeaders {
        fun all(name: String) = h.filter { it["name"]?.jsonPrimitive?.content.equals(name, true) }.mapNotNull { it["value"]?.jsonPrimitive?.content?.replace(Regex("\\s+"), " ") }
        return MailHeaders(all("Received"), all("Message-ID").firstOrNull().orEmpty(), all("X-Mailer").firstOrNull().orEmpty(), all("X-Originating-IP").firstOrNull().orEmpty(), all("List-Unsubscribe").isNotEmpty())
    }

    /** The words as they are seen, and the designed version with its links as they are written, when there is one. */
    private fun extractGmailBody(payload: JsonObject): Pair<String, String?> {
        val plain = StringBuilder(); val html = StringBuilder()
        fun walk(p: JsonObject, depth: Int) {
            if (depth > 6) return
            val type = p["mimeType"]?.jsonPrimitive?.content ?: ""
            val data = p["body"]?.jsonObject?.get("data")?.jsonPrimitive?.content
            if (!data.isNullOrBlank() && (type.isBlank() || type.startsWith("text/")) && p["filename"]?.jsonPrimitive?.content.isNullOrBlank())
                (if (type.startsWith("text/html")) html else plain).append(String(Base64.decode(data, Base64.URL_SAFE or Base64.NO_PADDING))).append('\n')
            p["parts"]?.jsonArray?.forEach { walk(it.jsonObject, depth + 1) }
        }
        walk(payload, 0)
        return MailBody.seen(plain.toString(), html.toString()) to html.toString().ifBlank { null }
    }

    private fun extractGmailAttachmentNames(payload: JsonObject): List<String> {
        val names = mutableListOf<String>()
        val parts = payload["parts"]?.jsonArray ?: return names
        for (part in parts) {
            val filename = part.jsonObject["filename"]?.jsonPrimitive?.content
            if (!filename.isNullOrBlank()) names.add(filename)
            // Recurse into nested multipart
            val mimeType = part.jsonObject["mimeType"]?.jsonPrimitive?.content ?: ""
            if (mimeType.startsWith("multipart/")) {
                names.addAll(extractGmailAttachmentNames(part.jsonObject))
            }
        }
        return names
    }

    /** Emails in the connected Gmail and Outlook mailboxes with one of these subjects, checked with their own headers. Read-only. */
    internal fun lookup(ctx: Context, subjects: List<String>, max: Int): List<EmailReport> {
        val out = ArrayList<EmailReport>()
        val age: (String) -> Int? = { d -> DomainAge.days(ctx, d) }
        fun quoted(v: String) = "\"" + v.replace(Regex("[\"\\\\]"), " ").trim() + "\""
        fun tokens(p: EmailOAuthManager.Provider) = EmailOAuthManager.accounts(ctx, p).mapNotNull { a ->
            runCatching { kotlinx.coroutines.runBlocking { EmailOAuthManager.getValidToken(ctx, p, a.email) } }.getOrNull() }
        tokens(EmailOAuthManager.Provider.GOOGLE).forEach { t ->
            runCatching {
                val q = subjects.joinToString(" OR ", "{", "}") { "subject:" + quoted(it) }.replace(" OR ", " ")
                val ids = ask("$GMAIL_BASE/messages?maxResults=$max&includeSpamTrash=true&q=" + enc(q), t).body?.let { json.decodeFromString<JsonObject>(it)["messages"]?.jsonArray }.orEmpty()
                ids.forEach { m -> ask("$GMAIL_BASE/messages/${m.jsonObject["id"]!!.jsonPrimitive.content}?format=full", t).body?.let { parseGmailMessage(null, it, age) }?.let(out::add) }
            }.onFailure { Log.w(TAG, "Gmail lookup failed", it) }
        }
        tokens(EmailOAuthManager.Provider.MICROSOFT).forEach { t ->
            for (subject in subjects) runCatching {
                val r = ask("$GRAPH_BASE/messages?\$top=$max&\$filter=" + enc("subject eq '" + subject.replace("'", "''") + "'") +
                    "&\$select=" + enc("subject,from,replyTo,body,internetMessageHeaders"), t).body ?: return@runCatching
                json.decodeFromString<JsonObject>(r)["value"]?.jsonArray?.forEach { m -> parseMsGraphMessage(null, m.jsonObject, age)?.let(out::add) }
            }.onFailure { Log.w(TAG, "Outlook lookup failed", it) }
        }
        return out
    }

    // ---------- Microsoft Graph API ----------

    private fun fetchMicrosoft(ctx: Context, email: String, inTime: () -> Boolean): Int {
        val token = open(ctx, EmailOAuthManager.Provider.MICROSOFT, email, "$GRAPH_BASE/messages?\$top=1&\$select=id") ?: run { Log.w(TAG, "Microsoft: no access"); return 0 }
        val sp = getEncryptedPrefs(ctx)
        return round(ctx, cursorKey("microsoft", email), email.ifBlank { "Outlook" }, sp.getLong("${LAST_CHECK_MS}_$email", sp.getLong(LAST_CHECK_MS, 0L)), inTime,
            { since ->
                val first = "$GRAPH_BASE/messages?\$top=100&\$filter=" + enc("receivedDateTime ge ${java.time.Instant.ofEpochMilli(since)}") + "&\$orderby=" + enc("receivedDateTime desc") + "&\$select=id"
                pages({ it ?: first }, { ask(it, token, STABLE_IDS).body }) { o ->
                    // The next page is an address chosen by the server. The sign-in goes to Microsoft and nowhere else.
                    o["value"]?.jsonArray?.mapNotNull { it.jsonObject["id"]?.jsonPrimitive?.content }.orEmpty() to o["@odata.nextLink"]?.jsonPrimitive?.content?.also { require(it.startsWith("https://graph.microsoft.com/")) }
                }
            },
            { id ->
                // `attachments` is a navigation property: it needs $expand, not $select.
                val r = ask("$GRAPH_BASE/messages/" + enc(id) + "?\$select=" + enc("subject,from,replyTo,body,hasAttachments,receivedDateTime,internetMessageHeaders") + "&\$expand=" + enc("attachments(\$select=name)"), token, STABLE_IDS)
                val report = r.body?.let { t -> runCatching { json.decodeFromString<JsonObject>(t) }.getOrNull() }?.let { parseMsGraphMessage(ctx, it, mailbox = email) }
                if (report != null) { tell(ctx, report, "Outlook", null); MailCursor.Got.CHECKED } else if (r.body != null) MailCursor.Got.FAILED else got(r.code)
            })
    }
    /** Without this an email gets a new id when it is moved to another folder. */
    private const val STABLE_IDS = "IdType=\"ImmutableId\""

    private fun parseMsGraphMessage(ctx: Context?, msg: JsonObject, lookup: ((String) -> Int?)? = null, mailbox: String = ""): EmailReport? {
        return runCatching {
            val subject = msg["subject"]?.jsonPrimitive?.content ?: ""
            val fromObj = msg["from"]?.jsonObject?.get("emailAddress")?.jsonObject
            val fromEmail = fromObj?.get("address")?.jsonPrimitive?.content ?: ""
            val fromName = fromObj?.get("name")?.jsonPrimitive?.content ?: ""
            val from = if (fromName.isNotBlank()) "$fromName <$fromEmail>" else fromEmail

            val replyToArr = msg["replyTo"]?.jsonArray
            val replyTo = replyToArr?.firstOrNull()?.jsonObject
                ?.get("emailAddress")?.jsonObject
                ?.get("address")?.jsonPrimitive?.content ?: ""

            val bodyObj = msg["body"]?.jsonObject
            val bodyContent = bodyObj?.get("content")?.jsonPrimitive?.content ?: ""
            val isHtml = bodyObj?.get("contentType")?.jsonPrimitive?.content.equals("html", ignoreCase = true)

            val attachments = mutableListOf<String>()
            msg["attachments"]?.jsonArray?.forEach { att ->
                att.jsonObject["name"]?.jsonPrimitive?.content?.let { attachments.add(it) }
            }

            var auth = ""; var spf = ""; var returnPath = ""
            val more = more(msg["internetMessageHeaders"]?.jsonArray?.map { it.jsonObject }.orEmpty())
            msg["internetMessageHeaders"]?.jsonArray?.forEach { h ->
                val value = h.jsonObject["value"]?.jsonPrimitive?.content ?: return@forEach
                when (h.jsonObject["name"]?.jsonPrimitive?.content?.lowercase()) {
                    "authentication-results" -> if (auth.isEmpty()) auth = value
                    "received-spf" -> if (spf.isEmpty()) spf = value
                    "return-path" -> if (returnPath.isEmpty()) returnPath = value
                }
            }
            EmailScanner.scanMail(ctx, subject, from, bodyContent, replyTo, attachments, if (isHtml) bodyContent else null, AuthResults.trusted(auth, AuthResults.OUTLOOK), spf, returnPath, lookup, mailbox, more = more,
                sent = msg["receivedDateTime"]?.jsonPrimitive?.content?.let { t -> runCatching { java.time.Instant.parse(t).toEpochMilli() }.getOrNull() } ?: 0)
        }.getOrElse {
            Log.w(TAG, "Failed to parse Graph message", it)
            null
        }
    }

    // ---------- HTTP helper ----------

    /** [code] is 0 when there was no answer at all. [body] is there only when the server said yes. */
    private class Reply(val code: Int, val body: String?)

    private fun ask(url: String, bearerToken: String, prefer: String? = null): Reply {
        return runCatching {
            val conn = URL(url).openConnection() as HttpURLConnection
            conn.requestMethod = "GET"
            conn.setRequestProperty("Authorization", "Bearer $bearerToken")
            conn.setRequestProperty("Accept", "application/json")
            if (prefer != null) conn.setRequestProperty("Prefer", prefer)
            conn.connectTimeout = 15_000
            conn.readTimeout = 15_000

            val code = conn.responseCode
            val resp = if (code in 200..299) conn.inputStream.bufferedReader().readText()
            else {
                val err = conn.errorStream?.bufferedReader()?.readText() ?: ""
                Log.w(TAG, "GET ${url.substringBefore('?')} -> $code: ${err.take(200)}")
                null
            }
            conn.disconnect()
            Reply(code, resp)
        }.getOrElse {
            Log.e(TAG, "HTTP GET failed: ${url.substringBefore('?')}", it)
            Reply(0, null)
        }
    }
}
