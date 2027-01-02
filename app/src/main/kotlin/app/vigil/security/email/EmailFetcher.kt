package app.vigil.security.email

import app.vigil.security.traffic.openObservedConnection

import android.content.Context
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
 * [EmailScanner.scanMail]. Gmail may include file bytes alongside the message.
 * Inspect supplied bytes locally. Additional provider reads require the explicit mailbox setting.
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

    /** True when a provider needs another attempt. Always give every other mailbox its turn. */
    internal fun fetchAll(ctx: Context, active: () -> Boolean = { true }): Boolean {
        var retry = false
        val end = System.nanoTime() + BUDGET_MS * 1_000_000
        val oauth = runCatching { EmailOAuthManager.screeningAccounts(ctx) }.getOrElse { retry = true; emptyList() }
        val imap = runCatching { ImapMail.screeningAccounts(ctx) }.getOrElse { retry = true; emptyList() }
        var left = oauth.size + imap.size
        fun share(): () -> Boolean {
            val mine = System.nanoTime() + (end - System.nanoTime()).coerceAtLeast(0) / (left--).coerceAtLeast(1)
            return { active() && System.nanoTime() < mine }
        }
        for (a in oauth) {
            if (!active()) return true
            val job = EmailOAuthManager.begin(ctx, a) ?: continue
            val result = runCatching {
                if (a.provider == EmailOAuthManager.Provider.GOOGLE) fetchGoogle(ctx, a.email, job, share())
                else fetchMicrosoft(ctx, a.email, job, share())
            }.onFailure { Log.w(TAG, "Mailbox check interrupted") }.getOrNull()
            if (MailHealth.finish(ctx, job, result)) retry = true
        }
        if (!active()) return true
        if (ImapMail.fetchAll(ctx, imap, ::share)) retry = true
        return retry
    }

    /** Android stops a background job after ten minutes, and mail memory needs some of them. */
    private const val BUDGET_MS = 6 * 60_000L

    /** One run over one mailbox: reads how far it was checked, checks what is new, and keeps the place. Nothing new is lost on the way. */
    internal fun round(ctx: Context, job: MailHealth.Attempt, box: String, oldMark: Long, inTime: () -> Boolean, list: (Long) -> MailCursor.Listing?, check: (String) -> MailCursor.Got): MailCursor.End {
        val sp = getEncryptedPrefs(ctx)
        val start = System.currentTimeMillis()   // before the server is asked: what arrives from now on is for the next run
        val cursor = MailCursor.resume(sp.getString(job.key, null), maxOf(oldMark, app.vigil.security.core.NewMessages.connectedSince(box)), start)
        val listing = if (job.current() && inTime()) list(cursor.mark) else null
        val end = cursor.run(start, listing, { job.current() && inTime() }) { id ->
            check(id).also { if (it == MailCursor.Got.CHECKED && job.current()) EmailOAuthManager.incrementStats(ctx, 1, 0) }
        }
        if (!job.current()) return end
        if (end.unavailable > 0) EventLog.add(EventKind.SYSTEM, Severity.LOW, "Pending mail is no longer available for screening",
            "Some messages left the screening window or the mailbox before they could be checked.", box)
        if (end.givenUp > 0) EventLog.add(EventKind.SYSTEM, Severity.LOW, "Some email in $box could not be checked",
            "ShieldLark tried several times and could not read ${end.givenUp} of the new emails. Be careful with links and requests in mail you did not expect.", box)
        if (end.skippedOlder) EventLog.add(EventKind.SYSTEM, Severity.LOW, "Older email in $box was not checked",
            "More than ${MailCursor.LIST} emails arrived since the last check. ShieldLark checked the newest ${MailCursor.LIST}.", box)
        return end
    }

    /** What is done with every checked email from a connected mailbox. */
    internal fun tell(ctx: Context, report: EmailReport, name: String, body: String?, id: String) {
        if (report.severity >= Severity.HIGH && report.evidence.isNotEmpty()) EmailScanner.confirm(ctx, report, name, body) {
            val text = body ?: report.source?.written?.takeIf { it.isNotBlank() } ?: report.bodyPreview
            val update = EmailScanner.deliveries.record(report, "$name: " + report.summary, report.from, text, providerId = "$name/$id")
                ?: return@confirm null
            val e = update.event
            EmailOAuthManager.incrementStats(ctx, 0, 1)
            if (update.fresh && app.vigil.security.core.AlertDedup.firstMessage("Email", report.from, report.subject + "\n" + text,
                    app.vigil.security.core.AlertDedup.mailbox(report.source?.mailbox.orEmpty(), report.source?.sent.toString()))) {
                Notifier.alert(ctx, EmailScanner.warning(report), EmailScanner.notice(report, name), report.severity, route = app.vigil.security.proof.ProofStore.route(e))
            }
            e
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
    private fun open(ctx: Context, provider: EmailOAuthManager.Provider, email: String, job: MailHealth.Attempt, test: String): String? {
        fun token() = kotlinx.coroutines.runBlocking { EmailOAuthManager.getValidToken(ctx, provider, email) }
        if (!job.current()) return null
        val first = token()?.takeIf { job.current() } ?: return null
        val code = ask(test, first).code
        if (!job.current()) return null
        if (code in 200..299) return first.also { MailSignIn.worked(ctx, email) }
        if (code != 401 || !EmailOAuthManager.expire(ctx, provider, email, first, job)) return null
        val second = token()?.takeIf { job.current() } ?: return null
        val next = ask(test, second).code
        if (!job.current()) return null
        return when (next) {
            401 -> { MailSignIn.failed(ctx, email); null }
            in 200..299 -> second.also { MailSignIn.worked(ctx, email) }
            else -> null
        }
    }

    // ---------- Gmail REST API ----------

    private fun fetchGoogle(ctx: Context, email: String, job: MailHealth.Attempt, inTime: () -> Boolean): MailCursor.End? {
        if (!inTime()) return null
        val token = open(ctx, EmailOAuthManager.Provider.GOOGLE, email, job, "$GMAIL_BASE/profile") ?: run { Log.w(TAG, "Google: no access"); return null }
        val sp = getEncryptedPrefs(ctx)
        return round(ctx, job, email.ifBlank { "Gmail" }, sp.getLong("${LAST_CHECK_GOOGLE}_$email", sp.getLong(LAST_CHECK_GOOGLE, 0L)), inTime,
            { since -> pages({ next -> "$GMAIL_BASE/messages?maxResults=100&q=after:${since / 1000}" + if (next == null) "" else "&pageToken=" + enc(next) }, { if (job.current() && inTime()) ask(it, token).body else null }) { o ->
                require("messages" in o || o["resultSizeEstimate"]?.jsonPrimitive?.content == "0")
                o["messages"]?.jsonArray?.map { MailProviderData.id(it.jsonObject) }.orEmpty() to MailProviderData.continuation(o, "nextPageToken") } },
            { id ->
                val r = ask("$GMAIL_BASE/messages/" + enc(id) + "?format=full", token)
                // Gmail's list query rounds to seconds. Check the exact delivery
                // timestamp before running the scanner on the boundary message.
                r.body?.let { body ->
                    val received = runCatching {
                        val item = json.decodeFromString<JsonObject>(body)
                        require(MailProviderData.id(item) == id)
                        item["internalDate"]?.jsonPrimitive?.content?.toLongOrNull()
                    }.getOrNull() ?: return@let MailCursor.Got.FAILED
                    if (received < app.vigil.security.core.NewMessages.since(email)) return@let MailCursor.Got.GONE
                    if (!job.current()) return@let MailCursor.Got.STOP
                    val downloads = MailDownloads({ job.current() && inTime() && Prefs.mailAttachmentDownloads })
                    val report = parseGmailMessage(ctx, body, mailbox = email, fetch = downloads.provider(true, id, token))
                        ?: return@let MailCursor.Got.FAILED
                    if (!job.current()) return@let MailCursor.Got.STOP
                    tell(ctx, report, "Gmail", null, id)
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
        val ids = LinkedHashSet<String>(); var next: String? = null
        val pages = mutableSetOf<String>()
        while (true) {
            val (page, after) = get(url(next))?.let { runCatching { read(json.decodeFromString<JsonObject>(it)) }.getOrNull() }
                ?: return if (next == null) null else MailCursor.Listing(ids.toList(), complete = false)
            ids += page
            if (after != null && (after.isBlank() || !pages.add(after) || pages.size > MailCursor.LIST))
                return MailCursor.Listing(ids.take(MailCursor.LIST), complete = false)
            if (after == null) return MailCursor.Listing(ids.take(MailCursor.LIST), more = ids.size > MailCursor.LIST)
            if (ids.size >= MailCursor.LIST) return MailCursor.Listing(ids.take(MailCursor.LIST), more = true)
            next = after
        }
    }

    internal fun parseGmailMessage(ctx: Context?, rawJson: String, lookup: ((String) -> Int?)? = null, mailbox: String = "",
        fetch: ((String, Long) -> ByteArray?)? = null): EmailReport? {
        return runCatching {
            val obj = json.decodeFromString<JsonObject>(rawJson)
            val payload = obj["payload"]?.jsonObject ?: return null
            val headers = payload["headers"]?.jsonArray ?: return null

            val rows = headers.map { it.jsonObject }
            fun first(name: String) = ProviderSender.headers(rows, name).firstOrNull().orEmpty()
            val subject = first("Subject")
            val from = ProviderSender.forScreening(ProviderSender.headers(rows, "From"))
            val replyTo = first("Reply-To")
            val auth = if (ProviderSender.single(from) == null) "" else first("Authentication-Results")
            val spf = first("Received-SPF")
            val returnPath = first("Return-Path")
            val more = more(rows)

            val (body, html) = extractGmailBody(payload)
            val files = GmailAttachments(payload)
            val trusted = AuthResults.trusted(auth, AuthResults.GMAIL)
            val checked = EmailScanner.scanMail(ctx, subject, from, body, replyTo, files.names, html, auth = trusted, receivedSpf = AuthResults.corroboratedSpf(trusted, spf), returnPath = returnPath, lookup = lookup, mailbox = mailbox, more = more, sent = obj["internalDate"]?.jsonPrimitive?.content?.toLongOrNull() ?: 0)
            files.finish(checked, html, fetch)
        }.getOrElse {
            Log.w(TAG, "Failed to parse Gmail message")
            null
        }
    }

    /** The lines that show how an email traveled. Both providers give headers as name and value, top first. */
    private fun more(h: List<JsonObject>): MailHeaders {
        fun all(name: String) = h.filter { it["name"]?.jsonPrimitive?.content.equals(name, true) }.mapNotNull { it["value"]?.jsonPrimitive?.content?.replace(Regex("\\s+"), " ") }
        return MailHeaders(all("Received"), all("Message-ID").firstOrNull().orEmpty(), all("X-Mailer").firstOrNull().orEmpty(), all("X-Originating-IP").firstOrNull().orEmpty(), all("List-Unsubscribe").isNotEmpty())
    }

    /** The words as they are seen, and the designed version with its links as they are written, when there is one. */
    internal fun extractGmailBody(payload: JsonObject): Pair<String, String?> = MailProviderData.gmailBody(payload)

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
                for (m in ids) {
                    val id = runCatching { MailProviderData.id(m.jsonObject) }.getOrNull() ?: continue
                    val origin = "$GMAIL_BASE/messages/" + enc(id) + "?format=full"
                    ask(origin, t).body?.let { parseGmailMessage(null, it, age) }?.let(out::add)
                }
            }.onFailure { Log.w(TAG, "Gmail lookup failed") }
        }
        tokens(EmailOAuthManager.Provider.MICROSOFT).forEach { t ->
            for (subject in subjects) runCatching {
                val r = ask("$GRAPH_BASE/messages?\$top=$max&\$filter=" + enc("subject eq '" + subject.replace("'", "''") + "'") +
                    "&\$select=" + enc("subject,from,replyTo,body,internetMessageHeaders,receivedDateTime,hasAttachments") +
                    "&\$expand=" + enc(ATTACHMENT_FIELDS), t).body ?: return@runCatching
                json.decodeFromString<JsonObject>(r)["value"]?.jsonArray?.forEach { m -> parseMsGraphMessage(null, m.jsonObject, age)?.let(out::add) }
            }.onFailure { Log.w(TAG, "Outlook lookup failed") }
        }
        return out
    }

    // ---------- Microsoft Graph API ----------

    private fun fetchMicrosoft(ctx: Context, email: String, job: MailHealth.Attempt, inTime: () -> Boolean): MailCursor.End? {
        if (!inTime()) return null
        val token = open(ctx, EmailOAuthManager.Provider.MICROSOFT, email, job, "$GRAPH_BASE/messages?\$top=1&\$select=id") ?: run { Log.w(TAG, "Microsoft: no access"); return null }
        val sp = getEncryptedPrefs(ctx)
        return round(ctx, job, email.ifBlank { "Outlook" }, sp.getLong("${LAST_CHECK_MS}_$email", sp.getLong(LAST_CHECK_MS, 0L)), inTime,
            { since ->
                val first = "$GRAPH_BASE/messages?\$top=100&\$filter=" + enc("receivedDateTime ge ${java.time.Instant.ofEpochMilli(since)}") + "&\$orderby=" + enc("receivedDateTime desc") + "&\$select=id"
                pages({ it ?: first }, { if (job.current() && inTime()) ask(it, token, STABLE_IDS).body else null }) { o ->
                    // The next page is an address chosen by the server. The sign-in goes to Microsoft and nowhere else.
                    o.getValue("value").jsonArray.map { MailProviderData.id(it.jsonObject) } to MailProviderData.continuation(o, "@odata.nextLink")?.also { require(MailProviderData.graphPage(it)) }
                }
            },
            { id ->
                // `attachments` is a navigation property: it needs $expand, not $select.
                val message = "$GRAPH_BASE/messages/" + enc(id) + "?\$select=" +
                    enc("id,subject,from,replyTo,body,hasAttachments,receivedDateTime,internetMessageHeaders")
                val expanded = ask(message + "&\$expand=" + enc(ATTACHMENT_FIELDS), token, STABLE_IDS)
                // Some mailbox types do not support expanding the attachment collection.
                // Keep screening the body. A missing collection is reported as incomplete.
                val r = if (expanded.code in setOf(400, 501) && job.current() && inTime())
                    ask(message, token, STABLE_IDS) else expanded
                if (!job.current()) return@round MailCursor.Got.STOP
                val report = r.body?.let { t -> runCatching { json.decodeFromString<JsonObject>(t) }.getOrNull() }?.let { item ->
                    val received = runCatching {
                        require(MailProviderData.id(item) == id)
                        java.time.Instant.parse(item.getValue("receivedDateTime").jsonPrimitive.content).toEpochMilli()
                    }
                        .getOrNull() ?: return@round MailCursor.Got.FAILED
                    if (received < app.vigil.security.core.NewMessages.since(email)) return@round MailCursor.Got.GONE
                    val downloads = MailDownloads({ job.current() && inTime() && Prefs.mailAttachmentDownloads })
                    parseMsGraphMessage(ctx, item, mailbox = email, fetch = downloads.provider(false, id, token))
                }
                if (!job.current()) return@round MailCursor.Got.STOP
                if (report != null) { tell(ctx, report, "Outlook", null, id); MailCursor.Got.CHECKED } else if (r.body != null) MailCursor.Got.FAILED else got(r.code)
            })
    }
    /** Without this an email gets a new id when it is moved to another folder. */
    private const val ATTACHMENT_FIELDS = "attachments(\$select=id,name,contentType,size,isInline)"
    private const val STABLE_IDS = "IdType=\"ImmutableId\""

    internal fun parseMsGraphMessage(ctx: Context?, msg: JsonObject, lookup: ((String) -> Int?)? = null, mailbox: String = "",
        fetch: ((String, Long) -> ByteArray?)? = null): EmailReport? {
        return runCatching {
            val subject = msg["subject"]?.jsonPrimitive?.content ?: ""
            val fromObj = msg["from"]?.jsonObject?.get("emailAddress")?.jsonObject
            val fromEmail = fromObj?.get("address")?.jsonPrimitive?.content ?: ""
            val fromName = fromObj?.get("name")?.jsonPrimitive?.content ?: ""
            val headers = msg["internetMessageHeaders"]?.jsonArray?.map { it.jsonObject }.orEmpty()
            val from = ProviderSender.graph(fromEmail, fromName, headers)

            val replyToArr = msg["replyTo"]?.jsonArray
            val replyTo = replyToArr?.firstOrNull()?.jsonObject
                ?.get("emailAddress")?.jsonObject
                ?.get("address")?.jsonPrimitive?.content ?: ""

            val (bodyContent, html) = MailProviderData.graphBody(msg["body"] as? JsonObject ?: return null)

            val files = ProviderAttachments().apply { graph(msg, fetch) }

            fun first(name: String) = ProviderSender.headers(headers, name).firstOrNull().orEmpty()
            val auth = if (ProviderSender.single(from) == null) "" else first("Authentication-Results")
            val spf = first("Received-SPF")
            val returnPath = first("Return-Path")
            val more = more(headers)
            val trusted = AuthResults.trusted(auth, AuthResults.OUTLOOK)
            val checked = EmailScanner.scanMail(ctx, subject, from, bodyContent, replyTo, files.names, html, trusted, AuthResults.corroboratedSpf(trusted, spf), returnPath, lookup, mailbox, more = more,
                sent = msg["receivedDateTime"]?.jsonPrimitive?.content?.let { t -> runCatching { java.time.Instant.parse(t).toEpochMilli() }.getOrNull() } ?: 0)
            files.finish(checked, html)
        }.getOrElse {
            Log.w(TAG, "Failed to parse Graph message")
            null
        }
    }

    // ---------- HTTP helper ----------

    /** [code] is 0 when there was no answer at all. [body] is there only when the server said yes. */
    private class Reply(val code: Int, val body: String?)

    private fun ask(url: String, bearerToken: String, prefer: String? = null): Reply {
        return runCatching {
            val conn = URL(url).openObservedConnection("Mail check") as HttpURLConnection
            try {
                conn.instanceFollowRedirects = false
                conn.useCaches = false
                conn.requestMethod = "GET"
                conn.setRequestProperty("Authorization", "Bearer $bearerToken")
                conn.setRequestProperty("Accept", "application/json")
                if (prefer != null) conn.setRequestProperty("Prefer", prefer)
                conn.connectTimeout = 15_000
                conn.readTimeout = 15_000
                val code = conn.responseCode
                if (code == 200) Reply(code, MailProviderData.read(conn.inputStream))
                else {
                    Log.w(TAG, "Mailbox request returned HTTP $code")
                    Reply(if (code in 200..299) 0 else code, null)
                }
            } finally { conn.disconnect() }
        }.getOrElse {
            Log.w(TAG, "Mailbox request interrupted")
            Reply(0, null)
        }
    }
}
