package app.vigil.security.money

import app.vigil.security.traffic.openObservedConnection

import android.Manifest
import android.content.Context
import android.util.Base64
import app.vigil.security.ai.SubscriptionDetector
import app.vigil.security.ai.Subscriptions
import app.vigil.security.ai.phone.PhoneSources
import app.vigil.security.core.CrashReporter
import app.vigil.security.core.Severity
import app.vigil.security.email.EmailOAuthManager
import app.vigil.security.email.EmailScanner
import app.vigil.security.email.AuthResults
import app.vigil.security.email.ImapMail
import java.net.HttpURLConnection
import java.net.URL
import java.net.URLEncoder
import java.time.Instant
import java.time.LocalDate
import java.time.ZoneId
import java.util.Date
import java.util.Properties
import javax.mail.Folder
import javax.mail.Message
import javax.mail.Multipart
import javax.mail.Part
import javax.mail.Session
import javax.mail.search.AndTerm
import javax.mail.search.ComparisonTerm
import javax.mail.search.OrTerm
import javax.mail.search.ReceivedDateTerm
import javax.mail.search.SubjectTerm
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive

/**
 * Looks back through what the owner connected: stored texts (where Android allows it) and each mailbox. Read only; the
 * message itself is not kept. Every email goes through Vigil's scam check first and a risky one gives nothing.
 */
object MoneySources {
    private const val DAYS = 1L
    private const val MAX_MAIL = 120
    private val WORDS = listOf("subscription", "membership", "receipt", "renew", "trial", "invoice", "your payment")
    private fun day(ms: Long) = Instant.ofEpochMilli(ms).atZone(ZoneId.systemDefault()).toLocalDate()

    private data class Mail(val from: String, val subject: String, val body: String, val ms: Long, val unsubscribe: String, val oneClick: Boolean, val box: String,
        val auth: String, val spf: String, val returnPath: String, val signatures: List<String>)

    /** What a look-back would read now. It changes when a mailbox is connected or text access is granted. */
    fun sources(ctx: Context): String = (ImapMail.accounts(ctx).map { it.email } +
        EmailOAuthManager.accounts(ctx).map { it.provider.name + ":" + it.email } +
        listOfNotNull("sms".takeIf { PhoneSources.has(ctx, Manifest.permission.READ_SMS) })).sorted().joinToString()

    private val busy = java.util.concurrent.atomic.AtomicBoolean()

    /** Run off the main thread. One look-back at a time. */
    fun scan(ctx: Context) {
        if (!Money.allowed(ctx) || !busy.compareAndSet(false, true)) return
        try { lookBack(ctx) } finally { busy.set(false) }
    }

    private fun lookBack(ctx: Context) {
        val covering = sources(ctx)
        val failed = ArrayList<String>()
        if (PhoneSources.has(ctx, Manifest.permission.READ_SMS)) runCatching {
            val oldest = System.currentTimeMillis() - DAYS * 86_400_000L
            PhoneSources.texts(ctx).filter { it.at >= oldest }.forEach { m ->
                val d = day(m.at)
                Subscriptions.observe(ctx, m.body, "SMS", d, m.address)
                Money.payment(ctx, m.body, "SMS", d)
            }
        }.onFailure { failed += "texts"; CrashReporter.recordCaught("MoneySources.sms", it) }

        val lists = HashMap<String, MailList>()
        fun take(m: Mail) {
            val now = System.currentTimeMillis()
            if (!app.vigil.security.core.NewMessages.fresh(m.ms, app.vigil.security.core.NewMessages.since(m.box, now), now)) return
            // With no context the check has no side effects: no alert, no event, nothing sent anywhere.
            val report = EmailScanner.scanMail(null, m.subject, m.from, m.body.take(60_000), auth = m.auth, receivedSpf = m.spf, returnPath = m.returnPath)
            if (report.senderCheck == "FORGED" || report.severity >= Severity.MEDIUM) return
            Subscriptions.observe(ctx, "${m.subject} ${m.body.take(20000)}", "Connected email", day(m.ms), m.from, mailbox = m.box)
            val (mailto, url) = CancelRoutes.listUnsubscribe(m.unsubscribe)
            val address = MoneyText.address(m.from).lowercase()
            if ((mailto.isNotEmpty() || url.isNotEmpty()) && address.isNotEmpty()) {
                val key = listKey(address, m.box)
                val old = lists[key]
                val covered = m.oneClick && ListDelivery.covered(m.auth, m.signatures, m.unsubscribe)
                val newest = ListDelivery.newest(old, MailList(MoneyText.displayName(m.from).ifEmpty { address }, address, mailto, url, lastSeen = day(m.ms).toString(),
                    oneClick = covered && url.isNotEmpty(), via = m.box, receivedMs = m.ms, covered = covered))
                lists[key] = newest.copy(count = (old?.count ?: 0) + 1)
            }
        }
        for (a in ImapMail.accounts(ctx)) runCatching { imap(a) { m -> take(m.copy(box = a.email, auth = AuthResults.trusted(m.auth,a.host,a.signs))) } }
            .onFailure { failed += a.email; CrashReporter.recordCaught("MoneySources.imap", it) }
        for (a in EmailOAuthManager.accounts(ctx)) {
            val google = a.provider == EmailOAuthManager.Provider.GOOGLE
            runCatching {
                val token = checkNotNull(kotlinx.coroutines.runBlocking { EmailOAuthManager.getValidToken(ctx, a.provider, a.email) })
                val collect: (Mail) -> Unit = { take(it.copy(box = a.email, auth = AuthResults.trusted(it.auth,if (google) AuthResults.GMAIL else AuthResults.OUTLOOK))) }
                if (google) gmail(token, collect) else outlook(token, collect)
            }.onFailure { failed += a.email.ifBlank { if (google) "Gmail" else "Outlook" }; CrashReporter.recordCaught("MoneySources.oauth", it) }
        }
        Money.update(ctx) { s ->
            val before = s.lists.associateBy { it.listKey }
            val refreshed = lists.values.map { it.address }.toSet()
            val merged = (s.lists.filter { it.listKey !in lists && (it.via.isNotBlank() || it.address !in refreshed) } + lists.values.map { ListDelivery.refresh(before[it.listKey], it) })
                .sortedByDescending { it.lastSeen }.take(200)
            s.copy(lists = merged, lastDeepScan = System.currentTimeMillis(), scanned = covering, scanNote = failed.joinToString())
        }
    }

    private fun imap(a: ImapMail.Account, take: (Mail) -> Unit) {
        val session = Session.getInstance(Properties().apply {
            put("mail.imaps.ssl.enable", "true")
            put("mail.imaps.ssl.checkserveridentity", "true")
            put("mail.imaps.connectiontimeout", "15000")
            put("mail.imaps.timeout", "30000")
            put("mail.imaps.peek", "true")
        })
        val store = session.getStore("imaps")
        store.connect(a.host, 993, a.email, a.password)
        try {
            val inbox = store.getFolder("INBOX")
            inbox.open(Folder.READ_ONLY)
            try {
                val since = ReceivedDateTerm(ComparisonTerm.GE, Date(System.currentTimeMillis() - DAYS * 86_400_000L))
                val money = inbox.search(AndTerm(since, OrTerm(WORDS.map { SubjectTerm(it) }.toTypedArray()))).takeLast(MAX_MAIL)
                val wanted = money.map { it.messageNumber }.toSet()
                val n = inbox.messageCount
                // The newest messages too, for the mailing lists.
                val recent = if (n == 0) emptyList() else inbox.getMessages(maxOf(1, n - 99), n).toList()
                (money + recent).distinctBy { it.messageNumber }.filter { (it.receivedDate?.time ?: 0L) >= app.vigil.security.core.NewMessages.since(a.email) }.forEach { m -> runCatching { take(read(m, m.messageNumber in wanted)) } }
            } finally { runCatching { inbox.close(false) } }
        } finally { runCatching { store.close() } }
    }

    private fun read(m: Message, whole: Boolean): Mail {
        fun top(name: String) = m.getHeader(name)?.firstOrNull().orEmpty()
        val from = (m.from?.firstOrNull() as? javax.mail.internet.InternetAddress)?.toUnicodeString().orEmpty()
        return Mail(from, m.subject.orEmpty(), if (whole) text(m).take(20000) else "", m.receivedDate?.time ?: 0L,
            m.getHeader("List-Unsubscribe")?.singleOrNull().orEmpty(),
            ListDelivery.oneClick(m.getHeader("List-Unsubscribe-Post")?.singleOrNull().orEmpty()), "",
            top("Authentication-Results"), top("Received-SPF"), top("Return-Path"), m.getHeader("DKIM-Signature")?.toList().orEmpty())
    }

    private fun text(p: Part, depth: Int = 0): String = when {
        depth > 6 || Part.ATTACHMENT.equals(p.disposition, true) -> ""
        p.isMimeType("text/plain") -> p.content as? String ?: ""
        p.isMimeType("text/html") -> strip(p.content as? String ?: "")
        p.isMimeType("multipart/*") -> (p.content as Multipart).let { mp ->
            val parts = (0 until mp.count).map { mp.getBodyPart(it) }
            val chosen = if (p.isMimeType("multipart/alternative")) listOfNotNull(parts.firstOrNull { it.isMimeType("text/plain") } ?: parts.lastOrNull()) else parts
            chosen.joinToString(" ") { text(it, depth + 1) }
        }
        else -> ""
    }


    private fun strip(html: String) = html.replace(Regex("(?is)<(script|style).*?</\\1>|<[^>]+>"), " ").replace("&nbsp;", " ").replace("&amp;", "&")

    private fun get(url: String, token: String): JsonObject {
        val c = URL(url).openObservedConnection("Subscription check") as HttpURLConnection
        try {
            c.setRequestProperty("Authorization", "Bearer $token")
            c.connectTimeout = 15_000
            c.readTimeout = 20_000
            check(c.responseCode in 200..299)
            return Json.parseToJsonElement(c.inputStream.bufferedReader().readText()).jsonObject
        } finally { c.disconnect() }
    }

    private fun JsonObject.str(k: String) = this[k]?.jsonPrimitive?.content.orEmpty()

    private fun gmail(token: String, take: (Mail) -> Unit) {
        val base = "https://gmail.googleapis.com/gmail/v1/users/me/messages"
        fun ids(q: String, max: Int) = get("$base?maxResults=$max&q=" + URLEncoder.encode(q, "UTF-8"), token)["messages"]?.jsonArray
            ?.map { it.jsonObject.str("id") }.orEmpty()
        val money = ids("newer_than:${DAYS}d subject:(" + WORDS.joinToString(" OR ") { "\"$it\"" } + ")", MAX_MAIL)
        for (id in (money + ids("newer_than:1d unsubscribe", 60)).distinct()) runCatching {
            val m = get("$base/$id?format=full", token)
            val payload = m["payload"]!!.jsonObject
            val headers = payload["headers"]!!.jsonArray.map { it.jsonObject }
            fun values(n: String) = headers.filter { it.str("name").equals(n, true) }.map { it.str("value") }
            fun header(n: String) = values(n).firstOrNull().orEmpty()
            take(Mail(header("From"), header("Subject"), body(payload, 0).take(20000), m.str("internalDate").toLongOrNull() ?: 0L,
                values("List-Unsubscribe").singleOrNull().orEmpty(),
                ListDelivery.oneClick(values("List-Unsubscribe-Post").singleOrNull().orEmpty()), "",
                header("Authentication-Results"), header("Received-SPF"), header("Return-Path"), values("DKIM-Signature")))
        }
    }

    private fun body(part: JsonObject, depth: Int): String {
        if (depth > 6 || part.str("filename").isNotEmpty()) return ""
        val data = part["body"]?.jsonObject?.str("data").orEmpty()
        val type = part.str("mimeType")
        if (data.isNotEmpty() && type.startsWith("text/")) {
            val text = String(Base64.decode(data, Base64.URL_SAFE or Base64.NO_PADDING))
            return if (type == "text/html") strip(text) else text
        }
        val parts = part["parts"]?.jsonArray?.map { it.jsonObject }.orEmpty()
        val plain = parts.firstOrNull { it.str("mimeType") == "text/plain" }
        return if (type == "multipart/alternative" && plain != null) body(plain, depth + 1) else parts.joinToString(" ") { body(it, depth + 1) }
    }

    private fun outlook(token: String, take: (Mail) -> Unit) {
        val after = Instant.ofEpochMilli(System.currentTimeMillis() - DAYS * 86_400_000L)
        val list = get("https://graph.microsoft.com/v1.0/me/messages?\$top=$MAX_MAIL&\$filter=receivedDateTime%20ge%20$after&\$orderby=receivedDateTime%20desc" +
            "&\$select=subject,from,body,receivedDateTime,internetMessageHeaders", token)["value"]?.jsonArray ?: return
        for (m in list.map { it.jsonObject }) runCatching {
            val from = m["from"]?.jsonObject?.get("emailAddress")?.jsonObject
            val headers = (m["internetMessageHeaders"] as? JsonArray)?.map { it.jsonObject }.orEmpty()
            fun values(n: String) = headers.filter { it.str("name").equals(n, true) }.map { it.str("value") }
            fun header(n: String) = values(n).firstOrNull().orEmpty()
            val body = m["body"]?.jsonObject
            val content = body?.str("content").orEmpty()
            take(Mail("${from?.str("name").orEmpty()} <${from?.str("address").orEmpty()}>", m.str("subject"),
                (if (body?.str("contentType").equals("html", true)) strip(content) else content).take(20000),
                runCatching { Instant.parse(m.str("receivedDateTime")).toEpochMilli() }.getOrDefault(0L),
                values("List-Unsubscribe").singleOrNull().orEmpty(),
                ListDelivery.oneClick(values("List-Unsubscribe-Post").singleOrNull().orEmpty()), "",
                header("Authentication-Results"), header("Received-SPF"), header("Return-Path"), values("DKIM-Signature")))
        }
    }

    /** Google Play's own subscriptions page, while the owner is looking at it. Nothing is pressed. */
    fun screen(ctx: Context, lines: List<String>) {
        runCatching {
            if (!Money.allowed(ctx)) return
            val found = PlayScreen.parse(lines, LocalDate.now()).filter { it.service != SubscriptionDetector.UNKNOWN }
            if (found.isNotEmpty()) Subscriptions.suggest(ctx, found)
        }
    }
}
