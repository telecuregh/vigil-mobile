package app.vigil.security.train

import app.vigil.security.traffic.Outbound
import app.vigil.security.traffic.observedStatus

import app.vigil.security.traffic.openObservedConnection

import android.content.Context
import app.vigil.security.BuildConfig
import app.vigil.security.ai.phone.PhoneSources
import app.vigil.security.core.CrashReporter
import app.vigil.security.core.PrivateRecords
import app.vigil.security.core.ServerTrust
import app.vigil.security.edition.Edition
import app.vigil.security.enterprise.EnterpriseClient
import app.vigil.security.ml.MessageModel
import app.vigil.security.ml.ModelRules
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.async
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.withContext
import kotlinx.serialization.Serializable
import kotlinx.serialization.builtins.ListSerializer
import kotlinx.serialization.json.Json
import java.io.File
import java.io.IOException
import java.net.HttpURLConnection
import java.net.URL
import java.security.SecureRandom
import java.util.Base64
import java.util.Locale
import java.util.UUID

/** One example as it travels, in the agreed order. Nothing about the phone or its owner is in it. */
@Serializable
internal data class SharedExample(val id: String, val delete_key: String, val label: String, val channel: String, val lang: String, val text: String, val model: Int, val app: Int, val consent: Int)

/** Kept on this phone only: what it takes to have an example deleted again. [sure] is false when the server's answer never came. */
@Serializable
internal data class SentExample(val id: String, val key: String, val label: Int, val text: String, val at: Long, val sure: Boolean)

/** Every decision about sending an example. Kept apart from the phone, so it can be tested. */
internal object ExampleRules {
    const val MAX_TEXT = 1500
    const val SHOWN = 160
    private val json = Json { encodeDefaults = true }

    enum class Outcome { SENT, LIMIT, REFUSED, /** It certainly did not leave this phone. */ OFFLINE, /** It may have arrived. */ UNSURE }

    /** What the person is shown first. */
    fun suggestion(message: String, people: Collection<String>) = fit(Scrub.text(message, people))

    /** Exactly what is sent for what is in the box: only invisible control characters and the ends change. */
    fun fit(text: String): String {
        val t = buildString {
            var i = 0
            while (i < text.length) {
                val c = text[i]
                when {
                    c.isHighSurrogate() && i + 1 < text.length && text[i + 1].isLowSurrogate() -> { append(c).append(text[i + 1]); i++ }
                    c.isSurrogate() -> Unit
                    c == '\n' || c == '\t' -> append(' ')
                    !c.isISOControl() -> append(c)
                }
                i++
            }
        }.trim()
        return if (t.length <= MAX_TEXT) t else t.take(MAX_TEXT).let { if (it.last().isHighSurrogate()) it.dropLast(1) else it }.trim()
    }

    fun channel(kind: String) = when (kind.uppercase(Locale.ROOT)) { "SMS" -> "sms"; "MESSAGE", "CHAT" -> "chat"; "EMAIL" -> "email"; "CALL" -> "call"; else -> "other" }

    /** The language of the text as far as it is known: English is recognized, another one is taken from the phone. xx: not known. */
    fun lang(text: String, phone: String): String = when {
        MessageModel.english(MessageModel.clean(text)) -> "en"
        phone.length == 2 && phone != "en" && phone.all { it in 'a'..'z' } -> phone
        else -> "xx"
    }

    fun make(label: Int, kind: String, text: String, phone: String, model: Int, app: Int, random: SecureRandom = SecureRandom()): SharedExample? {
        val t = fit(text)
        if (t.isEmpty() || label !in 0..1) return null
        val key = Base64.getUrlEncoder().withoutPadding().encodeToString(ByteArray(32).also(random::nextBytes))
        return SharedExample(UUID.randomUUID().toString(), key, if (label == 1) "scam" else "safe", channel(kind), lang(t, phone), t, model, app, 1)
    }
    fun body(e: SharedExample): String = json.encodeToString(SharedExample.serializer(), e)

    fun outcome(code: Int) = when (code) { 200, 201 -> Outcome.SENT; 429 -> Outcome.LIMIT; in 300..499 -> Outcome.REFUSED; else -> Outcome.UNSURE }
    /** Without a connection nothing was sent. After any other fault it may have arrived, so it can still be taken back. */
    fun outcome(e: IOException) = if (e is java.net.UnknownHostException || e is java.net.ConnectException || e is java.net.NoRouteToHostException || e is NotAllowed) Outcome.OFFLINE else Outcome.UNSURE
    class NotAllowed : IOException("address")

    /** What the server is told to delete. The id is not in the address, so it is in no server's list of visited addresses. */
    fun deletion(id: String): String = kotlinx.serialization.json.JsonObject(mapOf("id" to kotlinx.serialization.json.JsonPrimitive(id))).toString()
    /** The new way of deleting; a server that does not know it yet (404) is asked the [old] way. */
    fun delete(new: () -> Int, old: () -> Int): Int = new().let { if (it == 404) old() else it }

    /** Only to the makers of Vigil. A company's own console never gets anybody's message. */
    fun mayGoTo(url: String) = ModelRules.safeAddress(url) && ServerTrust.isOfficial(url)
}

/**
 * Messages a person chose to give to the makers of Vigil. Each one is shown first and sent by one tap; there is no setting that
 * sends by itself. The key that deletes it stays on this phone, so whoever sent it can take it back and nobody else can.
 */
internal object ExampleShare {
    /** Off in the Google Play edition, where the data safety form would have to say so first. Nothing below runs without it. */
    const val IN_THIS_EDITION = Edition.FULL

    /** The two requests, giving the status. Tests answer from memory. */
    internal interface Wire { fun send(ctx: Context, body: String): Int; fun delete(ctx: Context, id: String, key: String): Int }
    internal var wire: Wire = Https
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val json = Json { ignoreUnknownKeys = true }
    private val list = ListSerializer(SentExample.serializer())
    private var store: PrivateRecords? = null
    private val _sent = MutableStateFlow(emptyList<SentExample>())
    /** Newest last. */
    val sent: StateFlow<List<SentExample>> = _sent

    /** The server takes examples from phones with a plan only, so others are not asked. */
    fun offered(ctx: Context): Boolean = IN_THIS_EDITION && runCatching {
        ExampleRules.mayGoTo(EnterpriseClient.baseUrl()) && EnterpriseClient.authHeaders(ctx).let { "Authorization" in it || "X-License-Key" in it }
    }.getOrDefault(false)

    suspend fun suggestion(ctx: Context, message: String): String = withContext(Dispatchers.IO) { ExampleRules.suggestion(message, PhoneSources.names(ctx)) }

    /** Only the kind of fault: the message of a JSON error repeats what it was reading. */
    private fun note(where: String, t: Throwable) = CrashReporter.recordCaught("ExampleShare.$where", IllegalStateException(t.javaClass.simpleName))

    @Synchronized private fun records(ctx: Context) = store ?: PrivateRecords(File(ctx.applicationContext.noBackupFilesDir, "sent_examples.sealed")).also { store = it }
    @Synchronized private fun read(ctx: Context): List<SentExample> = records(ctx).read { if (it.isBlank()) emptyList() else json.decodeFromString(list, it) }.orEmpty()
    @Synchronized private fun change(ctx: Context, f: (List<SentExample>) -> List<SentExample>) {
        val next = f(read(ctx))
        records(ctx).write(json.encodeToString(list, next))
        _sent.value = next
    }
    suspend fun load(ctx: Context) = withContext(Dispatchers.IO) { runCatching { _sent.value = read(ctx) }.onFailure { note("load", it) }; Unit }

    /** Finishes even when the screen is closed meanwhile, so that what was sent is always in the list. */
    suspend fun send(context: Context, e: SharedExample): ExampleRules.Outcome { val ctx = context.applicationContext; return scope.async { sendNow(ctx, e) }.await() }

    private fun sendNow(ctx: Context, e: SharedExample): ExampleRules.Outcome {
        if (!IN_THIS_EDITION) return ExampleRules.Outcome.REFUSED
        // Written down before it goes. If that fails it is not sent: it could not be taken back.
        val mine = SentExample(e.id, e.delete_key, if (e.label == "scam") 1 else 0, e.text.take(ExampleRules.SHOWN), System.currentTimeMillis(), false)
        var again = false
        try { change(ctx) { l -> again = l.any { it.id == e.id }; if (again) l else l + mine } }
        catch (t: Throwable) { note("write", t); return ExampleRules.Outcome.REFUSED }
        val now = try { ExampleRules.outcome(wire.send(ctx, ExampleRules.body(e))) } catch (x: IOException) { ExampleRules.outcome(x) } catch (_: Exception) { ExampleRules.Outcome.UNSURE }
        // An earlier try may have arrived, even if this one surely did not.
        val end = if (again && now != ExampleRules.Outcome.SENT) ExampleRules.Outcome.UNSURE else now
        runCatching { change(ctx) { l -> when (end) {
            ExampleRules.Outcome.SENT -> l.map { if (it.id == e.id) it.copy(sure = true) else it }
            ExampleRules.Outcome.UNSURE -> l
            else -> l.filter { it.id != e.id }
        } } }.onFailure { note("note", it) }
        return end
    }

    /** True once the server said that it is gone. Until then it stays in the list. */
    suspend fun takeBack(context: Context, s: SentExample): Boolean { val ctx = context.applicationContext; return scope.async {
        val code = try { wire.delete(ctx, s.id, s.key) } catch (_: Exception) { 0 }
        code in 200..299 && runCatching { change(ctx) { l -> l.filter { it.id != s.id } } }.isSuccess
    }.await() }

    private object Https : Wire {
        private fun open(path: String): HttpURLConnection {
            val base = EnterpriseClient.baseUrl()
            if (!ExampleRules.mayGoTo(base)) throw ExampleRules.NotAllowed()
            return (URL(base + path).openObservedConnection("Example sharing") as HttpURLConnection).apply {
                connectTimeout = 15_000; readTimeout = 30_000; instanceFollowRedirects = false; useCaches = false
                setRequestProperty("User-Agent", "ShieldLark/${BuildConfig.VERSION_NAME}"); setRequestProperty("Accept", "application/json")
            }
        }
        override fun send(ctx: Context, body: String): Int {
            val c = open("/api/device/examples")
            EnterpriseClient.authHeaders(ctx).forEach { (k, v) -> c.setRequestProperty(k, v) }
            return try {
                c.requestMethod = "POST"; c.doOutput = true; c.setRequestProperty("Content-Type", "application/json")
                val bytes = body.toByteArray(); c.setFixedLengthStreamingMode(bytes.size)
                c.outputStream.use { it.write(bytes) }; c.observedStatus(Outbound.EXAMPLE)
            } finally { c.disconnect() }
        }
        /** The key alone is enough, so the server isn't told which phone asks, and it works without a plan. */
        override fun delete(ctx: Context, id: String, key: String): Int = ExampleRules.delete(new = {
            val c = open("/api/device/examples/delete")
            try {
                c.requestMethod = "POST"; c.doOutput = true; c.setRequestProperty("Content-Type", "application/json"); c.setRequestProperty("X-Delete-Key", key)
                c.outputStream.use { it.write(ExampleRules.deletion(id).toByteArray()) }; c.responseCode
            } finally { c.disconnect() }
        }, old = {
            val c = open("/api/device/examples/$id")
            try { c.requestMethod = "DELETE"; c.setRequestProperty("X-Delete-Key", key); c.responseCode } finally { c.disconnect() }
        })
    }
}
