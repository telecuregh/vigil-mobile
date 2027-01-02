package app.vigil.security.ai

import app.vigil.security.traffic.Outbound
import app.vigil.security.traffic.observedStatus

import app.vigil.security.traffic.openObservedConnection

import android.content.Context
import app.vigil.security.gateway.UserAiPolicy
import app.vigil.security.gateway.AiSecurityGateway.UserEvent
import app.vigil.security.identity.IdentityStore
import app.vigil.security.identity.PrivacyActivity
import app.vigil.security.BuildConfig
import app.vigil.security.core.CrashReporter
import app.vigil.security.core.Prefs
import app.vigil.security.enterprise.EnterpriseClient
import app.vigil.security.gateway.AiSecurityGateway
import app.vigil.security.gateway.GatewayRules
import app.vigil.security.gateway.GuardPrefs
import app.vigil.security.gateway.PromptFence
import app.vigil.security.license.Licensing
import app.vigil.security.ml.ScamJudge
import kotlinx.coroutines.runBlocking
import java.net.HttpURLConnection
import java.net.URL
import java.util.concurrent.PriorityBlockingQueue
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicLong

/**
 * Runs Vigil's AI read of a message (see ScamJudge). The on-device AI goes first, so the message never leaves the phone.
 * Vigil's own server is the backup, only when the person switched that on (GuardPrefs.serverBackup, off by default) and
 * the on-device AI is not installed or gave no usable answer. Before anything is sent, email addresses, phone numbers, long
 * numbers and link paths are removed; the server uses only Vigil's own AI and keeps nothing. No third-party AI is used.
 * On a phone enrolled in an organization, "Vigil's server" is the organization's: see [onOrganizationServer].
 *
 * Everything handed to [ask] was written by someone else, so it goes through the AI Security Gateway on the way in
 * (screened for text aimed at an AI checker) and the model's reply goes through it on the way out.
 */
object AiScamCheck {
    /**
     * [engine] is [ON_DEVICE] or [SERVER]. [answered] is false in one case only: no AI gave a usable answer, and the
     * message itself talks to an AI checker. The verdict then carries no AI opinion; ScamJudge.decide still lists the
     * message to check because of what it contains.
     */
    data class Result(val verdict: ScamJudge.Verdict, val engine: String, val answered: Boolean = true,
                      /** Some of a long message was not read. "Found nothing" would then not be true. */
                      val unread: Boolean = false)

    const val ON_DEVICE = "on-device"
    const val SERVER = "ShieldLark's server"

    /** One read at a time on its own thread: the on-device AI takes a few seconds and must never hold up screening. */
    private val order = AtomicLong()
    // Allow an urgent review to pass routine work. After twelve newer jobs the older
    // review wins even during a burst. Never interrupt the model or drop a review.
    internal class Review(private val seq: Long, urgent: Boolean, private val task: () -> Unit) : Runnable, Comparable<Review> {
        private val rank = if (urgent) seq else seq + 12L
        override fun compareTo(other: Review) = compareValuesBy(this, other, Review::rank, Review::seq)
        override fun run() = task()
    }
    private val exec = ThreadPoolExecutor(1, 1, 0L, TimeUnit.MILLISECONDS, PriorityBlockingQueue<Runnable>()) { r ->
        Thread(r, "vigil-ai-check").apply { isDaemon = true }
    }
    /** The most messages the AI reads in a day; Settings and the Calls & texts screen name it. */
    const val DAILY_CAP = 80
    /** On this phone nothing is sent and nothing is paid for, so only battery limits it. */
    const val PHONE_CAP = 400
    fun dailyCap(ctx: Context): Int = if (LocalLlm.canJudge(ctx)) PHONE_CAP else DAILY_CAP

    /** Answers already given, so the same words seen as a text, a notification and on screen are read once. Memory only. */
    private val answers = object : LinkedHashMap<String, Result>(64, 0.75f, true) {
        override fun removeEldestEntry(eldest: MutableMap.MutableEntry<String, Result>?) = size > 300
    }

    /**
     * Whether a message goes to the AI. Always when a scam could be hiding in it by its wording. With "AI reads every message"
     * on, any real sentence from someone who is not a saved contact goes too, but only to a strong model on this phone.
     */
    fun worth(ctx: Context, text: String, fromContact: Boolean): Boolean = ScamJudge.worthAsking(text) ||
        (!fromContact && Prefs.aiReadsAll && LocalLlm.strongPlanner(ctx) && ScamJudge.readable(text))

    // A routine message is eligible only through the local "read every message" setting.
    // Decide once for the whole message, before splitting it or trying any model.
    internal fun mayUseBackup(text: String, phoneOnly: Boolean): Boolean =
        !phoneOnly && ScamJudge.worthAsking(text)

    /** One blocking read on this phone only, already checked against the text. Null when no AI could read it. */
    fun look(ctx: Context, text: String, channel: String, fromContact: Boolean = false): ScamJudge.Decision? =
        ask(ctx, text, channel, fromContact, phoneOnly = true)?.let { ScamJudge.decide(it.verdict, text, fromContact).copy(unread = it.unread) }

    /** The AI's opinion in one line, for a check the person asked for. "" when no AI could read it. */
    fun note(ctx: Context, text: String, channel: String): String {
        val d = look(ctx, text, channel) ?: return ""
        return when (d.outcome) {
            ScamJudge.Outcome.ALERT, ScamJudge.Outcome.CHECK -> d.evidence
            ScamJudge.Outcome.NONE -> nothing(d.unread)
        }
    }

    /** What may be said when the AI saw no scam. Never that it found nothing in a message it did not read to the end. */
    fun nothing(unread: Boolean): String = if (unread) PART else "ShieldLark's AI read it and found nothing that looks like a scam. That is not proof that it is safe."
    const val PART = "This message is too long for ShieldLark's AI to read all of it. The parts it did not read were not checked by the AI, so check the message yourself."

    private const val MAX_REPLY_BYTES = 64 * 1024
    private const val DAY_MS = 86_400_000L

    /** True when an AI can read messages on this phone right now: the on-device AI, or the server backup if switched on. */
    fun available(ctx: Context): Boolean = Prefs.aiScamCheck && Licensing.has(Licensing.Feature.AI_CHECK) &&
        (LocalLlm.canJudge(ctx) || GuardPrefs.serverBackup(ctx))

    /**
     * True when the backup check would send text to an organization's server and not to Vigil's own: the phone is enrolled,
     * or it has left an organization and still uses that organization's address.
     */
    fun onOrganizationServer(): Boolean = (app.vigil.security.edition.Edition.FULL && Prefs.orgToken.isNotBlank()) || EnterpriseClient.baseUrl() != BuildConfig.ENTERPRISE_URL.trimEnd('/')

    /** The host the backup check sends text to, for Settings. */
    fun serverHost(): String = EnterpriseClient.baseUrl().substringAfter("://").substringBefore('/')

    /** Where [engine] runs, in the words shown to the person. */
    fun place(engine: String): String = when {
        engine == ON_DEVICE -> "on this phone"
        onOrganizationServer() -> "on your organization's server"
        else -> "on ShieldLark's server"
    }

    /** Where the AI runs now, for Settings: one of the answers of [place], or "" when no AI can read messages. */
    fun engineLabel(ctx: Context): String = when {
        LocalLlm.canJudge(ctx) -> place(ON_DEVICE)
        GuardPrefs.serverBackup(ctx) -> place(SERVER)
        else -> ""
    }

    fun later(urgent: Boolean = false, block: () -> Unit) {
        exec.execute(Review(order.getAndIncrement(), urgent) {
            try { block() } catch (t: Throwable) { CrashReporter.recordCaught("AiScamCheck", t) }
        })
    }

    /**
     * Blocking: call from a background thread. Null when no AI could read it (none installed, offline, daily cap).
     * [ruleVerdict] is what the rules already decided about this message ("safe", "suspicious" or "scam"). It is sent
     * to the server backup so the server holds the same line as the phone: an AI may raise it, never lower it.
     * [phoneOnly]: never use the server for this text, whatever the backup setting says.
     */
    fun ask(ctx: Context, text: String, channel: String, fromContact: Boolean, ruleVerdict: String = "safe", phoneOnly: Boolean = false, facts: List<String> = emptyList()): Result? {
        if (!available(ctx)) return null
        val local = !mayUseBackup(text, phoneOnly) || !GuardPrefs.serverBackup(ctx) || runCatching {
            val privateText = UserAiPolicy.localOnly(text, IdentityStore.identities.value.map { it.value })
            val block = privateText || ScamJudge.aimed(text).isNotEmpty()
            if (block) AiSecurityGateway.userEvent(ctx, if (privateText) UserEvent.IDENTITY else UserEvent.UNTRUSTED, false)
            block
        }.getOrDefault(true)
        val parts = ScamJudge.parts(text)
        return ScamJudge.worst(parts, { one(ctx, it, channel, fromContact, ruleVerdict, local, facts) }, { it.unread || !it.answered }) { r, part ->
            ScamJudge.decide(r.verdict, part, fromContact).outcome to r.verdict.label
        }?.let { (r, unread) -> r.copy(unread = unread) }
    }

    /** One part of a message, at most [ScamJudge.MAX_CHARS] long. */
    private fun one(ctx: Context, text: String, channel: String, fromContact: Boolean, ruleVerdict: String, phoneOnly: Boolean, facts: List<String>): Result? {
        val key = ScamJudge.key(text, channel, fromContact, facts)
        synchronized(answers) { answers[key] }?.takeIf { !phoneOnly || it.engine == ON_DEVICE }?.let { return it }
        if (!underDailyCap(ctx)) return null
        val kind = if (channel.equals(GatewayRules.EMAIL, ignoreCase = true)) GatewayRules.EMAIL else GatewayRules.MESSAGE
        val screened = try { AiSecurityGateway.screenUntrusted(ctx, text, kind, channel) }
        catch (t: Throwable) { CrashReporter.recordCaught("AiScamCheck.screen", t); null }

        if (screened == null || !screened.allowed) return null
        var tried = ""
        if (LocalLlm.canJudge(ctx)) {
            tried = ON_DEVICE
            var cut = false
            usable(ctx, onDevice(ctx, text, channel, fromContact, facts) { cut = true })?.let { v -> return Result(v, ON_DEVICE, unread = cut).also { synchronized(answers) { answers[key] = it } } }
        }
        // One address for the whole exchange: the server that was asked how it handles text is the one that gets it.
        val address = EnterpriseClient.baseUrl()
        if (!phoneOnly && GuardPrefs.canSend(ctx, address) && GuardPrefs.serverReady(ctx, address) &&
            screened.action == AiSecurityGateway.Action.ALLOW) {
            if (tried.isEmpty()) tried = SERVER
            usable(ctx, server(ctx, address, text, channel, fromContact, ruleVerdict))?.let { return Result(it, SERVER) }
        }
        // No AI answered. A message that talks to an AI checker is still worth listing: real messages don't, and such
        // text is also what could have knocked the model off its answer. "suspicious" with no quotes carries no AI
        // opinion and can never be read as "the AI says safe".
        return if (AiSecurityGateway.aimedAtAi(screened))
            Result(ScamJudge.Verdict("suspicious", "", "", "", ""), tried.ifEmpty { ON_DEVICE }, answered = false)
        else null
    }

    /**
     * The model's reply, checked by the gateway before anything in it is used. A reply the gateway blocks is not used at
     * all. The AI's own free words are always reduced to plain words (no links, numbers or addresses).
     */
    private fun usable(ctx: Context, reply: String?): ScamJudge.Verdict? {
        if (reply.isNullOrBlank()) return null
        val checked = try { runBlocking { AiSecurityGateway.validateModelOutput(ctx, reply, GatewayRules.JUDGE) } }
        catch (t: Throwable) { CrashReporter.recordCaught("AiScamCheck.validate", t); null }
        if (checked != null && !AiSecurityGateway.isPermitted(checked)) return null
        return ScamJudge.parse(reply)?.let(ScamJudge::plainWords)
    }

    /**
     * The on-device model, with the instructions measured for it. Its prompt limit is counted in tokens, which this code
     * can't count ahead of time, so the message is offered at smaller sizes too (ScamJudge.CAPS): the engine takes the
     * first one that fits, instead of the message going unread. [cut] is called when words were left out for that.
     */
    private fun onDevice(ctx: Context, text: String, channel: String, fromContact: Boolean, facts: List<String>, cut: () -> Unit): String? {
        val length = text.trim().length
        val prompts = ScamJudge.CAPS.filterIndexed { i, cap -> i == 0 || length > cap }.map { cap -> ScamJudge.prompt(text, channel, fromContact, PromptFence.newToken(), cap, facts) }
        return LocalLlm.judge(ctx, { model -> if (model.legacy) ScamJudge.SYSTEM else ScamJudge.SYSTEM_PHONE }, ScamJudge.SCHEMA, prompts) { if (it > 0) cut() }
    }

    /** Vigil's own server (POST /api/assistant/judge). Null when offline, not linked (503) or anything else went wrong. */
    private fun server(ctx: Context, address: String, text: String, channel: String, fromContact: Boolean, ruleVerdict: String): String? =
        if (serverKeepsToItsOwnAi(ctx, address)) judgeOnServer(ctx, address, text, channel, fromContact, ruleVerdict) else null

    private fun judgeOnServer(ctx: Context, address: String, text: String, channel: String, fromContact: Boolean, ruleVerdict: String): String? = try {
        val source = if (channel.equals(GatewayRules.EMAIL, true)) GatewayRules.EMAIL else GatewayRules.MESSAGE
        val body = ScamJudge.serverRequest(text, source, fromContact, ruleVerdict)
        val c = (URL("$address/api/assistant/judge").openObservedConnection("AI message check") as HttpURLConnection).apply {
            instanceFollowRedirects = false; requestMethod = "POST"; connectTimeout = 10_000; readTimeout = 25_000; doOutput = true
            setRequestProperty("Content-Type", "application/json"); setRequestProperty("User-Agent", "ShieldLark/${BuildConfig.VERSION_NAME}")
            EnterpriseClient.authHeaders(ctx).forEach { (k, v) -> setRequestProperty(k, v) }
        }
        try {
            if (!Prefs.aiScamCheck || !Licensing.has(Licensing.Feature.AI_CHECK) || !GuardPrefs.canSend(ctx, address)) {
                null
            } else if (UserAiPolicy.localOnly(text, IdentityStore.identities.value.map { it.value })) {
                AiSecurityGateway.userEvent(ctx, UserEvent.IDENTITY, false)
                null
            } else {
                PrivacyActivity.note(PrivacyActivity.Use.AI_BACKUP, c.url.host)
                c.outputStream.use { it.write(body.toString().toByteArray()) }
                AiSecurityGateway.userEvent(ctx, UserEvent.SERVER, true)
                val code = c.observedStatus(Outbound.MESSAGE)
                val raw = if (code == 200) c.inputStream.use { input ->
                    val buf = ByteArray(MAX_REPLY_BYTES); var n = 0
                    while (n < buf.size) { val r = input.read(buf, n, buf.size - n); if (r < 0) break; n += r }
                    String(buf, 0, n, Charsets.UTF_8)
                } else null
                val reply = ScamJudge.serverReply(code, raw)
                if (reply.pauseMs > 0) GuardPrefs.pauseServer(ctx, address, reply.pauseMs)
                reply.answer
            }
        } finally { c.disconnect() }
    } catch (e: Exception) {
        null   // offline or the server could not be reached: the rules still decide
    }

    /**
     * Asks the server, without sending any message text, whether it keeps a message to Vigil's own AI. An older server
     * has no such answer (404) and might hand the text to a third-party AI, so it is never sent one. A yes is trusted
     * for a day and for this [address] only; each judged reply is still checked for who answered it (ScamJudge.serverReply).
     */
    private fun serverKeepsToItsOwnAi(ctx: Context, address: String): Boolean {
        if (GuardPrefs.serverConfirmed(ctx, address)) return true
        return try {
            val c = (URL("$address/api/assistant/judge/engine").openObservedConnection("AI service status") as HttpURLConnection).apply {
                instanceFollowRedirects = false; requestMethod = "GET"; connectTimeout = 10_000; readTimeout = 10_000
                setRequestProperty("User-Agent", "ShieldLark/${BuildConfig.VERSION_NAME}")
                EnterpriseClient.authHeaders(ctx).forEach { (k, v) -> setRequestProperty(k, v) }
            }
            try {
                val code = c.responseCode
                val raw = if (code == 200) c.inputStream.use { input ->
                    val buf = ByteArray(2048); var n = 0
                    while (n < buf.size) { val r = input.read(buf, n, buf.size - n); if (r < 0) break; n += r }
                    String(buf, 0, n, Charsets.UTF_8)
                } else null
                val check = ScamJudge.engineCheck(code, raw)
                if (check.ok) GuardPrefs.confirmServer(ctx, address, DAY_MS) else if (check.pauseMs > 0) GuardPrefs.pauseServer(ctx, address, check.pauseMs)
                check.ok
            } finally { c.disconnect() }
        } catch (e: Exception) {
            false   // offline or unreachable: nothing was sent, and the rules still decide
        }
    }

    /** A cap per day keeps a flood of texts from running the battery or the AI budget down. */
    private fun underDailyCap(ctx: Context): Boolean {
        val sp = ctx.getSharedPreferences("ai_check", Context.MODE_PRIVATE)
        val day = System.currentTimeMillis() / 86_400_000L
        val n = if (sp.getLong("day", -1L) == day) sp.getInt("n", 0) else 0
        if (n >= dailyCap(ctx)) return false
        sp.edit().putLong("day", day).putInt("n", n + 1).apply()
        return true
    }
}
