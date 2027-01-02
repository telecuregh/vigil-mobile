package app.vigil.security.ai

import android.content.Context
import app.vigil.security.core.EventKind
import app.vigil.security.core.EventLog
import app.vigil.security.core.FeatureHealth
import app.vigil.security.core.SecurityScore
import app.vigil.security.core.Severity
import app.vigil.security.core.isThreat
import app.vigil.security.knowledge.KnowledgeHub
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import kotlinx.serialization.json.putJsonArray
import kotlinx.serialization.json.addJsonObject

/**
 * Carries out what [ToolGate] allowed. Everything is read from the same engines the screens use, and nothing is changed.
 * Results never hold a sender's name, a message, or an app's own text: those are other people's words, and the model must
 * not be able to read instructions in a tool result.
 */
internal object PhoneTools {
    private const val WEEK = 7 * 86_400_000L

    fun error(why: String): String = buildJsonObject { put("error", why) }.toString()

    /** The words of Vigil's rules inside a [ToolBox.CHECK] result, or null when nothing was checked. */
    fun verdict(result: String): String? = runCatching { Json.parseToJsonElement(result).jsonObject["result"]?.jsonPrimitive?.content }.getOrNull()

    fun run(ctx: Context, name: String, arg: String): String = when (name) {
        ToolBox.SCORE -> score(ctx)
        ToolBox.ALERTS -> alerts()
        ToolBox.PROTECTION -> protection(PersonalAi.health(ctx), arg)
        ToolBox.FEATURE -> app.vigil.security.ai.features.FeatureBrain.forModel(ctx, arg)
        ToolBox.CHECK -> check(arg)
        ToolBox.GUIDES -> guides(ctx, arg)
        else -> error("There is no such tool.")
    }

    private fun score(ctx: Context): String {
        val now = System.currentTimeMillis()
        val high = EventLog.current().count { now - it.ts in 0L..WEEK && it.severity >= Severity.HIGH && it.isThreat }
        val (score, factors) = SecurityScore.compute(ctx, high)
        return buildJsonObject {
            put("score", score)
            put("of", 100)
            putJsonArray("lowers_it") {
                factors.filter { it.inPlan && !it.ok }.forEach { add(JsonPrimitive("${it.label} is not running")) }
                if (high > 0) add(JsonPrimitive("$high high-risk alerts in the past week"))
            }
        }.toString()
    }

    internal fun kindName(kind: EventKind): String = when (kind) {
        EventKind.SMS -> "text message"
        EventKind.MESSAGE -> "chat message"
        EventKind.NETWORK -> "network"
        else -> kind.name.lowercase()
    }

    private fun alerts(): String {
        val now = System.currentTimeMillis()
        val list = EventLog.current().filter { it.isThreat && it.severity >= Severity.MEDIUM && now - it.ts in 0L..WEEK }.sortedByDescending { it.ts }
        return buildJsonObject {
            put("days", 7)
            put("total", list.size)
            putJsonArray("latest") {
                list.take(5).forEach { e -> addJsonObject { put("about", kindName(e.kind)); put("severity", e.severity.name); put("when", PersonalAi.time(e.ts)) } }
            }
            put("details", "The full alerts are in ShieldLark's log.")
        }.toString()
    }

    internal fun protection(items: List<FeatureHealth.Item>, name: String): String {
        val wanted = name.lowercase().trim()
        val some = if (wanted.isEmpty()) items else items.filter { it.name.lowercase().let { n -> wanted in n || n in wanted } || it.route.replace('_', ' ') == wanted }
        if (some.isEmpty()) return error("ShieldLark has no protection called that.")
        return buildJsonObject {
            putJsonArray("protections") {
                some.sortedBy { if (it.state in PersonalAi.gaps) 0 else 1 }.take(if (wanted.isEmpty()) 14 else 4).forEach { addJsonObject { put("name", it.name); put("state", PersonalAi.label(it.state)) } }
            }
            if (some.size > 14) put("more", some.size - 14)
        }.toString()
    }

    private val ADDRESS = Regex("(?i)^(https?://)?([a-z0-9-]+\\.)+[a-z]{2,24}([/?#]\\S*)?$")
    private fun check(text: String): String {
        val link = ADDRESS.matches(text.trim())
        // Avoid the interactive assistant path. A model lookup must never initiate a second AI or server request.
        val severity = if (link) app.vigil.security.ml.UrlAnalyzer.analyze(null, text).severity
            else app.vigil.security.ml.ScamAnalyzer.analyze(null, text).severity
        return buildJsonObject {
            put("checked", if (link) "link" else "message")
            put("result", "Local rating · " + severity.name + ". This cannot establish identity or safety.")
            put("note", "Nothing was opened or sent.")
        }.toString()
    }

    private fun guides(ctx: Context, topic: String): String {
        KnowledgeHub.init(ctx)
        val found = KnowledgeHub.candidates(topic, KnowledgeHub.country(ctx), 2)
        if (found.isEmpty()) return error("ShieldLark has no checked guide on that.")
        return buildJsonObject {
            putJsonArray("guides") {
                found.forEach { p -> addJsonObject { put("title", p.title); put("summary", p.summary.take(400)); putJsonArray("steps") { p.steps.take(6).forEach { add(JsonPrimitive(it)) } } } }
            }
        }.toString()
    }
}
