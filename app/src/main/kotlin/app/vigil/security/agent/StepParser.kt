package app.vigil.security.agent

import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.intOrNull

/**
 * A model's reply as one [AgentStep], or null. Strict on purpose: one JSON object and nothing else, only the fields that
 * action has, each of the right type and in range. A reply that is anything else is not acted on.
 */
object StepParser {
    private const val MAX = 8000

    fun parse(reply: String?): AgentStep? {
        var s = reply?.trim() ?: return null
        if (s.length > MAX) return null
        if (s.startsWith("```") && s.endsWith("```") && s.length >= 6) s = s.removeSurrounding("```").removePrefix("json").trim()
        if (!s.startsWith("{") || !s.endsWith("}")) return null
        return step(runCatching { Json.parseToJsonElement(s) as? JsonObject }.getOrNull() ?: return null)
    }

    fun step(o: JsonObject): AgentStep? {
        fun str(k: String, max: Int): String? = (o[k] as? JsonPrimitive)?.takeIf { it.isString }?.content?.takeIf { it.isNotBlank() && it.length <= max }
        fun int(k: String, range: IntRange): Int? = (o[k] as? JsonPrimitive)?.takeIf { !it.isString }?.intOrNull?.takeIf { it in range }
        fun bool(k: String): Boolean? = (o[k] as? JsonPrimitive)?.takeIf { !it.isString }?.booleanOrNull
        fun only(vararg keys: String) = o.keys == setOf("action", *keys)

        return when (str("action", 20)) {
            "open_app" -> str("name", 60)?.takeIf { only("name") }?.let { AgentStep.OpenApp(it) }
            "open_url" -> str("url", 2000)?.takeIf { only("url") && AgentSafety.safeUrl(it) }?.let { AgentStep.OpenUrl(it) }
            "tap" -> int("id", 0..100_000)?.takeIf { only("id") }?.let { AgentStep.Tap(it) }
            "type" -> {
                val id = int("id", 0..100_000); val text = str("text", 1000)
                // A model that escapes twice would type the letters "\n" into the person's message.
                val clean = text?.let(app.vigil.security.ai.ChatPrompt::lines)?.trim().orEmpty()
                if (id != null && clean.isNotEmpty() && only("id", "text")) AgentStep.Type(id, clean) else null
            }
            "scroll" -> bool("down")?.takeIf { only("down") }?.let { AgentStep.Scroll(it) }
            "back" -> AgentStep.Back.takeIf { only() }
            "home" -> AgentStep.Home.takeIf { only() }
            "toggle" -> {
                val name = str("setting", 30)?.takeIf { it in AgentSafety.SETTING_NAMES }; val on = bool("on")
                if (name != null && on != null && only("setting", "on")) AgentStep.Toggle(name, on) else null
            }
            "level" -> {
                val kind = str("kind", 20)?.takeIf { it in AgentSafety.LEVEL_KINDS }; val pct = int("percent", 0..100)
                if (kind != null && pct != null && only("kind", "percent")) AgentStep.Level(kind, pct) else null
            }
            "wait" -> AgentStep.Wait.takeIf { only() }
            "ask" -> str("question", 500)?.takeIf { only("question") }?.let { AgentStep.Ask(it) }
            "done" -> str("summary", 4000)?.takeIf { only("summary") }?.let { AgentStep.Done(app.vigil.security.ai.ChatPrompt.lines(it)) }
            else -> null
        }
    }
}
