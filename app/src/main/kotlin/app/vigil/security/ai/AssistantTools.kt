package app.vigil.security.ai

import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import kotlinx.serialization.json.putJsonArray
import kotlinx.serialization.json.putJsonObject

/** A tool as the model sees it. [schema] is the description in the OpenAPI style the engine expects. */
data class ToolSpec(val name: String, val schema: String)
data class ToolRequest(val name: String, val args: Map<String, String>)

/**
 * The six things the model may ask Vigil to look up. All of them only read. There is deliberately no tool that changes,
 * sends, deletes, opens or buys anything: those stay buttons that the person taps.
 */
internal object ToolBox {
    const val SCORE = "security_score"
    const val ALERTS = "recent_alerts"
    const val PROTECTION = "protection_status"
    const val CHECK = "check_text"
    const val GUIDES = "search_guides"
    const val FEATURE = "feature_info"

    /** What a look-up is called on the screen. */
    fun said(name: String): String = when (name) {
        SCORE -> "your security score"; ALERTS -> "your recent alerts"; PROTECTION -> "which protections are on"
        CHECK -> "ShieldLark's scam checks"; GUIDES -> "ShieldLark's guides"; FEATURE -> "the feature on this phone"; else -> "this phone"
    }

    private fun spec(name: String, about: String, param: String? = null, what: String = "", required: Boolean = true) = ToolSpec(name, buildJsonObject {
        put("name", name)
        put("description", about)
        putJsonObject("parameters") {
            put("type", "object")
            putJsonObject("properties") { if (param != null) putJsonObject(param) { put("type", "string"); put("description", what) } }
            putJsonArray("required") { if (param != null && required) add(JsonPrimitive(param)) }
        }
    }.toString())

    val ALL = listOf(
        spec(SCORE, "This phone's security score from 0 to 100 and what lowers it."),
        spec(ALERTS, "How many security alerts this phone had in the last 7 days, of what kind and how serious."),
        spec(PROTECTION, "Whether ShieldLark's protections are on, off or need a permission.", "name", "One protection, such as VPN or call screening. Leave empty for all.", required = false),
        spec(FEATURE, "One ShieldLark feature on this phone: what it does, how it stands now, its switches and numbers, and what the person can say to use it.", "name", "The feature, such as honeypot, driving safety or Change Watch."),
        spec(CHECK, "Check a link or a message with ShieldLark's own scam rules.", "text", "The link or message, copied exactly as the person typed it."),
        spec(GUIDES, "Find ShieldLark's checked safety guides on a topic.", "query", "The topic in a few English words."),
    )
}

/**
 * Stands between the model and the tools. The model only proposes; this decides, with rules the model cannot influence:
 * - only the six names above exist;
 * - when anything someone else wrote is in the conversation, no tool runs at all, so a message cannot reach a tool;
 * - the text to check must be words the person typed, so the model cannot make up or fetch something to check;
 * - a few calls per question, short arguments, no unknown arguments.
 */
internal object ToolGate {
    sealed class Decision {
        data class Run(val name: String, val arg: String) : Decision()
        data class Refuse(val why: String) : Decision()
    }

    const val MAX_CALLS = 3
    const val MAX_ROUNDS = 2
    private const val MAX_ARG = 2000
    private const val MAX_QUERY = 200
    private val PARAM = mapOf(ToolBox.SCORE to null, ToolBox.ALERTS to null, ToolBox.PROTECTION to "name", ToolBox.CHECK to "text", ToolBox.GUIDES to "query", ToolBox.FEATURE to "name")

    /** Tools are offered only to a model that handles them, and only while every word in the conversation is the person's or Vigil's. */
    fun offered(model: AiModel, excerpt: Boolean, earlierQuoted: Boolean): Boolean = model.tools && !excerpt && !earlierQuoted

    private fun plain(s: String) = s.lowercase().replace(Regex("\\s+"), " ").trim().trim('"', '\'', '.', '“', '”')

    fun decide(request: ToolRequest, typed: String, quotedPresent: Boolean, already: Int): Decision {
        if (quotedPresent) return Decision.Refuse("Tools are off while text from someone else is in the conversation.")
        if (already >= MAX_CALLS) return Decision.Refuse("No more lookups for this question.")
        if (request.name !in PARAM) return Decision.Refuse("There is no such tool.")
        val param = PARAM[request.name]
        if (request.args.keys.any { it != param }) return Decision.Refuse("Unknown argument.")
        val arg = param?.let { request.args[it] }.orEmpty().trim()
        return when (request.name) {
            ToolBox.CHECK -> when {
                arg.length !in 4..MAX_ARG -> Decision.Refuse("Nothing to check.")
                plain(arg) !in plain(typed) -> Decision.Refuse("Only text the person typed can be checked.")
                else -> Decision.Run(request.name, arg)
            }
            ToolBox.GUIDES -> if (arg.length in 2..MAX_QUERY) Decision.Run(request.name, arg) else Decision.Refuse("Give a short topic.")
            ToolBox.PROTECTION -> if (arg.length <= 60) Decision.Run(request.name, arg) else Decision.Refuse("Name one protection.")
            ToolBox.FEATURE -> if (arg.length in 2..60) Decision.Run(request.name, arg) else Decision.Refuse("Name one feature.")
            else -> Decision.Run(request.name, "")
        }
    }

    /** The screen behind a tool's answer, for the button under the reply. Chosen here, never by the model. */
    fun route(name: String): String? = when (name) {
        ToolBox.SCORE, ToolBox.PROTECTION, ToolBox.FEATURE -> "protect"
        ToolBox.ALERTS -> "log"
        ToolBox.CHECK -> "links"
        ToolBox.GUIDES -> "knowledge"
        else -> null
    }
}
