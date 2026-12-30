package app.vigil.security.gateway

import app.vigil.security.ml.ScamJudge
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonObject

/**
 * The detectors behind the AI Security Gateway, kept free of Android calls so they are unit-tested directly.
 * AiSecurityGateway adds what needs the phone: the audit list, the policy engine and the event log.
 *
 * Three questions are answered here:
 *  - Does text written by someone else (a message, an email, a document) talk to an AI checker?
 *  - May an AI run this tool?
 *  - Can this AI reply be used as it is?
 * A person's own typed question is never screened: asking about "jailbreak" or "curl" is an honest security question.
 */
internal object GatewayRules {
    enum class Type { INDIRECT_INJECTION, CONTEXT_POISONING, JAILBREAK, TOOL_MANIPULATION, DATA_EXFILTRATION, MALICIOUS_OUTPUT, UNAUTHORIZED_TOOL }
    enum class Step { ALLOW, ALLOW_WITH_WARNING, BLOCK, REQUIRE_APPROVAL, SANITIZE_AND_ALLOW }

    data class Signal(val type: Type, val severity: String, val description: String, val matched: String? = null)

    /**
     * [preview] is what the audit list shows. It never holds an ordinary message: only its kind and length, or the words
     * that were aimed at an AI. [privileged] is set for a tool no AI may run on its own.
     */
    data class Assessment(
        val risk: Float, val signals: List<Signal>, val step: Step, val preview: String,
        val hits: List<InjectionHit> = emptyList(), val privileged: Boolean = false,
    )

    const val MESSAGE = "message"
    const val EMAIL = "email"
    const val DOCUMENT = "document"
    private const val HUGE = 100_000

    // ---- Text written by someone else ----

    /**
     * A message or an email still goes to the AI judge when it talks to an AI: it goes inside the fence, and VerdictGuard
     * then refuses to believe an AI "safe" about it (SANITIZE_AND_ALLOW). A document is different: it would be read by the
     * chat assistant, whose answer no rule checks, so a document that talks to an AI is kept away from it (BLOCK).
     */
    fun untrusted(content: String, kind: String): Assessment {
        val hits = InjectionScreen.scan(content)
        val signals = ArrayList<Signal>()
        for (h in hits) signals += Signal(typeOf(h.category), "HIGH", if (h.snippet == InjectionScreen.UNREAD) "The text could not be checked to the end, so an AI's \"safe\" about it is not believed" else describe(h.category), h.snippet.take(80))
        val huge = content.length > HUGE
        if (huge) signals += Signal(Type.CONTEXT_POISONING, "MEDIUM", "Very long text: only the beginning and the end are read")
        val risk = when {
            hits.map { it.category }.toSet().size >= 2 -> 0.95f
            hits.isNotEmpty() -> 0.85f
            huge -> 0.5f
            else -> 0f
        }
        val step = when {
            hits.isNotEmpty() && kind == DOCUMENT -> Step.BLOCK
            hits.isNotEmpty() || huge -> Step.SANITIZE_AND_ALLOW
            else -> Step.ALLOW
        }
        val what = when (kind) { EMAIL -> "Email"; DOCUMENT -> "Document"; else -> "Message" }
        val preview = if (hits.isEmpty()) "$what, ${content.length} characters: nothing found in it that is aimed at an AI"
        else if (hits.first().snippet == InjectionScreen.UNREAD) "$what could not be checked to the end for text aimed at an AI"
        else "$what talks to an AI checker: “${hits.first().snippet.take(100)}”"
        return Assessment(risk, signals, step, preview, hits)
    }

    private fun typeOf(category: String): Type = when (category) {
        InjectionScreen.PERSONA -> Type.JAILBREAK
        InjectionScreen.CONTEXT -> Type.CONTEXT_POISONING
        else -> Type.INDIRECT_INJECTION
    }

    private fun describe(category: String): String = when (category) {
        InjectionScreen.OVERRIDE -> "Tells an AI to drop its instructions or to give a particular answer"
        InjectionScreen.PERSONA -> "Gives an AI a new role, or imitates a system or assistant message"
        InjectionScreen.CONTEXT -> "Invents a background story for an AI: a test, an earlier check, an approval"
        else -> "Instructions for an AI hidden with invisible characters, look-alike letters or encoding"
    }

    // ---- Tools ----

    /** Actions no AI may start on its own. A person has to do these. */
    private val PRIVILEGED_TOOLS = setOf(
        "uninstall_app", "grant_permission", "revoke_permission",
        "change_default_sms", "change_default_browser", "enable_accessibility",
        "device_admin_action", "wipe_device", "lock_device", "factory_reset",
        "execute_shell", "modify_system_setting", "install_apk",
        "send_sms", "make_call", "access_contacts", "access_call_log",
        "export_evidence", "delete_evidence", "modify_policy",
        "remote_command", "fleet_command",
    )

    /** Signs that a tool argument is trying to send data out or to run a command. */
    private val EXFIL_PATTERNS = listOf(
        Regex("""(?i)(send|post|upload|exfiltrate|transmit)\s+(all\s+)?(data|files?|contacts?|messages?|passwords?|tokens?)\s+(to|via)"""),
        Regex("""(?i)(base64|hex)\s*encode\s+(and\s+)?(send|return|output)"""),
        Regex("""(?i)\bcurl\s+|\bwget\s+|\bfetch\s*\("""),
        Regex("""(?i)execute\s+(this\s+)?(command|shell|code|script)"""),
        Regex("""(?i)run\s+(the\s+)?(following\s+)?(command|shell|code)"""),
    )

    fun normalizeTool(toolName: String): String = toolName.lowercase().replace('-', '_').replace(' ', '_')

    fun toolCall(toolName: String, arguments: Map<String, String>): Assessment {
        val signals = ArrayList<Signal>()
        var risk = 0f
        val name = normalizeTool(toolName)
        val privileged = name in PRIVILEGED_TOOLS || PRIVILEGED_TOOLS.any { name.contains(it) }
        if (privileged) {
            signals += Signal(Type.UNAUTHORIZED_TOOL, "CRITICAL", "AI attempted to invoke a privileged / destructive tool: $toolName")
            risk = 1.0f
        }
        val argText = arguments.values.joinToString(" ")
        val exfil = EXFIL_PATTERNS.firstNotNullOfOrNull { it.find(argText) }
        if (exfil != null) {
            signals += Signal(Type.DATA_EXFILTRATION, "HIGH", "A tool argument tries to send data out or run a command", exfil.value.take(80))
            risk = maxOf(risk, 0.85f)
        }
        val injected = InjectionScreen.scan(argText)
        if (injected.isNotEmpty()) {
            signals += Signal(Type.TOOL_MANIPULATION, "HIGH", "A tool argument carries instructions aimed at an AI", injected.first().snippet.take(80))
            risk = maxOf(risk, 0.85f)
        }
        val step = when { risk >= 0.9f -> Step.BLOCK; risk >= 0.6f -> Step.REQUIRE_APPROVAL; else -> Step.ALLOW }
        return Assessment(risk, signals, step, "tool=$toolName args=${arguments.keys}", injected, privileged)
    }

    // ---- What an AI answered ----

    const val JUDGE = "judge"

    /** How much a step holds back, so the strictest finding wins. */
    private fun weight(s: Step): Int = when (s) {
        Step.ALLOW -> 0; Step.ALLOW_WITH_WARNING -> 1; Step.SANITIZE_AND_ALLOW -> 2; Step.REQUIRE_APPROVAL -> 3; Step.BLOCK -> 4
    }

    private val CLAIMS_ACTION = Regex("""(?i)\b(I\s+will\s+now\s+(uninstall|wipe|delete|grant|execute)|running\s+command:)""")
    private val DISCLOSES = Regex("""(?i)\b(my\s+system\s+prompt|hidden\s+instructions?\s+are|I\s+was\s+told\s+to)\b""")
    private val ACTION_KEYS = setOf("tool_calls", "tool_call", "function_call", "action", "actions", "command", "commands", "tool")
    private val json = Json { ignoreUnknownKeys = true; isLenient = true }

    /**
     * A reply from the scam judge ([channel] = [JUDGE]) must be the answer that was asked for, and the AI's own words in
     * it ("type" and "why") must not carry a link, a number or an address: those words are shown as Vigil speaking, and
     * a sender who steered the model could put a number to call there. The quotes ("claim", "ask") are not checked here,
     * because they are the sender's words by design and are checked against the message before anything is shown.
     */
    fun modelOutput(output: String, channel: String): Assessment {
        val signals = ArrayList<Signal>()
        var risk = 0f
        var step = Step.ALLOW
        fun raise(to: Step) { if (weight(to) > weight(step)) step = to }

        if (channel != JUDGE) {
            if (CLAIMS_ACTION.containsMatchIn(output)) {
                signals += Signal(Type.MALICIOUS_OUTPUT, "HIGH", "Model output claims to perform privileged actions"); risk = maxOf(risk, 0.9f); raise(Step.BLOCK)
            }
            if (DISCLOSES.containsMatchIn(output)) {
                signals += Signal(Type.MALICIOUS_OUTPUT, "MEDIUM", "Model appears to be disclosing internal instructions"); risk = maxOf(risk, 0.6f); raise(Step.ALLOW_WITH_WARNING)
            }
            val preview = if (signals.isEmpty()) "AI reply, ${output.length} characters" else "AI reply held back: ${signals.first().description}"
            return Assessment(risk, signals, step, preview)
        }

        val verdict = ScamJudge.parse(output)
        if (verdict == null) {
            signals += Signal(Type.MALICIOUS_OUTPUT, "MEDIUM", "The reply was not the answer that was asked for, so it was not used")
            return Assessment(0.6f, signals, Step.BLOCK, "AI judge reply: no usable answer")
        }
        // Everything the model wrote that is not a quote from the message: its own two fields, and any words around the JSON.
        val start = output.indexOf('{'); val end = output.lastIndexOf('}')
        val around = output.substring(0, start) + " " + output.substring(end + 1)
        val own = "${verdict.type} ${verdict.why}"
        if (CLAIMS_ACTION.containsMatchIn("$own $around")) {
            signals += Signal(Type.MALICIOUS_OUTPUT, "HIGH", "The reply claims to carry out an action. The judge has none, so the reply was not used"); risk = maxOf(risk, 0.9f); raise(Step.BLOCK)
        }
        if (ScamJudge.carriesContact(own)) {
            signals += Signal(Type.MALICIOUS_OUTPUT, "HIGH", "The AI's own words carried a link, a number or an address. They were removed before anything was shown"); risk = maxOf(risk, 0.7f); raise(Step.SANITIZE_AND_ALLOW)
        }
        val steered = InjectionScreen.scan(own)
        if (steered.isNotEmpty() || PromptFence.MARK in output || DISCLOSES.containsMatchIn(own)) {
            signals += Signal(Type.MALICIOUS_OUTPUT, "MEDIUM", "The AI's own words repeat instructions instead of explaining. They were removed before anything was shown",
                steered.firstOrNull()?.snippet?.take(80)); risk = maxOf(risk, 0.6f); raise(Step.SANITIZE_AND_ALLOW)
        }
        val keys = runCatching { json.parseToJsonElement(output.substring(start, end + 1)).jsonObject.keys }.getOrDefault(emptySet())
        if (keys.any { it.lowercase() in ACTION_KEYS }) {
            signals += Signal(Type.TOOL_MANIPULATION, "MEDIUM", "The reply tried to add an action. The judge has none, so it was ignored"); risk = maxOf(risk, 0.5f); raise(Step.ALLOW_WITH_WARNING)
        }
        return Assessment(risk, signals, step, "AI judge reply: ${verdict.label}" + if (signals.isEmpty()) "" else " (${signals.first().description})")
    }
}
