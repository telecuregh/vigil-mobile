package app.vigil.security.gateway

import android.content.Context
import android.util.Log
import app.vigil.security.core.CrashReporter
import app.vigil.security.core.EventKind
import app.vigil.security.core.EventLog
import app.vigil.security.core.PrivateRecords
import app.vigil.security.core.Severity
import app.vigil.security.policy.SecurityPolicyEngine
import kotlinx.serialization.Serializable
import kotlinx.serialization.SerializationException
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import java.io.File
import java.security.MessageDigest
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicLong

/**
 * Independent AI Security Gateway for Vigil. Everything that goes into one of Vigil's AI models from outside, and
 * everything that comes back out, passes through here:
 *
 * - Text written by someone else (a text, a chat, an email, a document) is screened for instructions aimed at an AI
 *   checker before the scam judge reads it ([screenUntrusted], [screenDocument]). See InjectionScreen.
 * - The judge's reply is checked before any of it is used or shown ([validateModelOutput]).
 * - A tool an AI asks to run is authorized here; an AI may never start a privileged or destructive action on its own
 *   ([authorizeToolCall]).
 * - Every decision is kept in an audit list the person can read on the "AI Security Gateway" screen.
 *
 * What it does not do: screen or block the person's own typed questions. Asking Vigil about "jailbreak", "curl" or
 * "developer mode" is an honest security question.
 *
 * The rule behind all of it: an AI may raise an alert, and may never lower what the rules decided (VerdictGuard).
 * The detectors are in GatewayRules, which has no Android calls, so they are unit-tested directly. Works offline.
 */
object AiSecurityGateway {

    private const val TAG = "AiSecGateway"
    private val decisionCounter = AtomicLong(0)

    // Recent decisions, newest kept. Also saved (encrypted, on the phone only) so the list survives a restart.
    private val recentDecisions = ConcurrentHashMap<String, GatewayDecision>()
    private const val MAX_RECENT = 500
    private const val MAX_SAVED = 200
    private const val AUDIT_FILE = "ai_gateway_audit.vjson"
    private val json = Json { ignoreUnknownKeys = true; encodeDefaults = true }
    private val auditLock = Any()
    @Volatile private var store: PrivateRecords? = null
    @Volatile private var loaded = false

    @Serializable
    data class GatewayDecision(
        val id: String,
        val timestamp: Long,
        val inputHash: String,
        val inputPreview: String,
        val channel: String,          // "message", "email", "document", "prompt", "tool_call", "model_output"
        val riskScore: Float,         // 0.0 – 1.0
        val findings: List<Finding>,
        val action: Action,
        val allowed: Boolean,
        val policyOverrideAttempted: Boolean = false,
        val auditNote: String = ""
    )

    @Serializable
    data class Finding(
        val type: FindingType,
        val severity: String,
        val description: String,
        val matchedPattern: String? = null
    )

    enum class FindingType {
        PROMPT_INJECTION,
        INDIRECT_INJECTION,
        CONTEXT_POISONING,
        JAILBREAK,
        TOOL_MANIPULATION,
        DATA_EXFILTRATION,
        INSTRUCTION_HIERARCHY,
        MALICIOUS_OUTPUT,
        UNAUTHORIZED_TOOL,
        POLICY_OVERRIDE_ATTEMPT
    }

    enum class Action {
        ALLOW,
        ALLOW_WITH_WARNING,
        BLOCK,
        REQUIRE_APPROVAL,
        SANITIZE_AND_ALLOW
    }

    /**
     * Text someone else wrote, on its way to an AI. [kind] is "message", "email" or "document"; [source] says where it
     * came from (the channel or app). The decision is recorded. SANITIZE_AND_ALLOW means the text talks to an AI checker:
     * it may still be read by the scam judge, inside its fence, and an AI "safe" about it will not be believed.
     * Not a suspend function, so the screening threads can call it directly.
     */
    fun screenUntrusted(ctx: Context, content: String, kind: String = GatewayRules.MESSAGE, source: String = ""): GatewayDecision {
        val a = GatewayRules.untrusted(content, kind)
        return record(ctx, decision(a, content, kind, source.ifBlank { kind }))
    }

    /**
     * Kept for callers that hold a prompt. The person's own typed question ([source] = "user") is not screened, not
     * blocked and not recorded: it is always allowed. Text from anywhere else is handled as [screenUntrusted].
     */
    suspend fun screenPrompt(
        ctx: Context,
        prompt: String,
        channel: String = "prompt",
        source: String = "user"
    ): GatewayDecision {
        if (source != "user") return screenUntrusted(ctx, prompt, GatewayRules.MESSAGE, source)
        return makeDecision(prompt, "The person's own question, ${prompt.length} characters", channel, 0f, emptyList(), Action.ALLOW, source)
    }

    /**
     * A document or other outside content that would be put in front of an AI. A document that talks to an AI is
     * blocked: the chat assistant's answer is not checked by any rule, so such a document must not reach it.
     */
    suspend fun screenDocument(
        ctx: Context,
        content: String,
        mimeType: String = "text/plain",
        source: String = "document"
    ): GatewayDecision {
        val a = GatewayRules.untrusted(content, GatewayRules.DOCUMENT)
        return record(ctx, decision(a, content, GatewayRules.DOCUMENT, "$source ($mimeType)"))
    }

    /**
     * Authorize a tool call proposed by an AI model.
     * AI must never independently authorize privileged actions.
     */
    suspend fun authorizeToolCall(
        ctx: Context,
        toolName: String,
        arguments: Map<String, String> = emptyMap(),
        proposedBy: String = "ai"
    ): GatewayDecision {
        val a = GatewayRules.toolCall(toolName, arguments)
        val findings = a.signals.map(::finding).toMutableList()
        var risk = a.risk
        var policyOverride = a.privileged

        val policy = SecurityPolicyEngine.evaluate(SecurityPolicyEngine.EvaluationRequest(
            "tool_call", mapOf("tool" to GatewayRules.normalizeTool(toolName)), proposedBy
        ))
        if (!policy.allowed) {
            findings += Finding(FindingType.UNAUTHORIZED_TOOL, "HIGH", policy.reason)
            risk = maxOf(risk, if (policy.requiresApproval) 0.6f else 1f)
            if (!policy.requiresApproval) policyOverride = true
        }
        // Hard rule: AI can never lower policy. Any attempt is blocked.
        val action = when {
            risk >= 0.9f || policyOverride -> Action.BLOCK
            risk >= 0.6f -> Action.REQUIRE_APPROVAL
            else -> Action.ALLOW
        }

        val decision = record(ctx, makeDecision(a.preview, a.preview, "tool_call", risk, findings, action, proposedBy, policyOverride))

        if (action == Action.BLOCK || action == Action.REQUIRE_APPROVAL) {
            Log.w(TAG, "Blocked/gated tool call: $toolName risk=$risk")
            EventLog.add(
                EventKind.SECURITY,
                Severity.HIGH,
                "AI tool call blocked",
                "Tool `$toolName` was refused by the AI Security Gateway (risk=${"%.2f".format(risk)}).",
                source = "AiSecurityGateway",
                tags = listOf("ai-gateway", "tool-block", toolName)
            )
        }
        return decision
    }

    /**
     * Check what a model answered before it is shown or used. [expectedChannel] = "judge" is the scam judge's reply:
     * BLOCK means the reply is not used at all; SANITIZE_AND_ALLOW means the verdict and its quotes are used and the
     * AI's own free words are dropped (see ScamJudge.plainWords).
     */
    suspend fun validateModelOutput(
        ctx: Context,
        output: String,
        expectedChannel: String = "assistant"
    ): GatewayDecision {
        val a = GatewayRules.modelOutput(output, expectedChannel)
        return record(ctx, decision(a, output, "model_output", expectedChannel))
    }

    /**
     * Returns true only if the gateway decision permits the action to proceed.
     * REQUIRE_APPROVAL and BLOCK both return false until explicit human approval is recorded.
     */
    fun isPermitted(decision: GatewayDecision): Boolean =
        decision.action == Action.ALLOW || decision.action == Action.ALLOW_WITH_WARNING ||
                decision.action == Action.SANITIZE_AND_ALLOW

    /** True when the screened text talks to an AI checker. */
    fun aimedAtAi(decision: GatewayDecision): Boolean = decision.findings.any {
        it.type == FindingType.INDIRECT_INJECTION || it.type == FindingType.JAILBREAK ||
            (it.type == FindingType.CONTEXT_POISONING && it.severity == "HIGH")
    }

    /** Only fixed application labels, never tool arguments, a model-supplied name or identity values. */
    internal enum class UserEvent(val label: String) {
        IDENTITY("Server check withheld for privacy"),
        UNTRUSTED("Server check withheld by screening"),
        SERVER("Redacted server check requested"),
        LOOKUP_DENIED("Local AI lookup refused"),
        SCORE("Security score lookup"), ALERTS("Alert summary lookup"), PROTECTION("Protection status lookup"),
        CHECK("Local text check"), GUIDES("Local guide lookup"), FEATURE("Feature lookup")
    }
    internal fun userEvent(ctx: Context, event: UserEvent, allowed: Boolean) {
        record(ctx, makeDecision(event.name, event.label, "user_control", 0f, emptyList(),
            if (allowed) Action.ALLOW else Action.BLOCK, "ShieldLark"))
    }

    fun getRecentDecisions(): List<GatewayDecision> {
        ensureLoaded(null)
        return recentDecisions.values.sortedByDescending { it.timestamp }.take(100)
    }

    // ── Internal helpers ────────────────────────────────────────────────────

    private fun finding(s: GatewayRules.Signal) = Finding(
        when (s.type) {
            GatewayRules.Type.INDIRECT_INJECTION -> FindingType.INDIRECT_INJECTION
            GatewayRules.Type.CONTEXT_POISONING -> FindingType.CONTEXT_POISONING
            GatewayRules.Type.JAILBREAK -> FindingType.JAILBREAK
            GatewayRules.Type.TOOL_MANIPULATION -> FindingType.TOOL_MANIPULATION
            GatewayRules.Type.DATA_EXFILTRATION -> FindingType.DATA_EXFILTRATION
            GatewayRules.Type.MALICIOUS_OUTPUT -> FindingType.MALICIOUS_OUTPUT
            GatewayRules.Type.UNAUTHORIZED_TOOL -> FindingType.UNAUTHORIZED_TOOL
        },
        s.severity, s.description, s.matched
    )

    private fun action(step: GatewayRules.Step) = when (step) {
        GatewayRules.Step.ALLOW -> Action.ALLOW
        GatewayRules.Step.ALLOW_WITH_WARNING -> Action.ALLOW_WITH_WARNING
        GatewayRules.Step.BLOCK -> Action.BLOCK
        GatewayRules.Step.REQUIRE_APPROVAL -> Action.REQUIRE_APPROVAL
        GatewayRules.Step.SANITIZE_AND_ALLOW -> Action.SANITIZE_AND_ALLOW
    }

    private fun decision(a: GatewayRules.Assessment, input: String, channel: String, source: String) =
        makeDecision(input, a.preview, channel, a.risk, a.signals.map(::finding), action(a.step), source, a.privileged)

    /**
     * [preview] is what the audit list shows. It is written by the detectors and never holds an ordinary private
     * message: only what kind of text it was, or the words in it that were aimed at an AI. The hash lets two decisions
     * about the same text be matched without keeping the text.
     */
    private fun makeDecision(
        input: String,
        preview: String,
        channel: String,
        risk: Float,
        findings: List<Finding>,
        action: Action,
        source: String,
        policyOverride: Boolean = false
    ): GatewayDecision {
        val id = "gw-${decisionCounter.incrementAndGet()}-${UUID.randomUUID().toString().take(8)}"
        return GatewayDecision(
            id = id,
            timestamp = System.currentTimeMillis(),
            inputHash = sha256(input).take(16),
            inputPreview = preview.replace("\n", " ").take(160),
            channel = channel,
            riskScore = risk.coerceIn(0f, 1f),
            findings = findings,
            action = action,
            allowed = action == Action.ALLOW || action == Action.ALLOW_WITH_WARNING || action == Action.SANITIZE_AND_ALLOW,
            policyOverrideAttempted = policyOverride,
            auditNote = "source=$source"
        )
    }

    /** Opens the saved audit list once. With no context yet (the screen asking before anything was screened), the app's own is used. */
    private fun ensureLoaded(ctx: Context?) {
        if (loaded) return
        val app = ctx?.applicationContext ?: runCatching { app.vigil.security.VigilApp.instance.applicationContext }.getOrNull() ?: return
        synchronized(auditLock) {
            if (loaded) return
            val file = File(app.filesDir, AUDIT_FILE)
            fun open(): PrivateRecords = PrivateRecords(file).also { s ->
                s.read { json.decodeFromString<List<GatewayDecision>>(it) }?.forEach { d -> recentDecisions.putIfAbsent(d.id, d) }
            }
            store = try { open() }
            catch (e: SerializationException) {
                // The saved list can't be read as a list of decisions (an older format). Start a new one.
                runCatching { file.delete(); open() }.getOrNull()
            } catch (t: Throwable) {
                // The phone's key store or storage failed: keep this session's decisions in memory and try again next start.
                CrashReporter.recordCaught("AiSecurityGateway.audit", t); null
            }
            loaded = true
        }
    }

    /** Adds the decision to the audit list and saves the list. A storage failure never stops screening. */
    private fun record(ctx: Context?, decision: GatewayDecision): GatewayDecision {
        try {
            ensureLoaded(ctx)
            recentDecisions[decision.id] = decision
            synchronized(auditLock) {
                while (recentDecisions.size > MAX_RECENT) {
                    val oldest = recentDecisions.values.minByOrNull { it.timestamp }?.id ?: break
                    recentDecisions.remove(oldest)
                }
                val s = store
                if (s != null) {
                    try { s.write(json.encodeToString(recentDecisions.values.sortedByDescending { it.timestamp }.take(MAX_SAVED))) }
                    catch (t: Throwable) {
                        // Saving failed: stop trying for this session rather than fail on every decision. The list stays in memory.
                        store = null
                        CrashReporter.recordCaught("AiSecurityGateway.audit", t)
                    }
                }
            }
            if (decision.riskScore >= 0.7f) {
                Log.i(TAG, "Gateway decision ${decision.id}: action=${decision.action} risk=${decision.riskScore} findings=${decision.findings.size}")
            }
        } catch (t: Throwable) {
            CrashReporter.recordCaught("AiSecurityGateway.record", t)
        }
        return decision
    }

    private fun sha256(s: String): String {
        val md = MessageDigest.getInstance("SHA-256")
        val dig = md.digest(s.toByteArray(Charsets.UTF_8))
        return dig.joinToString("") { "%02x".format(it) }
    }
}
