package app.vigil.security.policy

import android.content.Context
import android.util.Log
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.serialization.Serializable
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import java.io.File
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap

/**
 * Security Policy Engine.
 *
 * - Evaluates actions against declared policies
 * - AI may raise alerts but can NEVER lower or override an enforced policy
 * - Supports local device policies and (when enrolled) enterprise policies
 * - All evaluations are audited
 * - Offline-first
 */
object SecurityPolicyEngine {

    private const val TAG = "PolicyEngine"
    private val mutex = Mutex()
    private val json = Json { ignoreUnknownKeys = true; encodeDefaults = true }

    private lateinit var storeFile: File
    private val policies = ConcurrentHashMap<String, Policy>()

    enum class PolicyAction {
        ALLOW, DENY, REQUIRE_APPROVAL, ALERT_ONLY, QUARANTINE, BLOCK_NETWORK, BLOCK_SMS, BLOCK_CALL
    }

    enum class PolicyScope {
        DEVICE, FAMILY, ENTERPRISE, GLOBAL
    }

    @Serializable
    data class Policy(
        val id: String,
        val name: String,
        val description: String,
        val scope: PolicyScope,
        val enabled: Boolean = true,
        val priority: Int = 100,                // lower = higher priority
        val conditions: List<Condition>,
        val action: PolicyAction,
        val enforce: Boolean = true,            // if true, cannot be overridden by AI
        val createdAt: Long,
        val updatedAt: Long,
        val createdBy: String = "system",
        val tags: List<String> = emptyList()
    )

    @Serializable
    data class Condition(
        val field: String,                      // "event.kind", "indicator.type", "tool.name", "severity", …
        val op: String,                         // "eq", "neq", "in", "contains", "gte", "lte"
        val value: String
    )

    @Serializable
    data class EvaluationRequest(
        val actionType: String,                 // "tool_call", "network_block", "sms_block", "file_quarantine", …
        val attributes: Map<String, String>,
        val requestedBy: String = "system"      // "ai", "user", "system", "admin"
    )

    @Serializable
    data class EvaluationResult(
        val allowed: Boolean,
        val action: PolicyAction,
        val matchedPolicies: List<String>,
        val reason: String,
        val requiresApproval: Boolean,
        val enforced: Boolean,                  // true if an enforce=true policy matched
        val auditId: String
    )

    fun init(ctx: Context) {
        storeFile = File(ctx.filesDir, "policies.vjson")
        load()
        if (policies.isEmpty()) {
            installDefaults()
            persist()
        }
        Log.i(TAG, "PolicyEngine ready (${policies.size} policies)")
    }

    /**
     * Evaluate a requested action against all enabled policies.
     * Highest-priority (lowest priority number) matching enforce=true policy wins.
     * AI requests cannot override an enforced DENY.
     */
    suspend fun evaluate(req: EvaluationRequest): EvaluationResult = mutex.withLock {
        val auditId = "pol-${UUID.randomUUID().toString().take(8)}"
        val matched = policies.values
            .filter { it.enabled }
            .filter { matches(it, req) }
            .sortedBy { it.priority }

        if (matched.isEmpty()) {
            return EvaluationResult(
                allowed = true,
                action = PolicyAction.ALLOW,
                matchedPolicies = emptyList(),
                reason = "No matching policy; default allow",
                requiresApproval = false,
                enforced = false,
                auditId = auditId
            )
        }

        // Enforced policies cannot be overridden
        val enforced = matched.filter { it.enforce }
        val winner = enforced.firstOrNull() ?: matched.first()

        // AI cannot lower an enforced DENY / BLOCK
        if (req.requestedBy == "ai" && winner.enforce &&
            winner.action in setOf(PolicyAction.DENY, PolicyAction.BLOCK_NETWORK, PolicyAction.BLOCK_SMS, PolicyAction.BLOCK_CALL, PolicyAction.QUARANTINE)
        ) {
            return EvaluationResult(
                allowed = false,
                action = winner.action,
                matchedPolicies = matched.map { it.id },
                reason = "Enforced policy '${winner.name}' cannot be overridden by AI",
                requiresApproval = false,
                enforced = true,
                auditId = auditId
            )
        }

        val allowed = winner.action == PolicyAction.ALLOW || winner.action == PolicyAction.ALERT_ONLY
        EvaluationResult(
            allowed = allowed,
            action = winner.action,
            matchedPolicies = matched.map { it.id },
            reason = "Matched policy '${winner.name}' → ${winner.action}",
            requiresApproval = winner.action == PolicyAction.REQUIRE_APPROVAL,
            enforced = winner.enforce,
            auditId = auditId
        )
    }

    suspend fun addPolicy(policy: Policy): Policy = mutex.withLock {
        policies[policy.id] = policy
        persist()
        policy
    }

    suspend fun removePolicy(id: String): Boolean = mutex.withLock {
        val removed = policies.remove(id) != null
        if (removed) persist()
        removed
    }

    fun get(id: String): Policy? = policies[id]
    fun all(): List<Policy> = policies.values.sortedBy { it.priority }

    // ── Matching ────────────────────────────────────────────────────────────

    private fun matches(policy: Policy, req: EvaluationRequest): Boolean {
        if (policy.conditions.isEmpty()) return false
        // Existing installations also have the original default saved without a file-type condition.
        if (policy.id == "pol-malware-quarantine" &&
            req.attributes["indicator.type"]?.uppercase() !in setOf("FILE_HASH", "APK_HASH", "FILE", "APK") &&
            req.actionType !in setOf("file_quarantine", "file_scan", "apk_scan")) return false
        return policy.conditions.all { cond ->
            val actual = when (cond.field.lowercase()) {
                "requestedby" -> req.requestedBy.trim()
                "actiontype" -> req.actionType.trim()
                else -> req.attributes[cond.field] ?: req.attributes[cond.field.lowercase()] ?: return@all false
            }
            when (cond.op) {
                "eq" -> actual.equals(cond.value, ignoreCase = true)
                "neq" -> !actual.equals(cond.value, ignoreCase = true)
                "contains" -> actual.contains(cond.value, ignoreCase = true)
                "in" -> cond.value.split(",").map { it.trim() }.any { it.equals(actual, ignoreCase = true) }
                "gte" -> actual.toFloatOrNull()?.let { it >= (cond.value.toFloatOrNull() ?: return@all false) } ?: false
                "lte" -> actual.toFloatOrNull()?.let { it <= (cond.value.toFloatOrNull() ?: return@all false) } ?: false
                else -> false
            }
        }
    }

    private fun installDefaults() {
        val now = System.currentTimeMillis()
        // AI may never authorize privileged tools
        policies["pol-ai-no-privileged"] = Policy(
            id = "pol-ai-no-privileged",
            name = "Block AI privileged tool calls",
            description = "AI engines must never independently authorize destructive or privileged actions",
            scope = PolicyScope.GLOBAL,
            priority = 10,
            conditions = listOf(
                Condition("requestedBy", "eq", "ai"),
                Condition("actionType", "in", "tool_call,privileged_action")
            ),
            action = PolicyAction.DENY,
            enforce = true,
            createdAt = now,
            updatedAt = now,
            createdBy = "system",
            tags = listOf("ai-gateway", "default")
        )
        // High-severity malware → quarantine
        policies["pol-malware-quarantine"] = Policy(
            id = "pol-malware-quarantine",
            name = "Quarantine confirmed malware",
            description = "When malware is confirmed with high confidence, quarantine the file/APK",
            scope = PolicyScope.DEVICE,
            priority = 20,
            conditions = listOf(
                Condition("indicator.verdict", "eq", "MALICIOUS"),
                Condition("confidence", "gte", "0.85")
            ),
            action = PolicyAction.QUARANTINE,
            enforce = true,
            createdAt = now,
            updatedAt = now,
            tags = listOf("malware", "default")
        )
        // Known phishing domain → block network
        policies["pol-phish-block"] = Policy(
            id = "pol-phish-block",
            name = "Block known phishing destinations",
            description = "Block network access to indicators marked MALICIOUS phishing",
            scope = PolicyScope.DEVICE,
            priority = 30,
            conditions = listOf(
                Condition("indicator.type", "in", "DOMAIN,URL"),
                Condition("indicator.verdict", "eq", "MALICIOUS"),
                Condition("tags", "contains", "phishing")
            ),
            action = PolicyAction.BLOCK_NETWORK,
            enforce = true,
            createdAt = now,
            updatedAt = now,
            tags = listOf("phishing", "default")
        )
    }

    private fun load() {
        if (!::storeFile.isInitialized || !storeFile.exists()) return
        runCatching {
            val list = json.decodeFromString<List<Policy>>(storeFile.readText())
            policies.clear()
            list.forEach { policies[it.id] = it }
        }.onFailure { Log.w(TAG, "Failed to load policies", it) }
    }

    private fun persist() {
        if (!::storeFile.isInitialized) return
        runCatching {
            storeFile.writeText(json.encodeToString(policies.values.toList()))
        }.onFailure { Log.w(TAG, "Failed to persist policies", it) }
    }
}
