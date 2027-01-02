package app.vigil.security.identity

import android.content.Context
import app.vigil.security.core.KeystoreCrypto
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.serialization.Serializable
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import java.io.File

// ── Domain types ────────────────────────────────────────────────────────────

enum class IdentityType(val label: String) {
    EMAIL("Email"), PHONE("Phone"), USERNAME("Username");

    companion object {
        /** The only types there is breach data for. The others stay readable for people who saved some, but can't be added. */
        val MONITORED = listOf(EMAIL)
    }
}

@Serializable
data class MonitoredIdentity(
    val id: String = java.util.UUID.randomUUID().toString(),
    val type: IdentityType,
    val value: String,
    val label: String = "",          // user-friendly label ("Work email", "Personal phone")
    val addedAt: Long = System.currentTimeMillis(),
    val lastChecked: Long = 0L
)

enum class BreachSeverity(val label: String, val weight: Int) {
    CRITICAL("Critical", 4),   // passwords exposed
    HIGH("High", 3),           // personal data (SSN, DOB, financial)
    MEDIUM("Medium", 2),       // email + name only
    LOW("Low", 1)              // username / public info only
}

@Serializable
data class BreachRecord(
    val id: String = java.util.UUID.randomUUID().toString(),
    val identityId: String,          // links to MonitoredIdentity
    val identityValue: String,
    val breachName: String,
    val breachDomain: String,
    val breachDate: String,
    val discoveredAt: Long = System.currentTimeMillis(),
    val severity: BreachSeverity,
    val exposedDataTypes: List<String>,
    val recordsExposed: Long = 0,
    val description: String = "",
    val recommendation: String = "",
    val dismissed: Boolean = false,
    val resolved: Boolean = false
)

@Serializable
data class PasswordBreachResult(
    val passwordHash: String,        // SHA-1 prefix only (first 10 chars) – never store full hash
    val breachCount: Int,            // how many times seen in breaches
    val checkedAt: Long = System.currentTimeMillis(),
    val vaultItemId: String = "",    // optional link to VaultItem
    val vaultItemTitle: String = ""
)

enum class BrokerRemovalStatus(val label: String) {
    NOT_STARTED("Not started"),
    REQUESTED("Submitted by you"),
    PENDING("Waiting on broker"),
    CONFIRMED("Marked removed by you"),
    FAILED("Rejected / failed"),
    REAPPEARED("Re-listed")
}

@Serializable
data class BrokerRemovalRecord(
    val brokerId: String,
    val status: BrokerRemovalStatus = BrokerRemovalStatus.NOT_STARTED,
    val requestedAt: Long = 0L,
    val confirmedAt: Long = 0L,
    val lastChecked: Long = 0L,
    val notes: String = ""
)

@Serializable
data class IdentityEvent(
    val id: String = java.util.UUID.randomUUID().toString(),
    val timestamp: Long = System.currentTimeMillis(),
    val type: IdentityEventType,
    val title: String,
    val detail: String = "",
    val severity: BreachSeverity? = null
)

enum class IdentityEventType(val label: String) {
    BREACH_FOUND("Breach found"),
    BREACH_DISMISSED("Breach dismissed"),
    BREACH_RESOLVED("Breach resolved"),
    PASSWORD_COMPROMISED("Password compromised"),
    BROKER_REMOVAL_REQUESTED("Removal requested"),
    BROKER_REMOVAL_CONFIRMED("Removal confirmed"),
    BROKER_REAPPEARED("Re-listed on broker"),
    IDENTITY_ADDED("Identity added"),
    IDENTITY_REMOVED("Identity removed"),
    SCAN_COMPLETED("Scan completed"),
    DARK_WEB_HIT("Dark web mention")
}

// ── Persistent document ─────────────────────────────────────────────────────

@Serializable
private data class IdentityDoc(
    val identities: List<MonitoredIdentity> = emptyList(),
    val breaches: List<BreachRecord> = emptyList(),
    val passwordBreaches: List<PasswordBreachResult> = emptyList(),
    val brokerRemovals: Map<String, BrokerRemovalRecord> = emptyMap(),
    val events: List<IdentityEvent> = emptyList(),
    val lastFullScan: Long = 0L,
    val lastBrokerScan: Long = 0L
)

// ── Store ────────────────────────────────────────────────────────────────────

object IdentityStore {
    private const val KEY_ALIAS = "vigil_identity_key"
    private val json = Json { ignoreUnknownKeys = true; encodeDefaults = true }
    private lateinit var file: File
    private var doc = IdentityDoc()

    private val _identities = MutableStateFlow<List<MonitoredIdentity>>(emptyList())
    val identities: StateFlow<List<MonitoredIdentity>> = _identities

    private val _breaches = MutableStateFlow<List<BreachRecord>>(emptyList())
    val breaches: StateFlow<List<BreachRecord>> = _breaches

    private val _passwordBreaches = MutableStateFlow<List<PasswordBreachResult>>(emptyList())
    val passwordBreaches: StateFlow<List<PasswordBreachResult>> = _passwordBreaches

    private val _brokerRemovals = MutableStateFlow<Map<String, BrokerRemovalRecord>>(emptyMap())
    val brokerRemovals: StateFlow<Map<String, BrokerRemovalRecord>> = _brokerRemovals

    private val _events = MutableStateFlow<List<IdentityEvent>>(emptyList())
    val events: StateFlow<List<IdentityEvent>> = _events

    private val _lastFullScan = MutableStateFlow(0L)
    val lastFullScan: StateFlow<Long> = _lastFullScan

    fun init(ctx: Context) {
        file = File(ctx.filesDir, "identity/identity.vglt")
        file.parentFile?.mkdirs()
        if (file.exists()) {
            runCatching {
                val plain = KeystoreCrypto.open(KEY_ALIAS, file.readBytes())
                doc = json.decodeFromString(String(plain))
            }.onFailure {
                // Unreadable (e.g. Keystore key lost): keep the bytes aside instead of silently overwriting them.
                android.util.Log.e("IdentityStore", "identity store unreadable, starting empty", it)
                runCatching { file.renameTo(File(file.parentFile, "identity.corrupt")) }
            }
        }
        publish()
    }

    private fun publish() {
        _identities.value = doc.identities
        _breaches.value = doc.breaches
        _passwordBreaches.value = doc.passwordBreaches
        _brokerRemovals.value = doc.brokerRemovals
        _events.value = doc.events.sortedByDescending { it.timestamp }
        _lastFullScan.value = doc.lastFullScan
    }

    @Synchronized
    private fun persist() {
        val plain = json.encodeToString(doc).toByteArray()
        val tmp = File(file.parentFile, "identity.tmp")
        try {
            tmp.writeBytes(KeystoreCrypto.seal(KEY_ALIAS, plain))
            if (!tmp.renameTo(file)) { file.writeBytes(tmp.readBytes()); tmp.delete() }
        } catch (e: Exception) {
            android.util.Log.e("IdentityStore", "Failed to persist identity store", e)
            tmp.delete()
        }
        plain.fill(0)
        publish()
    }

    // ── Identity management ─────────────────────────────────────────────

    @Synchronized
    fun addIdentity(type: IdentityType, value: String, label: String = ""): MonitoredIdentity {
        val existing = doc.identities.find { it.type == type && it.value.equals(value.trim(), ignoreCase = true) }
        if (existing != null) return existing
        val identity = MonitoredIdentity(type = type, value = value.trim(), label = label.ifBlank { type.label })
        doc = doc.copy(identities = doc.identities + identity)
        addEvent(IdentityEventType.IDENTITY_ADDED, "Added ${type.label}: ${maskValue(type, value)}")
        persist()
        return identity
    }

    @Synchronized
    fun removeIdentity(id: String) {
        val identity = doc.identities.find { it.id == id } ?: return
        doc = doc.copy(
            identities = doc.identities.filter { it.id != id },
            breaches = doc.breaches.filter { it.identityId != id }
        )
        addEvent(IdentityEventType.IDENTITY_REMOVED, "Removed ${identity.type.label}: ${maskValue(identity.type, identity.value)}")
        persist()
    }

    @Synchronized
    fun updateIdentityLastChecked(id: String, time: Long = System.currentTimeMillis()) {
        doc = doc.copy(identities = doc.identities.map {
            if (it.id == id) it.copy(lastChecked = time) else it
        })
        persist()
    }

    // ── Breach management ───────────────────────────────────────────────

    @Synchronized
    fun addBreach(record: BreachRecord): Boolean {
        // Deduplicate by identity + breach name
        val exists = doc.breaches.any {
            it.identityValue.equals(record.identityValue, ignoreCase = true) &&
            it.breachName.equals(record.breachName, ignoreCase = true)
        }
        if (exists) return false
        doc = doc.copy(breaches = doc.breaches + record)
        addEvent(IdentityEventType.BREACH_FOUND, "${record.breachName}: ${record.severity.label} severity",
            record.description, record.severity)
        persist()
        return true
    }

    @Synchronized
    fun dismissBreach(id: String) {
        doc = doc.copy(breaches = doc.breaches.map {
            if (it.id == id) it.copy(dismissed = true) else it
        })
        addEvent(IdentityEventType.BREACH_DISMISSED, "Dismissed breach alert")
        persist()
    }

    @Synchronized
    fun resolveBreach(id: String) {
        doc = doc.copy(breaches = doc.breaches.map {
            if (it.id == id) it.copy(resolved = true) else it
        })
        addEvent(IdentityEventType.BREACH_RESOLVED, "Marked breach as resolved")
        persist()
    }

    // ── Password breach results ─────────────────────────────────────────

    @Synchronized
    fun updatePasswordBreaches(results: List<PasswordBreachResult>) {
        doc = doc.copy(passwordBreaches = results)
        results.filter { it.breachCount > 0 }.forEach { r ->
            addEvent(IdentityEventType.PASSWORD_COMPROMISED,
                "Password for \"${r.vaultItemTitle}\" found in ${r.breachCount} breaches",
                severity = BreachSeverity.CRITICAL)
        }
        persist()
    }

    // ── Broker removal tracking ─────────────────────────────────────────

    @Synchronized
    fun updateBrokerStatus(brokerId: String, status: BrokerRemovalStatus, notes: String = "") {
        val existing = doc.brokerRemovals[brokerId] ?: BrokerRemovalRecord(brokerId)
        val updated = if (status == BrokerRemovalStatus.NOT_STARTED) BrokerRemovalRecord(brokerId) else existing.copy(
            status = status,
            requestedAt = if (status == BrokerRemovalStatus.REQUESTED) System.currentTimeMillis() else existing.requestedAt,
            confirmedAt = if (status == BrokerRemovalStatus.CONFIRMED) System.currentTimeMillis() else existing.confirmedAt,
            lastChecked = System.currentTimeMillis(),
            notes = notes.ifBlank { existing.notes }
        )
        doc = doc.copy(brokerRemovals = doc.brokerRemovals + (brokerId to updated))
        val eventType = when (status) {
            BrokerRemovalStatus.REQUESTED -> IdentityEventType.BROKER_REMOVAL_REQUESTED
            BrokerRemovalStatus.CONFIRMED -> IdentityEventType.BROKER_REMOVAL_CONFIRMED
            BrokerRemovalStatus.REAPPEARED -> IdentityEventType.BROKER_REAPPEARED
            else -> null
        }
        eventType?.let { addEvent(it, "Broker: $brokerId – ${status.label}") }
        persist()
    }

    @Synchronized
    fun updateLastBrokerScan(time: Long = System.currentTimeMillis()) {
        doc = doc.copy(lastBrokerScan = time)
        persist()
    }

    // ── Scan tracking ───────────────────────────────────────────────────

    @Synchronized
    fun updateLastFullScan(time: Long = System.currentTimeMillis()) {
        doc = doc.copy(lastFullScan = time)
        addEvent(IdentityEventType.SCAN_COMPLETED, "Full identity scan completed")
        persist()
    }

    // ── Events ──────────────────────────────────────────────────────────

    @Synchronized
    private fun addEvent(type: IdentityEventType, title: String, detail: String = "", severity: BreachSeverity? = null) {
        val event = IdentityEvent(type = type, title = title, detail = detail, severity = severity)
        // Keep last 500 events
        val events = (doc.events + event).takeLast(500)
        doc = doc.copy(events = events)
    }

    // ── Scoring ─────────────────────────────────────────────────────────

    /** True once at least one real check (email lookup or vault-password check) has completed. Until then the
     *  health score is only a baseline, not an assessment, and the UI must say so. */
    fun hasBeenScanned(): Boolean = doc.lastFullScan > 0L

    /** Identity health score: 100 = perfect, 0 = severely compromised. Computed only from stored scan results and user-tracked broker removals. */
    fun healthScore(): Int {
        val activeBreaches = doc.breaches.count { !it.dismissed && !it.resolved }
        val criticalBreaches = doc.breaches.count { it.severity == BreachSeverity.CRITICAL && !it.dismissed && !it.resolved }
        val compromisedPasswords = doc.passwordBreaches.count { it.breachCount > 0 }
        val totalBrokers = DataBrokerRemoval.ALL_BROKERS.size
        val listed = DataBrokerRemoval.ALL_BROKERS.map { it.id }.toSet()
        val removedBrokers = doc.brokerRemovals.count { it.key in listed && it.value.status == BrokerRemovalStatus.CONFIRMED }
        val brokerCoverage = if (totalBrokers > 0) (removedBrokers * 100) / totalBrokers else 100

        var score = 100
        // Critical breaches are devastating
        score -= criticalBreaches * 15
        // Other active breaches
        score -= (activeBreaches - criticalBreaches) * 5
        // Compromised passwords
        score -= compromisedPasswords * 10
        // Broker coverage bonus (up to +10 for full coverage, penalty for none)
        score -= maxOf(0, 10 - (brokerCoverage / 10))
        // No identities being monitored is a slight penalty
        if (doc.identities.isEmpty()) score -= 5
        // Stale scan penalty
        val daysSinceLastScan = if (doc.lastFullScan > 0) {
            (System.currentTimeMillis() - doc.lastFullScan) / (24 * 60 * 60 * 1000)
        } else 30
        if (daysSinceLastScan > 7) score -= 5

        return score.coerceIn(0, 100)
    }

    // ── Export ───────────────────────────────────────────────────────────

    fun exportReport(): String {
        val sb = StringBuilder()
        sb.appendLine("═══ ShieldLark Identity Protection Report ═══")
        sb.appendLine("Generated: ${java.text.SimpleDateFormat("yyyy-MM-dd HH:mm", java.util.Locale.US).format(java.util.Date())}")
        sb.appendLine("Health Score: ${healthScore()}/100")
        sb.appendLine()

        sb.appendLine("── Monitored Identities ──")
        doc.identities.forEach { sb.appendLine("  • ${it.type.label}: ${maskValue(it.type, it.value)}") }
        sb.appendLine()

        val active = doc.breaches.filter { !it.dismissed && !it.resolved }
        sb.appendLine("── Active Breaches (${active.size}) ──")
        active.sortedByDescending { it.severity.weight }.forEach { b ->
            sb.appendLine("  [${b.severity.label}] ${b.breachName} (${b.breachDate})")
            sb.appendLine("    Exposed: ${b.exposedDataTypes.joinToString(", ")}")
            if (b.recommendation.isNotBlank()) sb.appendLine("    Action: ${b.recommendation}")
        }
        sb.appendLine()

        val compromised = doc.passwordBreaches.filter { it.breachCount > 0 }
        sb.appendLine("── Compromised Passwords (${compromised.size}) ──")
        compromised.forEach { sb.appendLine("  • \"${it.vaultItemTitle}\" — found in ${it.breachCount} breaches") }
        sb.appendLine()

        val removed = DataBrokerRemoval.ALL_BROKERS.count { doc.brokerRemovals[it.id]?.status == BrokerRemovalStatus.CONFIRMED }
        val total = DataBrokerRemoval.ALL_BROKERS.size
        sb.appendLine("── Data Broker Removal: $removed / $total marked as removed by you ──")
        doc.brokerRemovals.filter { it.value.status != BrokerRemovalStatus.CONFIRMED && it.value.status != BrokerRemovalStatus.NOT_STARTED }
            .forEach { (id, r) -> sb.appendLine("  • $id: ${r.status.label}") }
        sb.appendLine()
        sb.appendLine("═══ End of Report ═══")
        return sb.toString()
    }

    // ── Helpers ──────────────────────────────────────────────────────────

    private fun maskValue(type: IdentityType, value: String): String = when (type) {
        IdentityType.EMAIL -> {
            val parts = value.split("@")
            if (parts.size == 2 && parts[0].length > 2) "${parts[0].take(2)}***@${parts[1]}" else value
        }
        IdentityType.PHONE -> if (value.length > 4) "***${value.takeLast(4)}" else value
        IdentityType.USERNAME -> if (value.length > 3) "${value.take(3)}***" else value
    }
}
