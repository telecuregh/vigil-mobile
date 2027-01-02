package app.vigil.security.identity

import android.content.Context
import androidx.work.Constraints
import androidx.work.CoroutineWorker
import androidx.work.ExistingPeriodicWorkPolicy
import androidx.work.NetworkType
import androidx.work.PeriodicWorkRequestBuilder
import androidx.work.WorkManager
import androidx.work.WorkerParameters
import app.vigil.security.VigilApp
import app.vigil.security.core.EventKind
import app.vigil.security.core.EventLog
import app.vigil.security.core.Notifier
import app.vigil.security.core.Severity
import app.vigil.security.enterprise.EnterpriseClient
import app.vigil.security.vault.ItemType
import app.vigil.security.vault.VaultStore
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.withContext
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.longOrNull
import java.util.concurrent.TimeUnit

/**
 * Breach monitoring engine. What each check really does:
 *
 *  - Vault passwords: HIBP Pwned Passwords range API (k-anonymity). Only the first 5 hex characters of each
 *    password's SHA-1 leave the device. Works with no account, key or licence — needs only a network connection.
 *  - Email addresses: The server checks the selected sources without shipping any credentials in the app.
 *    EnterpriseClient.checkBreach requires either an
 *    organisation enrolment or an active premium licence. Without one, the scan says so — it does NOT guess.
 *  - Phone numbers / usernames: no real data source exists for these, so they are stored but reported as
 *    "not checked".
 *
 * There is deliberately no "dark web" or domain-heuristic checking: nothing here claims coverage it does not have.
 */
object BreachMonitor {

    private const val RATE_LIMIT_MS = 1600L // HIBP breached-account rate limit applies server-side; stay polite

    /** Plain-language problems from the most recent scan (e.g. "email lookup needs a licence"). Empty = none. */
    private val _lastScanIssues = MutableStateFlow<List<String>>(emptyList())
    val lastScanIssues: StateFlow<List<String>> get() = _lastScanIssues

    // ── Schedule background monitoring ──────────────────────────────────

    fun schedule(ctx: Context) {
        val constraints = Constraints.Builder()
            .setRequiredNetworkType(NetworkType.CONNECTED)
            .setRequiresBatteryNotLow(true)
            .build()
        val work = PeriodicWorkRequestBuilder<BreachScanWorker>(24, TimeUnit.HOURS)
            .setConstraints(constraints)
            .setInitialDelay(1, TimeUnit.HOURS)
            .build()
        WorkManager.getInstance(ctx).enqueueUniquePeriodicWork(
            "vigil_breach_scan", ExistingPeriodicWorkPolicy.KEEP, work
        )
    }

    // ── Full scan ───────────────────────────────────────────────────────

    data class ScanResult(
        val identitiesChecked: Int,
        val newBreachesFound: Int,
        val passwordsCompromised: Int,
        val totalActiveBreaches: Int,
        val emailsChecked: Int = 0,
        val identitiesSkipped: Int = 0,
        val passwordsChecked: Int = 0,
        val passwordLookupsFailed: Int = 0,
        val issues: List<String> = emptyList(),
        val emailSources: List<String> = emptyList()
    )

    /**
     * Runs a complete scan. Safe to call from any dispatcher (switches to IO itself).
     * @param checkPasswords whether to also check vault passwords against HIBP (vault must be unlocked)
     * @param onProgress callback with (completed, total) for UI progress
     */
    suspend fun runFullScan(
        checkPasswords: Boolean = true,
        onProgress: ((completed: Int, total: Int) -> Unit)? = null
    ): ScanResult = withContext(Dispatchers.IO) {
        val identities = IdentityStore.identities.value
        val issues = mutableListOf<String>()
        val doPasswords = checkPasswords && VaultStore.unlocked.value
        if (checkPasswords && !doPasswords) issues += "Vault is locked, so vault passwords were not checked. Unlock the vault and scan again."

        val emailIds = identities.filter { it.type == IdentityType.EMAIL }
        val skipped = identities.size - emailIds.size
        if (skipped > 0) issues += "$skipped saved phone number${if (skipped == 1) "" else "s"} or username${if (skipped == 1) "" else "s"} can't be checked. You can remove ${if (skipped == 1) "it" else "them"}."

        val totalSteps = emailIds.size + (if (doPasswords) 1 else 0)
        var completed = 0
        var newBreaches = 0
        val newNames = mutableListOf<String>()   // what was found, for an alert the person can check
        val newServices = mutableListOf<String>()   // breached services, as tags the attack-story engine can match against later phishing
        var emailsChecked = 0
        val answered = linkedSetOf<String>()
        var emailAuthProblem: String? = null

        // Email addresses: the server identifies the sources that actually responded.
        for ((idx, identity) in emailIds.withIndex()) {
            if (emailAuthProblem != null) { completed++; onProgress?.invoke(completed, totalSteps); continue }
            val r = EnterpriseClient.checkBreach(identity.value)
            r.onSuccess { obj ->
                val parsed = runCatching { parseServerBreaches(identity, obj) }
                parsed.onSuccess { records ->
                    emailsChecked++
                    (obj["sources"] as? JsonArray)?.mapNotNull { (it as? JsonPrimitive)?.contentOrNull }
                        ?.filterTo(answered) { it in setOf("XposedOrNot", "LeakCheck", "Have I Been Pwned") }
                    if ((obj["unavailable"] as? JsonArray)?.isNotEmpty() == true)
                        issues += "Some breach sources did not respond. Results are partial."
                    records.forEach { if (IdentityStore.addBreach(it)) { newBreaches++; newServices += it.breachName
                        newNames += it.breachName + (it.breachDate.take(4).takeIf { y -> y.length == 4 && y.all(Char::isDigit) }?.let { y -> " ($y)" } ?: "") + " for ${mask(it.identityValue)}" } }
                    IdentityStore.updateIdentityLastChecked(identity.id)
                }.onFailure { issues += "${mask(identity.value)}: ${it.message}" }
            }.onFailure { e ->
                val msg = e.message ?: "unknown error"
                if (msg.contains("premium license", true) || msg.contains("enrol", true) || msg.contains("not enrolled", true)) {
                    emailAuthProblem = (if (app.vigil.security.edition.Edition.FULL) "Email breach lookup needs a premium licence or organisation enrolment (Settings → License / Organization)." else "Email breach lookup needs a ShieldLark Premium plan (More, License).") + " $msg"
                } else issues += "${mask(identity.value)}: lookup failed — $msg"
            }
            completed++
            onProgress?.invoke(completed, totalSteps)
            if (idx < emailIds.lastIndex && emailAuthProblem == null) delay(RATE_LIMIT_MS)
        }
        emailAuthProblem?.let { issues += it }

        // Vault passwords: HIBP Pwned Passwords range API
        var passwordsCompromised = 0
        var passwordsChecked = 0
        var lookupsFailed = 0
        if (doPasswords) {
            val summary = checkVaultPasswordsDetailed()
            passwordsCompromised = summary.compromised
            passwordsChecked = summary.checked
            lookupsFailed = summary.failed
            if (summary.failed > 0) issues += "${summary.failed} vault password lookup(s) failed (offline or HIBP unreachable); those passwords are NOT confirmed clean."
            completed++
            onProgress?.invoke(completed, totalSteps)
        }

        // Only mark the scan as done if something was actually checked.
        if (emailsChecked > 0 || passwordsChecked > 0) IdentityStore.updateLastFullScan()
        _lastScanIssues.value = issues

        val result = ScanResult(
            identitiesChecked = emailsChecked,
            newBreachesFound = newBreaches,
            passwordsCompromised = passwordsCompromised,
            totalActiveBreaches = IdentityStore.breaches.value.count { !it.dismissed && !it.resolved },
            emailsChecked = emailsChecked,
            identitiesSkipped = skipped,
            passwordsChecked = passwordsChecked,
            passwordLookupsFailed = lookupsFailed,
            issues = issues.distinct(),
            emailSources = answered.toList()
        )

        if (newBreaches > 0) {
            runCatching {
                Notifier.alert(
                    VigilApp.instance, "Identity Alert",
                    // Name them: which breach, what year, which address. "New" means new to Vigil's list on this phone,
                    // so an old breach shows up once, the first time that address is checked.
                    "Newly found for your addresses: " + newNames.take(3).joinToString("; ") +
                        (if (newNames.size > 3) "; and ${newNames.size - 3} more" else "") + ". Tap for what was exposed and what to do.",
                    VigilApp.CH_IDENTITY, route = "breach"
                )
            }
        }

        EventLog.add(EventKind.IDENTITY, if (newBreaches > 0 || passwordsCompromised > 0) Severity.HIGH else Severity.INFO,
            "Breach scan complete",
            "$emailsChecked email(s) checked, $newBreaches new breaches, $passwordsChecked password(s) checked, $passwordsCompromised compromised" +
                if (issues.isNotEmpty()) "; ${issues.size} issue(s)" else "",
            tags = newServices.distinct().take(20).map { "breach:$it" })

        result
    }

    // ── Server response parsing (HIBP v3 breach objects, tolerant of key casing) ───────────────

    private fun JsonObject.str(vararg keys: String): String? =
        keys.firstNotNullOfOrNull { k -> (this[k] as? JsonPrimitive)?.contentOrNull?.takeIf { it.isNotBlank() } }

    private fun parseServerBreaches(identity: MonitoredIdentity, obj: JsonObject): List<BreachRecord> {
        obj.str("error")?.let { throw IllegalStateException(it) }
        val ok = (obj["configured"] as? JsonPrimitive)?.contentOrNull
        if (ok == "false") throw IllegalStateException(obj.str("message", "reason") ?: "Email breach checks are unavailable.")

        val arr: JsonArray = listOf("breaches", "results", "data", "Breaches")
            .firstNotNullOfOrNull { k -> obj[k] as? JsonArray } ?: throw IllegalStateException("Missing breach results.")

        return arr.mapNotNull { el: JsonElement ->
            when (el) {
                is JsonPrimitive -> el.contentOrNull?.let { name -> record(identity, name, "", "", emptyList(), 0L, "") }
                is JsonObject -> {
                    val name = el.str("Name", "name", "Title", "title") ?: return@mapNotNull null
                    val classes = (listOf("DataClasses", "dataClasses", "dataTypes", "data_classes")
                        .firstNotNullOfOrNull { k -> el[k] as? JsonArray })
                        ?.mapNotNull { (it as? JsonPrimitive)?.contentOrNull } ?: emptyList()
                    val count = (el["PwnCount"] ?: el["pwnCount"] ?: el["records"])?.let { (it as? JsonPrimitive)?.longOrNull } ?: 0L
                    record(
                        identity, name,
                        el.str("Domain", "domain") ?: "",
                        el.str("BreachDate", "breachDate", "date") ?: "",
                        classes, count,
                        (el.str("Description", "description") ?: "").replace(Regex("<[^>]*>"), "").trim()
                    )
                }
                else -> null
            }
        }
    }

    private fun record(identity: MonitoredIdentity, name: String, domain: String, date: String, classes: List<String>, count: Long, desc: String): BreachRecord {
        val types = classes.mapNotNull { toDataType(it) }.toSet()
        return BreachRecord(
            identityId = identity.id,
            identityValue = identity.value,
            breachName = name,
            breachDomain = domain,
            breachDate = date,
            severity = assessSeverity(types),
            exposedDataTypes = classes.ifEmpty { types.map { it.label } },
            recordsExposed = count,
            description = desc,
            recommendation = generateRecommendation(types, name)
        )
    }

    private fun toDataType(hibpClass: String): BreachDatabase.DataType? {
        val c = hibpClass.lowercase()
        return when {
            "password" in c -> BreachDatabase.DataType.PASSWORD
            "email" in c -> BreachDatabase.DataType.EMAIL
            "phone" in c -> BreachDatabase.DataType.PHONE
            "social security" in c || "ssn" in c -> BreachDatabase.DataType.SSN
            "credit card" in c || "payment" in c -> BreachDatabase.DataType.CREDIT_CARD
            "bank" in c -> BreachDatabase.DataType.BANK_ACCOUNT
            "passport" in c -> BreachDatabase.DataType.PASSPORT
            "driver" in c || "government" in c -> BreachDatabase.DataType.DRIVERS_LICENSE
            "medical" in c || "health" in c -> BreachDatabase.DataType.MEDICAL
            "biometric" in c || "fingerprint" in c -> BreachDatabase.DataType.BIOMETRIC
            "date of birth" in c || "dob" in c || "birth" in c -> BreachDatabase.DataType.DOB
            "address" in c && "email" !in c && "ip" !in c -> BreachDatabase.DataType.ADDRESS
            "ip address" in c -> BreachDatabase.DataType.IP
            "name" in c && "user" !in c -> BreachDatabase.DataType.NAME
            "username" in c || "user name" in c -> BreachDatabase.DataType.USERNAME
            "security question" in c -> BreachDatabase.DataType.SECURITY_QA
            "token" in c || "api key" in c || "auth" in c -> BreachDatabase.DataType.AUTH_TOKEN
            else -> null
        }
    }

    // ── HIBP Pwned Passwords (k-anonymity) ──────────────────────────────


    data class PasswordScanSummary(val compromised: Int, val checked: Int, val failed: Int)

    /** Checks every distinct vault password (logins and Wi-Fi) against HIBP and stores the results. Vault must be unlocked. */
    private suspend fun checkVaultPasswordsDetailed(): PasswordScanSummary = withContext(Dispatchers.IO) {
        if (!VaultStore.unlocked.value) return@withContext PasswordScanSummary(0, 0, 0)

        val items = VaultStore.items.value.filter { !it.decoy && (it.type == ItemType.LOGIN || it.type == ItemType.WIFI) && !it.fields["password"].isNullOrEmpty() }
        val perPassword = HashMap<String, Int>()
        val results = ArrayList<PasswordBreachResult>(items.size)
        var compromised = 0; var checked = 0; var failed = 0

        for (item in items) {
            val pw = item.fields["password"] ?: continue
            val count = perPassword.getOrPut(pw) { BreachDatabase.pwnedCount(pw) }
            results += PasswordBreachResult(
                passwordHash = BreachDatabase.sha1Upper(pw).take(10),
                breachCount = if (count < 0) -2 else count,   // -2 = lookup failed (unknown), never "clean"
                vaultItemId = item.id,
                vaultItemTitle = item.title
            )
            when {
                count > 0 -> { compromised++; checked++ }
                count == 0 -> checked++
                else -> failed++
            }
        }
        IdentityStore.updatePasswordBreaches(results)
        PasswordScanSummary(compromised, checked, failed)
    }


    // ── Severity assessment ─────────────────────────────────────────────

    private fun assessSeverity(dataTypes: Set<BreachDatabase.DataType>): BreachSeverity {
        return when {
            BreachDatabase.DataType.PASSWORD in dataTypes ||
            BreachDatabase.DataType.AUTH_TOKEN in dataTypes -> BreachSeverity.CRITICAL

            BreachDatabase.DataType.SSN in dataTypes ||
            BreachDatabase.DataType.CREDIT_CARD in dataTypes ||
            BreachDatabase.DataType.BANK_ACCOUNT in dataTypes ||
            BreachDatabase.DataType.PASSPORT in dataTypes ||
            BreachDatabase.DataType.DRIVERS_LICENSE in dataTypes ||
            BreachDatabase.DataType.MEDICAL in dataTypes ||
            BreachDatabase.DataType.BIOMETRIC in dataTypes -> BreachSeverity.HIGH

            BreachDatabase.DataType.NAME in dataTypes ||
            BreachDatabase.DataType.PHONE in dataTypes ||
            BreachDatabase.DataType.DOB in dataTypes ||
            BreachDatabase.DataType.ADDRESS in dataTypes -> BreachSeverity.MEDIUM

            else -> BreachSeverity.LOW
        }
    }

    // ── Recommendation generation ───────────────────────────────────────

    private fun generateRecommendation(dataTypes: Set<BreachDatabase.DataType>, @Suppress("UNUSED_PARAMETER") breachName: String): String {
        val actions = mutableListOf<String>()

        if (BreachDatabase.DataType.PASSWORD in dataTypes) {
            actions += "Change your password immediately for any account where you used the same password"
            actions += "Enable two-factor authentication (2FA) on all accounts"
        }
        if (BreachDatabase.DataType.SSN in dataTypes) {
            actions += "Place a fraud alert or credit freeze with all three credit bureaus (Equifax, Experian, TransUnion)"
            actions += "Monitor your credit reports for unauthorized accounts"
        }
        if (BreachDatabase.DataType.CREDIT_CARD in dataTypes || BreachDatabase.DataType.BANK_ACCOUNT in dataTypes) {
            actions += "Contact your bank/card issuer to request new card numbers"
            actions += "Monitor your accounts for unauthorized transactions"
        }
        if (BreachDatabase.DataType.PHONE in dataTypes) {
            actions += "Watch for phishing calls/texts referencing personal information"
            actions += "Consider adding a PIN to your mobile carrier account to prevent SIM swapping"
        }
        if (BreachDatabase.DataType.EMAIL in dataTypes) {
            actions += "Be vigilant for phishing emails that may use information from this breach"
        }
        if (BreachDatabase.DataType.PASSPORT in dataTypes || BreachDatabase.DataType.DRIVERS_LICENSE in dataTypes) {
            actions += "Contact the issuing authority about getting replacement documents"
            actions += "File a report with the FTC at IdentityTheft.gov"
        }
        if (BreachDatabase.DataType.MEDICAL in dataTypes) {
            actions += "Review your medical records and Explanation of Benefits statements for unauthorized entries"
        }
        if (BreachDatabase.DataType.DOB in dataTypes && BreachDatabase.DataType.ADDRESS in dataTypes) {
            actions += "Be aware that your date of birth + address combination can be used for identity verification fraud"
        }
        if (BreachDatabase.DataType.AUTH_TOKEN in dataTypes) {
            actions += "Revoke all active sessions and API tokens for affected accounts"
        }

        if (actions.isEmpty()) {
            actions += "Monitor your accounts for suspicious activity"
        }

        return actions.joinToString(". ") + "."
    }

    private fun mask(email: String): String {
        val at = email.indexOf('@')
        return if (at > 2) email.take(2) + "***" + email.substring(at) else email
    }
}

// ── WorkManager Worker ──────────────────────────────────────────────────────

class BreachScanWorker(ctx: Context, params: WorkerParameters) : CoroutineWorker(ctx, params) {
    override suspend fun doWork(): Result {
        val L = app.vigil.security.license.Licensing
        if (!L.has(app.vigil.security.license.Licensing.Feature.BREACH_MONITOR) && !L.has(app.vigil.security.license.Licensing.Feature.IDENTITY)) return Result.success()
        return try {
            // The vault is normally locked in the background, so passwords are checked only when the user scans manually.
            BreachMonitor.runFullScan(checkPasswords = false)
            Result.success()
        } catch (e: Exception) {
            EventLog.add(EventKind.IDENTITY, Severity.LOW, "Background breach scan failed", e.message ?: "")
            Result.retry()
        }
    }
}
