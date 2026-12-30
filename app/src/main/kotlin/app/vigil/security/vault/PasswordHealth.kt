package app.vigil.security.vault

import java.util.concurrent.TimeUnit
import kotlin.math.log2

/**
 * Password health auditing engine.
 *
 * Analyses vault entries for reuse, weakness, age and known-breach status,
 * producing a scored report with per-entry issues and actionable improvement
 * suggestions.  All processing is local — passwords are never transmitted.
 */
object PasswordHealth {

    // ── Data model ───────────────────────────────────────────────────────────

    enum class HealthIssue {
        REUSED,
        WEAK,
        OLD,
        BREACHED,
        SHORT,
        NO_SPECIAL,
        NO_NUMBERS,
        COMMON_PATTERN
    }

    data class EntryHealth(
        val entryId: String,
        val issues: List<HealthIssue>,
        /** HIBP occurrence count for this entry's password; 0 = not found, -1 = not checked / lookup failed. */
        val breachCount: Int = -1
    )

    data class HealthReport(
        val overallScore: Int,       // 0–100, higher = healthier
        val reusedCount: Int,
        val weakCount: Int,
        val oldCount: Int,
        val breachedCount: Int,
        val entries: List<EntryHealth>,
        /** How many passwords were actually looked up against HIBP (0 for an offline-only audit). */
        val breachChecked: Int = 0,
        /** How many lookups failed (offline / HTTP error). Those passwords are NOT reported as clean. */
        val breachCheckFailed: Int = 0
    )

    // ── Configuration ────────────────────────────────────────────────────────

    private const val MIN_PASSWORD_LENGTH = 8
    private const val GOOD_PASSWORD_LENGTH = 12
    private const val OLD_PASSWORD_DAYS = 365        // passwords older than 1 year
    private const val WEAK_THRESHOLD = 40            // strength score 0-100

    // Common password patterns (case-insensitive matching)
    private val COMMON_PASSWORDS = setOf(
        "password", "123456", "12345678", "qwerty", "abc123", "monkey",
        "1234567", "letmein", "trustno1", "dragon", "baseball", "iloveyou",
        "master", "sunshine", "ashley", "michael", "shadow", "123123",
        "654321", "superman", "qazwsx", "football", "password1", "password123",
        "welcome", "admin", "login", "princess", "starwars", "solo",
        "passw0rd", "p@ssw0rd", "p@ssword"
    )

    private val KEYBOARD_PATTERNS = listOf(
        "qwerty", "qwertz", "asdf", "zxcv", "1234", "0987", "wasd",
        "qazwsx", "edcrfv", "tgbyhn", "yhnujm"
    )

    // ── Full audit ───────────────────────────────────────────────────────────

    /**
     * Audit the vault's logins for reuse, weakness, age and (optionally) known breaches.
     *
     * @param breachLookup  returns the HIBP count for a password (0 = clean, >0 = breached, -1 = lookup failed),
     *                      or null to skip breach checking entirely (offline audit). It is called at most once per
     *                      distinct password and may block, so use [auditOnline] from UI code.
     */
    fun audit(entries: List<VaultItem>, breachLookup: ((String) -> Int)? = null): HealthReport {
        // Only audit logins that have a password (decoys are planted traps, not real credentials)
        val loginEntries = entries.filter {
            it.type == ItemType.LOGIN && !it.decoy && !it.fields["password"].isNullOrBlank()
        }

        if (loginEntries.isEmpty()) {
            return HealthReport(100, 0, 0, 0, 0, emptyList())
        }

        val now = System.currentTimeMillis()
        val entryHealthList = mutableListOf<EntryHealth>()

        // Detect password reuse (same password used on multiple entries)
        val passwordToIds = mutableMapOf<String, MutableList<String>>()
        for (entry in loginEntries) {
            val pw = entry.fields["password"] ?: continue
            passwordToIds.getOrPut(pw) { mutableListOf() }.add(entry.id)
        }
        val reusedIds = passwordToIds.filter { it.value.size > 1 }.values.flatten().toSet()

        // One breach lookup per distinct password
        val breachByPassword = HashMap<String, Int>()
        if (breachLookup != null) {
            for (pw in passwordToIds.keys) breachByPassword[pw] = runCatching { breachLookup(pw) }.getOrDefault(-1)
        }

        var reusedCount = 0
        var weakCount = 0
        var oldCount = 0
        var breachedCount = 0
        var checked = 0
        var failed = 0

        for (entry in loginEntries) {
            val pw = entry.fields["password"] ?: continue
            val issues = mutableListOf<HealthIssue>()

            if (entry.id in reusedIds) { issues.add(HealthIssue.REUSED); reusedCount++ }

            val strength = checkStrength(pw)
            if (strength < WEAK_THRESHOLD) { issues.add(HealthIssue.WEAK); weakCount++ }

            if (pw.length < MIN_PASSWORD_LENGTH) issues.add(HealthIssue.SHORT)

            // Missing character classes only matter for short-ish passwords; a long passphrase is fine without them.
            if (pw.length < 16) {
                if (!pw.any { !it.isLetterOrDigit() }) issues.add(HealthIssue.NO_SPECIAL)
                if (!pw.any { it.isDigit() }) issues.add(HealthIssue.NO_NUMBERS)
            }

            if (hasCommonPattern(pw)) issues.add(HealthIssue.COMMON_PATTERN)

            // Age of the PASSWORD (VaultStore stamps pw_changed whenever the password changes); fall back to creation time.
            val changedAt = entry.fields["pw_changed"]?.toLongOrNull() ?: entry.created
            if (TimeUnit.MILLISECONDS.toDays(now - changedAt) > OLD_PASSWORD_DAYS) { issues.add(HealthIssue.OLD); oldCount++ }

            // Real HIBP result (k-anonymity range API), if a lookup was supplied.
            var breachCount = -1
            if (breachLookup != null) {
                breachCount = breachByPassword[pw] ?: -1
                when {
                    breachCount > 0 -> { issues.add(HealthIssue.BREACHED); breachedCount++; checked++ }
                    breachCount == 0 -> checked++
                    else -> failed++
                }
            }

            entryHealthList.add(EntryHealth(entry.id, issues.sortedBy { SEVERITY_ORDER.indexOf(it) }, breachCount))
        }

        val overallScore = computeOverallScore(
            totalEntries = loginEntries.size,
            reusedCount = reusedCount,
            weakCount = weakCount,
            oldCount = oldCount,
            breachedCount = breachedCount
        )

        return HealthReport(overallScore, reusedCount, weakCount, oldCount, breachedCount, entryHealthList, checked, failed)
    }

    /** Full audit including real HIBP Pwned Passwords lookups. Network I/O happens on Dispatchers.IO. */
    suspend fun auditOnline(entries: List<VaultItem>): HealthReport =
        kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.IO) {
            audit(entries) { app.vigil.security.identity.BreachDatabase.pwnedCount(it) }
        }

    private val SEVERITY_ORDER = listOf(
        HealthIssue.BREACHED, HealthIssue.REUSED, HealthIssue.WEAK, HealthIssue.SHORT,
        HealthIssue.COMMON_PATTERN, HealthIssue.NO_SPECIAL, HealthIssue.NO_NUMBERS, HealthIssue.OLD
    )

    // ── Strength scoring ─────────────────────────────────────────────────────

    /**
     * Compute a strength score for a password on a 0–100 scale.
     *
     * Factors: length, character class diversity, entropy, pattern detection.
     */
    fun checkStrength(password: String): Int {
        if (password.isEmpty()) return 0
        if (password.length < 4) return 5

        var score = 0.0

        // Length contribution (up to 30 points)
        score += (password.length.coerceAtMost(32) / 32.0) * 30.0

        // Character class diversity (up to 25 points)
        var classes = 0
        if (password.any { it.isLowerCase() }) classes++
        if (password.any { it.isUpperCase() }) classes++
        if (password.any { it.isDigit() }) classes++
        if (password.any { !it.isLetterOrDigit() }) classes++
        score += (classes / 4.0) * 25.0

        // Entropy contribution (up to 25 points)
        val entropy = estimateEntropy(password)
        score += (entropy.coerceAtMost(80.0) / 80.0) * 25.0

        // Uniqueness of characters (up to 10 points)
        val uniqueRatio = password.toSet().size.toDouble() / password.length
        score += uniqueRatio * 10.0

        // No sequential/repeated runs (up to 10 points)
        var seqPenalty = 0.0
        for (i in 1 until password.length) {
            if (password[i] == password[i - 1]) seqPenalty += 2.0
            if (password[i].code == password[i - 1].code + 1) seqPenalty += 1.5
        }
        score += (10.0 - seqPenalty.coerceAtMost(10.0))

        // Penalize common passwords heavily
        if (COMMON_PASSWORDS.contains(password.lowercase())) {
            score *= 0.1
        }

        // Penalize keyboard patterns
        val lower = password.lowercase()
        if (KEYBOARD_PATTERNS.any { lower.contains(it) }) {
            score *= 0.6
        }

        return score.toInt().coerceIn(0, 100)
    }

    private fun estimateEntropy(password: String): Double {
        var poolSize = 0
        if (password.any { it.isLowerCase() }) poolSize += 26
        if (password.any { it.isUpperCase() }) poolSize += 26
        if (password.any { it.isDigit() }) poolSize += 10
        if (password.any { !it.isLetterOrDigit() }) poolSize += 33
        if (poolSize == 0) poolSize = 26
        return password.length * log2(poolSize.toDouble())
    }

    // ── Improvement suggestions ──────────────────────────────────────────────

    /**
     * Suggest concrete improvements for the given password.
     */
    fun suggestImprovements(password: String): List<String> {
        val suggestions = mutableListOf<String>()

        if (password.length < GOOD_PASSWORD_LENGTH) {
            suggestions.add("Increase length to at least $GOOD_PASSWORD_LENGTH characters")
        }
        if (!password.any { it.isUpperCase() }) {
            suggestions.add("Add uppercase letters")
        }
        if (!password.any { it.isLowerCase() }) {
            suggestions.add("Add lowercase letters")
        }
        if (!password.any { it.isDigit() }) {
            suggestions.add("Add numbers")
        }
        if (!password.any { !it.isLetterOrDigit() }) {
            suggestions.add("Add special characters (!@#\$%^&*)")
        }
        if (COMMON_PASSWORDS.contains(password.lowercase())) {
            suggestions.add("Avoid commonly used passwords — choose something unique")
        }
        val lower = password.lowercase()
        if (KEYBOARD_PATTERNS.any { lower.contains(it) }) {
            suggestions.add("Avoid keyboard patterns like 'qwerty' or '1234'")
        }

        // Check for repeated characters
        var maxRepeat = 1; var curRepeat = 1
        for (i in 1 until password.length) {
            if (password[i] == password[i - 1]) { curRepeat++; if (curRepeat > maxRepeat) maxRepeat = curRepeat }
            else curRepeat = 1
        }
        if (maxRepeat >= 3) {
            suggestions.add("Avoid repeating the same character multiple times")
        }

        // Check for date patterns
        if (password.matches(Regex(".*(?:19|20)\\d{2}.*"))) {
            suggestions.add("Avoid using years or dates — they are easy to guess")
        }

        if (suggestions.isEmpty()) {
            suggestions.add("Consider using a randomly generated passphrase for even better security")
        }

        return suggestions
    }

    // ── Helpers ───────────────────────────────────────────────────────────────

    private fun hasCommonPattern(password: String): Boolean {
        val lower = password.lowercase()

        // Exact common password
        if (COMMON_PASSWORDS.contains(lower)) return true

        // Contains a common password as a substring
        if (COMMON_PASSWORDS.any { lower.contains(it) && it.length >= 5 }) return true

        // Keyboard walk patterns
        if (KEYBOARD_PATTERNS.any { lower.contains(it) }) return true

        // All same character
        if (password.length >= 4 && password.all { it == password[0] }) return true

        // Pure ascending/descending digits (e.g. 123456, 987654)
        if (password.length >= 4 && password.all { it.isDigit() }) {
            val ascending = password.zipWithNext().all { (a, b) -> b.code == a.code + 1 }
            val descending = password.zipWithNext().all { (a, b) -> b.code == a.code - 1 }
            if (ascending || descending) return true
        }

        return false
    }

    private fun computeOverallScore(
        totalEntries: Int,
        reusedCount: Int,
        weakCount: Int,
        oldCount: Int,
        breachedCount: Int
    ): Int {
        if (totalEntries == 0) return 100

        // Each category can deduct up to 25 points (100 / 4 categories)
        val reusePenalty = (reusedCount.toDouble() / totalEntries * 25.0).coerceAtMost(25.0)
        val weakPenalty = (weakCount.toDouble() / totalEntries * 25.0).coerceAtMost(25.0)
        val oldPenalty = (oldCount.toDouble() / totalEntries * 25.0).coerceAtMost(25.0)
        // Breach is the most critical — double weight, cap at 25
        val breachPenalty = (breachedCount.toDouble() / totalEntries * 50.0).coerceAtMost(25.0)

        val score = 100.0 - reusePenalty - weakPenalty - oldPenalty - breachPenalty
        return score.toInt().coerceIn(0, 100)
    }
}
