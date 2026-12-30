package app.vigil.security.vault

import android.content.Context
import app.vigil.security.core.KeystoreCrypto
import kotlinx.serialization.Serializable
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import java.io.File
import java.security.SecureRandom
import kotlin.math.ln
import kotlin.math.log2

/**
 * Full password generation engine: random characters, passphrases, PINs, pronounceable passwords.
 * Includes strength meter, generation history, and custom exclusion.
 */
object PasswordGenerator {

    private val rng = SecureRandom()
    private val json = Json { ignoreUnknownKeys = true }

    // ── Character sets ─────────────────────────────────────────────────────────
    private const val LOWER = "abcdefghijklmnopqrstuvwxyz"
    private const val UPPER = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
    private const val DIGITS = "0123456789"
    private const val SYMBOLS = "!@#\$%^&*()-_=+[]{}|;:',.<>?/`~"
    private const val AMBIGUOUS = "0O1lI|"

    // Pronounceable syllables
    private val CONSONANTS = listOf("b","c","d","f","g","h","j","k","l","m","n","p","qu","r","s","t","v","w","x","y","z",
        "ch","sh","th","ph","wh","br","cr","dr","fr","gr","pr","tr","bl","cl","fl","gl","pl","sl","str","spr","spl")
    private val VOWELS = listOf("a","e","i","o","u","ai","au","ea","ee","ie","oo","ou","oi","ay","ey","ow")

    data class CharOptions(
        val length: Int = 16,
        val uppercase: Boolean = true,
        val lowercase: Boolean = true,
        val digits: Boolean = true,
        val symbols: Boolean = true,
        val excludeAmbiguous: Boolean = false,
        val exclude: String = ""
    )

    data class PassphraseOptions(
        val wordCount: Int = 5,
        val separator: String = "-",
        val capitalize: Boolean = true,
        val includeNumber: Boolean = true
    )

    // ── Generation methods ─────────────────────────────────────────────────────

    fun generatePassword(opts: CharOptions): String {
        var pool = ""
        if (opts.lowercase) pool += LOWER
        if (opts.uppercase) pool += UPPER
        if (opts.digits) pool += DIGITS
        if (opts.symbols) pool += SYMBOLS
        if (pool.isEmpty()) pool = LOWER + UPPER + DIGITS
        if (opts.excludeAmbiguous) pool = pool.filter { it !in AMBIGUOUS }
        if (opts.exclude.isNotEmpty()) pool = pool.filter { it !in opts.exclude }
        if (pool.isEmpty()) pool = LOWER

        val len = opts.length.coerceIn(4, 128)

        // Guarantee at least one from each enabled set
        val mandatory = mutableListOf<Char>()
        fun pickFrom(set: String) {
            val filtered = set.filter { it in pool }
            if (filtered.isNotEmpty()) mandatory.add(filtered[rng.nextInt(filtered.length)])
        }
        if (opts.lowercase) pickFrom(LOWER)
        if (opts.uppercase) pickFrom(UPPER)
        if (opts.digits) pickFrom(DIGITS)
        if (opts.symbols) pickFrom(SYMBOLS)

        val result = CharArray(len)
        for (i in result.indices) {
            result[i] = if (i < mandatory.size) mandatory[i] else pool[rng.nextInt(pool.length)]
        }
        // Shuffle to avoid mandatory chars always at the start
        for (i in result.indices.reversed()) {
            val j = rng.nextInt(i + 1)
            val t = result[i]; result[i] = result[j]; result[j] = t
        }
        return String(result)
    }

    fun generatePassphrase(opts: PassphraseOptions): String {
        val words = DicewareList.words
        val count = opts.wordCount.coerceIn(3, 10)
        val picked = (0 until count).map {
            var w = words[rng.nextInt(words.size)]
            if (opts.capitalize) w = w.replaceFirstChar { c -> c.uppercase() }
            w
        }.toMutableList()

        if (opts.includeNumber) {
            val pos = rng.nextInt(picked.size + 1)
            val num = rng.nextInt(100).toString()
            picked.add(pos, num)
        }
        return picked.joinToString(opts.separator)
    }

    fun generatePin(length: Int = 6): String {
        val len = length.coerceIn(4, 12)
        return (0 until len).map { DIGITS[rng.nextInt(DIGITS.length)] }.joinToString("")
    }

    fun generatePronounceable(length: Int = 16): String {
        val sb = StringBuilder()
        var useConsonant = rng.nextBoolean()
        while (sb.length < length) {
            val part = if (useConsonant) CONSONANTS[rng.nextInt(CONSONANTS.size)] else VOWELS[rng.nextInt(VOWELS.size)]
            if (sb.length + part.length <= length) sb.append(part) else break
            useConsonant = !useConsonant
        }
        // Pad if needed
        while (sb.length < length) sb.append(LOWER[rng.nextInt(LOWER.length)])

        // Sprinkle in a digit and uppercase for strength
        val arr = sb.toString().toCharArray()
        if (arr.size > 2) {
            val uIdx = rng.nextInt(arr.size)
            arr[uIdx] = arr[uIdx].uppercaseChar()
            val dIdx = (uIdx + 1 + rng.nextInt(arr.size - 1)) % arr.size
            arr[dIdx] = DIGITS[rng.nextInt(DIGITS.length)]
        }
        return String(arr)
    }

    // ── Strength meter ─────────────────────────────────────────────────────────

    enum class Strength(val label: String, val score: Int) {
        VERY_WEAK("Very weak", 0),
        WEAK("Weak", 1),
        FAIR("Fair", 2),
        STRONG("Strong", 3),
        VERY_STRONG("Very strong", 4)
    }

    data class StrengthResult(
        val strength: Strength,
        val entropy: Double,
        val crackTime: String,
        val suggestions: List<String>
    )

    /** Why this may not become the master password, or null. The same rule when a vault is made and when its password is changed. */
    fun masterPasswordProblem(password: String, again: String): String? = when {
        password.length < 8 -> "At least 8 characters required"
        password != again -> "Passwords don't match"
        measureStrength(password).strength == Strength.VERY_WEAK -> "Password is too weak"
        else -> null
    }

    fun measureStrength(password: String): StrengthResult {
        if (password.isEmpty()) return StrengthResult(Strength.VERY_WEAK, 0.0, "instant", listOf("Enter a password"))

        val entropy = calculateEntropy(password)
        val penalties = mutableListOf<String>()
        var adjusted = entropy

        // Pattern detection penalties
        if (password.matches(Regex("^\\d+$"))) { adjusted *= 0.5; penalties.add("All digits — easy to guess") }
        if (password.matches(Regex("^[a-z]+$"))) { adjusted *= 0.6; penalties.add("All lowercase — add uppercase, digits, symbols") }
        if (password.matches(Regex("^[A-Za-z]+$"))) { adjusted *= 0.7; penalties.add("No digits or symbols") }

        // Sequential/repeated characters
        var sequential = 0
        var repeated = 0
        for (i in 1 until password.length) {
            if (password[i].code == password[i - 1].code + 1) sequential++
            if (password[i] == password[i - 1]) repeated++
        }
        if (sequential > password.length / 3) { adjusted *= 0.7; penalties.add("Too many sequential characters") }
        if (repeated > password.length / 3) { adjusted *= 0.6; penalties.add("Too many repeated characters") }

        // Common patterns
        val lower = password.lowercase()
        val commonWords = listOf("password", "qwerty", "123456", "admin", "letmein", "welcome",
            "monkey", "dragon", "master", "login", "abc123", "iloveyou", "trustno1",
            "sunshine", "princess", "football", "shadow", "superman", "michael", "jennifer")
        for (word in commonWords) {
            if (lower.contains(word)) { adjusted *= 0.4; penalties.add("Contains common word: $word"); break }
        }

        // Keyboard patterns
        val kbRows = listOf("qwertyuiop", "asdfghjkl", "zxcvbnm", "1234567890")
        for (row in kbRows) {
            for (len in 4..row.length) {
                for (start in 0..row.length - len) {
                    if (lower.contains(row.substring(start, start + len))) {
                        adjusted *= 0.5; penalties.add("Contains keyboard pattern"); break
                    }
                }
            }
        }

        // Date patterns
        if (lower.matches(Regex(".*\\d{2}[/\\-.]\\d{2}[/\\-.]\\d{2,4}.*")) ||
            lower.matches(Regex(".*(?:19|20)\\d{2}.*"))) {
            adjusted *= 0.8; penalties.add("Contains a date — easily guessable")
        }

        val strength = when {
            adjusted < 25 -> Strength.VERY_WEAK
            adjusted < 40 -> Strength.WEAK
            adjusted < 60 -> Strength.FAIR
            adjusted < 80 -> Strength.STRONG
            else -> Strength.VERY_STRONG
        }

        val suggestions = penalties.toMutableList()
        if (password.length < 12) suggestions.add("Use at least 12 characters")
        if (!password.any { it.isUpperCase() }) suggestions.add("Add uppercase letters")
        if (!password.any { it.isDigit() }) suggestions.add("Add digits")
        if (!password.any { it in SYMBOLS }) suggestions.add("Add special characters")

        return StrengthResult(strength, adjusted, estimateCrackTime(adjusted), suggestions)
    }

    private fun calculateEntropy(password: String): Double {
        var poolSize = 0
        if (password.any { it.isLowerCase() }) poolSize += 26
        if (password.any { it.isUpperCase() }) poolSize += 26
        if (password.any { it.isDigit() }) poolSize += 10
        if (password.any { !it.isLetterOrDigit() }) poolSize += 33
        if (poolSize == 0) poolSize = 26
        return password.length * log2(poolSize.toDouble())
    }

    private fun estimateCrackTime(entropy: Double): String {
        // Assume 10 billion guesses/second (modern GPU cluster)
        val seconds = Math.pow(2.0, entropy) / 1e10
        return when {
            seconds < 1 -> "instant"
            seconds < 60 -> "${seconds.toLong()} seconds"
            seconds < 3600 -> "${(seconds / 60).toLong()} minutes"
            seconds < 86400 -> "${(seconds / 3600).toLong()} hours"
            seconds < 86400 * 365 -> "${(seconds / 86400).toLong()} days"
            seconds < 86400 * 365 * 1000 -> "${(seconds / (86400 * 365)).toLong()} years"
            seconds < 86400 * 365 * 1e6 -> "${(seconds / (86400 * 365 * 1000)).toLong()} thousand years"
            seconds < 86400 * 365 * 1e9 -> "${(seconds / (86400 * 365 * 1e6)).toLong()} million years"
            else -> "centuries"
        }
    }

    // ── Generation history (encrypted, last 20) ────────────────────────────────

    @Serializable
    data class HistoryEntry(val password: String, val timestamp: Long, val type: String)

    @Serializable
    private data class HistoryDoc(val entries: List<HistoryEntry> = emptyList())

    private const val HISTORY_ALIAS = "vigil_pwgen_history"
    private var historyFile: File? = null

    fun initHistory(ctx: Context) {
        historyFile = File(ctx.filesDir, "vault/pwgen_history.enc")
        historyFile?.parentFile?.mkdirs()
    }

    fun addToHistory(password: String, type: String) {
        val file = historyFile ?: return
        if (password.isBlank()) return
        try {
            val entries = loadHistory().toMutableList()
            if (entries.firstOrNull()?.password == password) return
            entries.add(0, HistoryEntry(password, System.currentTimeMillis(), type))
            while (entries.size > 20) entries.removeAt(entries.lastIndex)
            val data = json.encodeToString(HistoryDoc(entries)).toByteArray()
            file.writeBytes(KeystoreCrypto.seal(HISTORY_ALIAS, data))
        } catch (e: Exception) {
            android.util.Log.w("PasswordGenerator", "history write failed", e)
        }
    }

    fun loadHistory(): List<HistoryEntry> {
        val file = historyFile ?: return emptyList()
        if (!file.exists()) return emptyList()
        return runCatching {
            val plain = KeystoreCrypto.open(HISTORY_ALIAS, file.readBytes())
            json.decodeFromString<HistoryDoc>(String(plain)).entries
        }.getOrDefault(emptyList())
    }

    fun clearHistory() {
        historyFile?.delete()
    }

    fun historyCount(): Int = loadHistory().size
}
