package app.vigil.security.family

import android.content.Context
import android.os.SystemClock
import android.provider.Settings
import app.vigil.security.core.CrashReporter
import app.vigil.security.core.PrivateRecords
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import java.io.File
import java.security.MessageDigest
import java.security.SecureRandom
import java.text.Normalizer
import java.util.Base64
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.PBEKeySpec

/** What is kept: a salted, slow hash. The word itself is never stored, shown again or given to the assistant. */
@Serializable data class CodeWordRecord(val salt: String, val hash: String, val rounds: Int, val setAt: Long, val hint: String = "", val misses: Int = 0, val lastMissAt: Long = 0,
    /** When the last miss was, on the clock that nobody can set: time since the phone started, and which start that was. */
    val missUp: Long = 0, val missBoot: Int = CodeWordRules.NO_BOOT)

/** The rules of the family code word. Pure Kotlin. */
object CodeWordRules {
    const val ROUNDS = 210_000
    const val TRIES = 5
    const val WAIT_MS = 10 * 60_000L
    /** Android did not say which start of the phone this is. */
    const val NO_BOOT = -1
    private val COMMON = setOf("password", "family", "codeword", "code word", "safeword", "safe word", "secret", "mother", "father", "mom", "dad", "123456", "vigil", "love", "money", "jesus", "god")

    enum class Problem { SHORT, COMMON, NUMBERS }
    sealed interface Result { data object Match : Result; data class Miss(val left: Int) : Result; data class Wait(val leftMs: Long) : Result }

    /** "Blue  Mango!" and "blue mango" are the same word when somebody says it. */
    fun plain(word: String): String = Normalizer.normalize(word, Normalizer.Form.NFKD).lowercase()
        .filter { it.isLetterOrDigit() || it.isWhitespace() }.trim().replace(Regex("\\s+"), " ")

    fun problem(word: String): Problem? {
        val p = plain(word)
        return when {
            p in COMMON -> Problem.COMMON
            p.isNotEmpty() && p.none { it.isLetter() } -> Problem.NUMBERS
            p.count { it.isLetterOrDigit() } < 6 -> Problem.SHORT
            else -> null
        }
    }

    /** A hint may not give the word away. */
    fun hintLeaks(hint: String, word: String): Boolean = plain(word).split(' ').any { it.length >= 3 && it in plain(hint) }

    private fun hash(word: String, salt: ByteArray, rounds: Int): ByteArray {
        val spec = PBEKeySpec(plain(word).toCharArray(), salt, rounds, 256)
        try { return SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256").generateSecret(spec).encoded } finally { spec.clearPassword() }
    }

    fun make(word: String, hint: String, now: Long, random: SecureRandom = SecureRandom()): CodeWordRecord {
        require(problem(word) == null && !hintLeaks(hint, word))
        val salt = ByteArray(16).also(random::nextBytes)
        return CodeWordRecord(Base64.getEncoder().encodeToString(salt), Base64.getEncoder().encodeToString(hash(word, salt, ROUNDS)), ROUNDS, now, hint.trim().take(80))
    }

    /**
     * How long ago the last miss certainly was. The phone's date and time can be set by whoever holds it, so they do not count.
     * After a restart the wait begins again with the start of the phone.
     */
    private fun since(r: CodeWordRecord, up: Long, boot: Int): Long = if (boot == r.missBoot && up >= r.missUp) up - r.missUp else up

    /**
     * The answer and the record to keep. Five misses, then ten minutes of waiting, so a stranger with the phone cannot guess it.
     * [up]: time since the phone started. [boot]: how often it has started. [now] is only noted.
     */
    fun check(r: CodeWordRecord, said: String, now: Long, up: Long, boot: Int): Pair<Result, CodeWordRecord> {
        val since = since(r, up, boot)
        if (r.misses >= TRIES && since < WAIT_MS) return Result.Wait(WAIT_MS - since) to r
        val before = if (r.misses >= TRIES) r.copy(misses = 0) else r
        val same = plain(said).isNotEmpty() && MessageDigest.isEqual(Base64.getDecoder().decode(r.hash), hash(said, Base64.getDecoder().decode(r.salt), r.rounds))
        if (same) return Result.Match to before.copy(misses = 0, lastMissAt = 0)
        val next = before.copy(misses = before.misses + 1, lastMissAt = now, missUp = up, missBoot = boot)
        return Result.Miss(TRIES - next.misses) to next
    }
}

/** The family's code word on this phone. Call off the main thread: the hash is slow on purpose. */
object CodeWord {
    private val json = Json { ignoreUnknownKeys = true }
    private var store: PrivateRecords? = null
    private fun store(ctx: Context) = store ?: PrivateRecords(File(ctx.filesDir, "family_code_word.sealed")).also { store = it }

    @Synchronized fun read(ctx: Context): CodeWordRecord? = runCatching { store(ctx).read { t -> if (t.isBlank()) null else json.decodeFromString(CodeWordRecord.serializer(), t) } }
        .onFailure { CrashReporter.recordCaught("CodeWord.read", it) }.getOrNull()

    private fun write(ctx: Context, r: CodeWordRecord?): Boolean = runCatching { store(ctx).write(r?.let { json.encodeToString(CodeWordRecord.serializer(), it) }.orEmpty()) }
        .onFailure { CrashReporter.recordCaught("CodeWord.write", it) }.isSuccess

    @Synchronized fun set(ctx: Context, word: String, hint: String): Boolean { read(ctx); return write(ctx, CodeWordRules.make(word, hint, System.currentTimeMillis())) }
    @Synchronized fun remove(ctx: Context): Boolean { read(ctx); return write(ctx, null) }

    @Synchronized fun check(ctx: Context, said: String): CodeWordRules.Result? {
        val r = read(ctx) ?: return null
        val (result, next) = CodeWordRules.check(r, said, System.currentTimeMillis(), SystemClock.elapsedRealtime(),
            Settings.Global.getInt(ctx.contentResolver, Settings.Global.BOOT_COUNT, CodeWordRules.NO_BOOT))
        // A miss that could not be counted would allow endless guessing.
        if (next != r && !write(ctx, next)) return CodeWordRules.Result.Wait(CodeWordRules.WAIT_MS)
        return result
    }
}
