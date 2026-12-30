package app.vigil.security.ai

import android.content.Context
import app.vigil.security.core.CrashReporter
import app.vigil.security.core.PrivateRecords
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.serialization.builtins.ListSerializer
import kotlinx.serialization.json.Json
import java.io.File

/**
 * The person's own words from conversations, sealed on this phone (Keystore AES-GCM) and nowhere else. Switched off, it
 * records nothing and recalls nothing; what is already there stays until it is deleted.
 */
object ConversationMemory {
    private val json = Json { ignoreUnknownKeys = true }
    private val list = ListSerializer(Remembered.serializer())
    private var records: PrivateRecords? = null
    private var entries: List<Remembered>? = null
    /** After a secret was mentioned, the next thing said may be the secret itself. */
    private var guardNext = false
    private var lastAdded: Long? = null
    val changes = MutableStateFlow(0)

    private fun prefs(ctx: Context) = ctx.getSharedPreferences("vigil_voice", Context.MODE_PRIVATE)
    fun enabled(ctx: Context) = prefs(ctx).getBoolean("memory", true)
    fun setEnabled(ctx: Context, on: Boolean) { prefs(ctx).edit().putBoolean("memory", on).apply(); changes.value++ }

    /** A file that cannot be opened is left as it is and read again next time. */
    @Synchronized fun all(ctx: Context): List<Remembered> {
        entries?.let { return it }
        val r = records ?: PrivateRecords(File(ctx.filesDir, "conversation_memory.sealed")).also { records = it }
        return runCatching { r.read { json.decodeFromString(list, it) } ?: emptyList() }
            .onSuccess { entries = it }
            .onFailure { CrashReporter.recordCaught("ConversationMemory.read", it) }
            .getOrDefault(emptyList())
    }

    @Synchronized private fun save(ctx: Context, next: List<Remembered>): Boolean {
        all(ctx)
        if (entries == null) return false
        return runCatching { records!!.write(json.encodeToString(list, next)) }
            .onSuccess { entries = next; changes.value++ }
            .onFailure { CrashReporter.recordCaught("ConversationMemory.write", it) }
            .isSuccess
    }

    /** True when the words were kept. */
    @Synchronized fun add(ctx: Context, said: String): Boolean {
        if (!enabled(ctx)) return false
        val secret = MemoryRules.sensitive(said) || app.vigil.security.agent.Facts.secret(said)
        val skip = secret || guardNext
        guardNext = secret
        lastAdded = null
        if (skip) return false
        val before = all(ctx)
        val after = MemoryRules.add(before, said, System.currentTimeMillis())
        if (after === before || !save(ctx, after)) return false
        lastAdded = after.lastOrNull()?.id
        return true
    }

    /** Keeps an answer the person taught. False when it may not be kept or could not be saved. */
    @Synchronized fun teach(ctx: Context, ask: String, answer: String): Boolean {
        if (!enabled(ctx) || app.vigil.security.agent.Facts.secret("$ask $answer")) return false
        val before = all(ctx)
        val after = MemoryRules.teach(before, ask, answer, System.currentTimeMillis())
        if (after === before || !save(ctx, after)) return false
        lastAdded = after.lastOrNull()?.id
        return true
    }

    /** "Forget that": the last thing kept. Returns it, or null when there is nothing. */
    @Synchronized fun forgetLast(ctx: Context): Remembered? {
        val all = all(ctx)
        val last = all.firstOrNull { it.id == lastAdded } ?: all.lastOrNull() ?: return null
        lastAdded = null
        return last.takeIf { delete(ctx, listOf(it)) }
    }

    @Synchronized fun delete(ctx: Context, gone: List<Remembered>): Boolean {
        val ids = gone.map { it.id }.toSet()
        return save(ctx, all(ctx).filterNot { it.id in ids })
    }

    @Synchronized fun clear(ctx: Context): Boolean {
        guardNext = false; lastAdded = null
        return save(ctx, emptyList())
    }
}
