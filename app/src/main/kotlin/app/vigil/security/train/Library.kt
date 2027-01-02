package app.vigil.security.train

import android.content.Context
import app.vigil.security.ai.Remembered
import app.vigil.security.core.CrashReporter
import app.vigil.security.core.FeedbackEntry
import app.vigil.security.core.KeystoreCrypto
import app.vigil.security.core.PrivateRecords
import app.vigil.security.gateway.InjectionScreen
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.serialization.Serializable
import kotlinx.serialization.builtins.ListSerializer
import kotlinx.serialization.json.Json
import java.io.File

/** One file Vigil learned from. */
@Serializable
data class LessonInfo(val id: Long, val name: String, val parts: Int = 0, val scams: Int = 0, val reals: Int = 0, val replies: Int = 0, val chars: Int = 0, /** What was not taken, and why. */ val note: String = "",
    /** 0: the person chose this file. Otherwise the number Vigil's makers sent it under ([OwnerFiles]). */ val from: Long = 0)

@Serializable
internal data class Lesson(val parts: List<String> = emptyList(), val examples: List<Example> = emptyList(), val replies: List<Reply> = emptyList())

/**
 * What Vigil learned from the person's files: the words, never the file itself. Each lesson is sealed on this phone (Keystore
 * AES-GCM) under its own key, which is destroyed when it is forgotten. Nothing here is sent anywhere.
 */
internal object Library {
    const val MAX_CHARS = 6_000_000
    const val MAX_LESSONS = 100
    private const val MAX_ALL_EXAMPLES = 10_000
    /** Files that were sent have a shelf of their own, so they never take room from the person's. */
    const val MAX_SENT = 30
    private const val MAX_SENT_CHARS = 3_000_000
    private const val MAX_SENT_EXAMPLES = 5_000
    /** No room, which can pass. */
    class Full(message: String) : Unreadable(message)
    private val json = Json { ignoreUnknownKeys = true }
    private val list = ListSerializer(LessonInfo.serializer())

    private val _lessons = MutableStateFlow<List<LessonInfo>>(emptyList())
    val lessons: StateFlow<List<LessonInfo>> = _lessons
    private var records: PrivateRecords? = null
    private var infos: List<LessonInfo>? = null
    @Volatile private var index: Passages.Index? = null
    @Volatile private var version = 0
    private val building = Any()
    private var examples: List<FeedbackEntry>? = null
    @Volatile private var replies: List<Remembered>? = null

    /** Whether files that were sent count: they come with a paid plan. */
    @Volatile private var paid = false
    @Synchronized fun follow(on: Boolean) { if (paid != on) { paid = on; changed() } }
    fun counts(l: LessonInfo) = l.from == 0L || paid
    private fun used(ctx: Context) = all(ctx).filter(::counts)

    private fun dir(ctx: Context) = File(ctx.noBackupFilesDir, "lessons").apply { mkdirs() }
    private fun file(ctx: Context, id: Long) = File(dir(ctx), "lesson_$id.sealed")

    @Synchronized fun all(ctx: Context): List<LessonInfo> {
        infos?.let { return it }
        val r = records ?: PrivateRecords(File(dir(ctx), "lessons.sealed")).also { records = it }
        return runCatching { r.read { json.decodeFromString(list, it) } ?: emptyList() }
            .onSuccess { infos = it; _lessons.value = it }
            .onFailure { CrashReporter.recordCaught("Library.read", it) }.getOrDefault(emptyList())
    }

    private fun lesson(ctx: Context, id: Long): Lesson = runCatching { PrivateRecords(file(ctx, id)).read { json.decodeFromString(Lesson.serializer(), it) } }
        .onFailure { CrashReporter.recordCaught("Library.lesson", it) }.getOrNull() ?: Lesson()

    /** How a file is to be used, when the file does not say so itself. */
    enum class As { KNOW, SCAMS, REAL }

    /** Learns it. Throws [Unreadable] with words for the screen when it cannot. */
    fun add(ctx: Context, f: Found, how: As, from: Long = 0): LessonInfo {
        // Cutting and looking through a long document takes seconds. A text message that comes in meanwhile must not wait for it.
        val examples = f.examples.ifEmpty { if (how == As.KNOW) emptyList() else f.messages.map { Example(how == As.SCAMS, it) } }
        val asKnowledge = f.examples.isEmpty() && how == As.KNOW
        val all = if (asKnowledge) Passages.cut(f.text) else emptyList()
        // Text that gives orders to an AI has no place in what Vigil knows. An ordinary document has none.
        val parts = all.filterNot { InjectionScreen.hit(it) }
        if (parts.isEmpty() && examples.isEmpty()) throw Unreadable("I found nothing in this file that I can learn from.")
        return keep(ctx, f, parts, all.size - parts.size, examples, asKnowledge, from)
    }

    @Synchronized private fun keep(ctx: Context, f: Found, parts: List<String>, left: Int, examples: List<Example>, asKnowledge: Boolean, from: Long): LessonInfo {
        val before = all(ctx)
        check(infos != null) { "The library could not be opened" }
        // The same file chosen again takes the place of the first. Another file with the same name does not.
        val shelf = before.filter { (it.from == 0L) == (from == 0L) }
        val named = shelf.filter { it.name == f.name }
        val same = named.filter { l -> l.from == from && lesson(ctx, l.id).let { it.parts == parts && it.examples == examples } }
        val rest = shelf - same.toSet()
        if (from != 0L && (rest.size >= MAX_SENT || rest.sumOf { it.chars } + parts.sumOf { it.length } > MAX_SENT_CHARS || rest.sumOf { it.scams + it.reals } + examples.size > MAX_SENT_EXAMPLES)) throw Full("There is no more room for files from ShieldLark.")
        if (rest.size >= MAX_LESSONS) throw Full("I have learned from $MAX_LESSONS files, which is as many as I can hold. Forget one first.")
        if (rest.sumOf { it.chars } + parts.sumOf { it.length } > MAX_CHARS) throw Full("There is no more room for documents. Forget one first.")
        if (rest.sumOf { it.scams + it.reals } + examples.size > MAX_ALL_EXAMPLES) throw Full("There is no more room for examples. Forget a file of examples first.")
        val id = maxOf(System.currentTimeMillis(), (before.maxOfOrNull { it.id } ?: 0) + 1)
        val info = LessonInfo(id, f.name, parts.size, examples.count { it.scam }, examples.count { !it.scam }, if (asKnowledge) f.replies.size else 0, parts.sumOf { it.length },
            listOfNotNull(f.partial.ifEmpty { null }, if (left > 0) "Parts left out because they give orders to an AI: $left" else null, if (f.unmarked > 0) "Rows without a clear mark, left out: ${f.unmarked}" else null,
                if (from == 0L && named.size > same.size) "I also know an older file with this name. Forget it below if this one replaces it." else null).joinToString(" "), from)
        PrivateRecords(file(ctx, id)).run { read { it }; write(json.encodeToString(Lesson.serializer(), Lesson(parts, examples, if (asKnowledge) f.replies else emptyList()))) }
        // The new one is safe on the phone before an older copy of the same file goes.
        save(before - same.toSet() + info)
        same.forEach { destroy(ctx, it.id) }
        return info
    }

    private fun save(next: List<LessonInfo>) {
        records!!.write(json.encodeToString(list, next))
        infos = next; changed(); _lessons.value = next
    }
    private fun changed() { version++; index = null; examples = null; replies = null }
    private fun destroy(ctx: Context, id: Long) { file(ctx, id).let { f -> f.delete(); KeystoreCrypto.delete("vigil_records_" + f.name) } }

    @Synchronized fun forget(ctx: Context, gone: List<LessonInfo>) {
        if (gone.isEmpty()) return
        val ids = gone.map { it.id }.toSet(); val now = all(ctx)
        if (infos == null) return
        save(now.filterNot { it.id in ids }); ids.forEach { destroy(ctx, it) }
    }

    /** Blocking: opens the sealed files the first time. */
    fun search(ctx: Context, question: String): Passages.Result = (index ?: synchronized(building) {
        index ?: run {
            val at = version
            Passages.Index(used(ctx).filter { it.parts > 0 }.flatMap { l -> lesson(ctx, l.id).parts.map { Passages.Part(l.id, l.name, it) } }).also { if (at == version) index = it }
        }
    }).search(question)

    /** Messages from files, in the form of the ones the person marked by hand. The same list until something changes. */
    @Synchronized fun examples(ctx: Context): List<FeedbackEntry> = examples ?: used(ctx).filter { it.scams + it.reals > 0 }
        .flatMap { l -> lesson(ctx, l.id).examples.map { FeedbackEntry(l.id, if (it.scam) 1 else 0, "FILE", "", it.text, 0f) } }.also { examples = it }

    /** Fixed answers from files, as far as they have been opened: never waits, so the screen can ask. */
    fun replies(ctx: Context): List<Remembered> = replies ?: emptyList()

    /** Opens what the assistant needs, ahead of the first question. */
    fun warm(ctx: Context) {
        val at = version; val l = used(ctx)
        if (replies == null) {
            val r = l.filter { it.replies > 0 }.flatMap { i -> lesson(ctx, i.id).replies.map { Remembered(i.id, it.answer, i.id, it.ask) } }
            if (at == version) replies = r
        }
        if (l.any { it.parts > 0 }) search(ctx, "-")
    }
}
