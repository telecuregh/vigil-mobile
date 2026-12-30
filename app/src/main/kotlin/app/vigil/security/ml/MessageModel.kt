package app.vigil.security.ml

import ai.onnxruntime.OnnxTensor
import ai.onnxruntime.OrtEnvironment
import ai.onnxruntime.OrtSession
import android.content.Context
import java.nio.LongBuffer
import java.text.Normalizer
import java.util.Locale
import kotlin.math.exp

/**
 * Vigil's own reading of a message: a small language model trained on real scam texts, phishing emails and scam calls, and on
 * real mail, texts and calls that are fine (see ml/message/README.md for the sources and the measured results).
 * It runs on the phone. It reads the words only: links, numbers and addresses are replaced by a placeholder, so who sent the
 * message and where a link goes are judged separately, by checks that look those up.
 */
object MessageModel {
    /** How sure the model must be. Set on mail and texts kept apart from both training and the final test (ml/message). */
    const val SCAM = 0.80f
    const val DOUBT = 0.60f
    private const val MAX_TOKENS = 224
    private const val CAP = 6000
    /**
     * The model holds about 160 words, and a friendly page around a request drowns the request well before that. So a text longer than
     * [ALONE] pieces is also read in overlapping stretches of [STRETCH], with extra room for longer emails.
     */
    internal const val MAX_WINDOWS = 14
    private const val MAIL_WINDOWS = 192
    private const val ALONE = 110
    private const val STRETCH = 90
    private const val STEP = 45
    internal const val MODEL = "models/message.onnx"
    internal const val WORDS = "models/message_words.txt"

    /** One model with its word list, ready to read. The live one is used under this object's lock; a trial has its own. */
    internal class Reader(model: ByteArray, vocabulary: List<String>) : AutoCloseable {
        val words: Map<String, Int> = HashMap<String, Int>(vocabulary.size * 2).also { m -> vocabulary.forEachIndexed { i, w -> m[w] = i } }
        private val session: OrtSession = OrtSession.SessionOptions().use { o ->
            o.setIntraOpNumThreads(2)
            o.setInterOpNumThreads(1)
            OrtEnvironment.getEnvironment().createSession(model, o)
        }
        init {
            try { check(passes()) { "Message model failed its local checks" } }
            catch (e: Throwable) { runCatching { session.close() }; throw e }
        }

        /** Use uncached predictions. A live session alone cannot show that its vocabulary matches. */
        fun passes(): Boolean {
            val routine = run(clean("Hey are we still on for lunch tomorrow at 1? Call me at (202) 555-0101"))
            val warning = run(clean("Your account is locked, click the link now to restore it."))
            return routine in 0f..0.4f && warning in SCAM..1f
        }

        /** The same answer as [score], without its memory of recent messages. Null when the text is not read. */
        fun read(text: String): Float? = clean(text).let { if (english(it)) run(it) else null }

        fun run(clean: String): Float {
            val ids = tokens(clean, words)
            val env = OrtEnvironment.getEnvironment()
            val shape = longArrayOf(1, ids.size.toLong())
            OnnxTensor.createTensor(env, LongBuffer.wrap(ids), shape).use { a ->
                OnnxTensor.createTensor(env, LongBuffer.wrap(LongArray(ids.size) { 1L }), shape).use { b ->
                    session.run(mapOf("input_ids" to a, "attention_mask" to b)).use { r ->
                        val z = (r[0].value as Array<*>).single() as FloatArray
                        return (1.0 / (1.0 + exp((z[0] - z[1]).toDouble()))).toFloat()
                    }
                }
            }
        }

        override fun close() = session.close()
    }

    @Volatile private var live: Reader? = null
    @Volatile private var tried = false
    /** The version of the model in use: the one inside the app, or a newer one that came from Vigil's server. */
    @Volatile var version = ModelRules.BUNDLED_VERSION
        private set
    /** Held while a model is read from storage. Always taken before this object's own lock, never while holding it. */
    private val loading = Any()
    private val recent = object : LinkedHashMap<String, Float>(32, 0.75f, true) {
        override fun removeEldestEntry(eldest: Map.Entry<String, Float>?) = size > 200
    }

    /**
     * [score]: the worst stretch of the text. [passage]: the words of that stretch, null when the text was short enough to be read
     * at once. [whole]: false when the text was so long that some of it was left out.
     */
    class Reading(val score: Float, val passage: String? = null, val whole: Boolean = true)
    private val long = object : LinkedHashMap<String, Reading>(8, 0.75f, true) {
        override fun removeEldestEntry(eldest: Map.Entry<String, Reading>?) = size > 12
    }

    /** 0 = reads like an ordinary message, 1 = reads like a scam. Null when it can't say: too short, not English, or no model. */
    fun score(ctx: Context?, text: String): Float? = read(ctx, text)?.score

    /** The whole text: a friendly page in front of a request must not hide the request, so the worst stretch counts. */
    fun read(ctx: Context?, text: String): Reading? {
        if (text.length < SHORT) return one(ctx, text)?.let { Reading(it) }   // cannot be longer than the model holds
        ready(ctx)
        synchronized(this) { long[text] }?.let { return it }
        val words = live?.words ?: return null
        val parts = windows(text) { tokens(clean(it), words, Int.MAX_VALUE).size - 2 }
        val all = one(ctx, text)   // the beginning, as much as the model holds
        if (parts.size == 1) return all?.let { Reading(it) }
        val mail = text.startsWith("Subject: ")
        // Repeated banners and footers cost one inference, leaving room for distinct passages.
        val candidates = if (mail) parts.distinct() else parts
        val keep = pick(candidates, if (mail) MAIL_WINDOWS else MAX_WINDOWS) { ScamJudge.weight(it) }
        // An email is judged with its subject line in front, the way the model learned it.
        val top = text.lineSequence().first().takeIf { it.startsWith("Subject: ") && it.length <= 200 }
        var complete = keep.size == candidates.size
        val worst = keep.mapNotNull { p ->
            val score = one(ctx, if (top == null || p.startsWith(top)) p else "$top\n$p")
            if (mail && score == null && p.count(Char::isLetter) >= 40) complete = false
            score?.let { p to it }
        }.maxByOrNull { it.second }
        val r = when {
            worst == null -> Reading(all ?: return null, null, complete)
            all != null && all >= worst.second -> Reading(all, null, complete)
            else -> Reading(worst.second, worst.first, complete)
        }
        synchronized(this) { long[text] = r }
        return r
    }
    private const val SHORT = 100

    /** [text] cut at sentence ends into stretches of about [STRETCH] pieces. Each starts about half a stretch after the one before. */
    internal fun windows(text: String, count: (String) -> Int): List<String> {
        val cuts = ArrayList<IntRange>()
        var from = 0
        fun add(a: Int, b: Int) {
            var i = a
            while (i < b) {
                var e = minOf(b, i + 240)
                if (e < b) text.lastIndexOf(' ', e).let { if (it > i + 100) e = it + 1 }
                cuts += i until e; i = e
            }
        }
        for (m in ENDS.findAll(text)) { add(from, m.range.last + 1); from = m.range.last + 1 }
        add(from, text.length)
        val size = cuts.map { count(text.substring(it.first, it.last + 1)).coerceAtLeast(0) }
        if (size.sum() <= ALONE) return listOf(text)
        val out = ArrayList<String>()
        var a = 0
        while (true) {
            var b = a; var n = 0
            while (b < cuts.size && (b == a || n + size[b] <= STRETCH)) n += size[b++]
            out += text.substring(cuts[a].first, cuts[b - 1].last + 1)
            if (b >= cuts.size) return out
            var gone = 0
            do gone += size[a++] while (a < b && gone < STEP && a < cuts.size - 1)
        }
    }
    private val ENDS = Regex("[.!?]+\\s+|\\n+\\s*")

    /** At most [max] of [parts], in their order: the first, the last, and those that ask for the most. */
    internal fun pick(parts: List<String>, max: Int, weight: (String) -> Int): List<String> {
        if (parts.size <= max) return parts
        val best = parts.indices.drop(1).dropLast(1).sortedByDescending { weight(parts[it]) }.take(max - 2).toSet() + 0 + parts.lastIndex
        return parts.filterIndexed { i, _ -> i in best }
    }

    private fun ready(ctx: Context?) {
        if (ctx != null && live == null && !tried) {
            val failed = synchronized(loading) { if (live == null && !tried) runCatching { reload(ctx) }.exceptionOrNull() else null }
            if (failed != null) {
                app.vigil.security.guardian.Guardian.checkRecovery(ctx)
                app.vigil.security.core.CrashReporter.recordCaught("MessageModel.load", failed)
            }
        }
    }

    private fun one(ctx: Context?, text: String): Float? {
        val t = clean(text)
        if (!english(t)) return null
        ready(ctx)
        synchronized(this) {
            recent[t]?.let { return it }
            val p = runCatching { (live ?: return null).run(t) }.onFailure { app.vigil.security.core.CrashReporter.recordCaught("MessageModel.run", it) }.getOrNull() ?: return null
            if (p !in 0f..1f) return null
            recent[t] = p
            return p
        }
    }

    /** Null means this process has not yet needed the model. */
    @Synchronized internal fun healthy(): Boolean? {
        val r = live ?: return if (tried) false else null
        return runCatching { r.passes() }.getOrDefault(false)
    }

    /** The newer model that this phone fetched and tested, or the one inside the app. The one in use keeps answering meanwhile. */
    internal fun reload(ctx: Context) = synchronized(loading) {
        try {
            val list = ctx.assets.open(WORDS).use { it.readBytes() }
            val vocabulary = list.inputStream().bufferedReader().use { it.readLines() }
            val store = runCatching { ModelUpdate.store(ctx) }.getOrNull()
            val stored = store?.take(ModelRules.wordsHash(list))
            if (stored != null) try {
                use(Reader(stored.bytes, vocabulary), stored.version)
                store.loaded()
                return@synchronized
            } catch (e: Throwable) {
                store.failed()
                app.vigil.security.core.CrashReporter.recordCaught("MessageModel.stored", e)
            }
            use(Reader(ctx.assets.open(MODEL).use { it.readBytes() }, vocabulary), ModelRules.BUNDLED_VERSION)
        } finally { tried = true }
    }

    /** After an update or a withdrawal. A process that has not needed the model yet picks the right one when it does. */
    internal fun refresh(ctx: Context) = synchronized(loading) { if (tried || live != null) reload(ctx) }

    /** Replace both parts together, only after the new session has passed its own checks. */
    internal fun load(model: ByteArray, vocabulary: List<String>) = synchronized(loading) { use(Reader(model, vocabulary), ModelRules.BUNDLED_VERSION) }

    @Synchronized private fun use(next: Reader, number: Int) {
        val old = live
        live = next
        version = number
        recent.clear(); long.clear()
        runCatching { old?.close() }
    }

    // ---- MIRROR of ml/message/norm.py: change both or neither ----
    private val MAIL = Regex("""<email_address>|[\w.+-]+@[\w-]+(?:\.[\w-]+)+""", RegexOption.IGNORE_CASE)
    private val URL = Regex("""(?:https?://|www\.)\S+|<url>|\b(?:[a-z0-9-]+\.)+(?:com|net|org|xyz|top|ru|cn|info|link|click|site|online|shop|app|io|co|me|ly|vip|work|live|icu|cc|gov|edu|uk|us|ca|de|in|biz|store|club)\b(?:/\S*)?""", RegexOption.IGNORE_CASE)
    private val PHONE = Regex("""<phone_number>|\+?\(?\d[\d().\- ]{7,}\d""", RegexOption.IGNORE_CASE)
    private val NUM = Regex("""<number>|\d{5,}""", RegexOption.IGNORE_CASE)
    private val TAG = Regex("""<[a-z_]{3,20}>""", RegexOption.IGNORE_CASE)
    private val RULE = Regex("""[-_=*#~.]{4,}""")
    private val SPACE = Regex("""[\s\p{Z}]+""")
    private const val KEEP = "¡|ß€£"

    internal fun clean(text: String): String {
        val sb = StringBuilder()
        for (c in Normalizer.normalize(text.take(CAP * 2), Normalizer.Form.NFKC)) {
            if (Character.getType(c) == Character.FORMAT.toInt()) continue
            val m = if (c in KEEP) null else TextNormalizer.CONFUSABLES[c]
            if (m != null) sb.append(m) else sb.append(c)
        }
        var t = MAIL.replace(sb, " mailaddress ")
        t = URL.replace(t, " weblink "); t = PHONE.replace(t, " phonenumber "); t = NUM.replace(t, " longnumber "); t = TAG.replace(t, " name ")
        return SPACE.replace(RULE.replace(t, " "), " ").trim().lowercase(Locale.ROOT).take(CAP)
    }

    /** The model learned from English. Other languages stay with the rules and the older model, which know them. */
    internal fun english(t: String): Boolean {
        val w = WORD.findAll(t.take(1500)).map { it.value }.toList()
        if (w.size < 4) return false
        val letters = t.take(1500).filter { it.isLetter() }
        if (letters.isEmpty() || letters.count { it in 'a'..'z' } < letters.length * 0.95) return false
        fun some(l: List<String>) = l.count { it in COMMON }.let { c -> c >= 2 && c * 100 >= l.size * 12 || l.size < 14 && c >= 1 }
        // Junk words are often added at the end to blur a scam, so any stretch of plain English is enough.
        return some(w) || w.size > 40 && w.windowed(40, 20).any { some(it) }
    }
    private val WORD = Regex("[\\p{L}']+")
    private val COMMON = ("the to you your is and of for on this we i it with have be are at from our or if will not can has my please was by that " +
        "all been any now here get up new just click call text reply hi hello dear pay sign account free out so but what when yes how his her they he she us them").split(" ").toSet()

    /** The word pieces the model was trained on. [CLS]=101, [SEP]=102, [UNK]=100. */
    @Synchronized internal fun tokens(clean: String): LongArray = live?.let { tokens(clean, it.words) } ?: LongArray(0)
    private fun tokens(clean: String, v: Map<String,Int>, max: Int = MAX_TOKENS): LongArray {
        val out = ArrayList<Long>(MAX_TOKENS); out += 101L
        val plain = Normalizer.normalize(clean, Normalizer.Form.NFD).filter { Character.getType(it) != Character.NON_SPACING_MARK.toInt() }
        val word = StringBuilder()
        fun flush() {
            if (word.isEmpty()) return
            val w = word.toString(); word.setLength(0)
            if (w.length > 100) { out += 100L; return }
            val pieces = ArrayList<Long>(); var at = 0
            while (at < w.length) {
                var end = w.length; var id: Int? = null
                while (end > at) { id = v[if (at == 0) w.substring(0, end) else "##" + w.substring(at, end)]; if (id != null) break; end-- }
                if (id == null) { out += 100L; return }
                pieces += id.toLong(); at = end
            }
            out += pieces
        }
        for (c in plain) {
            if (out.size >= max) break
            when {
                c.isWhitespace() -> flush()
                mark(c) || c.code in 0x3400..0x9FFF -> { flush(); word.append(c); flush() }
                c.code == 0 || c.code == 0xFFFD || Character.isISOControl(c) -> Unit
                else -> word.append(c)
            }
        }
        flush()
        return LongArray(minOf(out.size, max - 1) + 1) { if (it < minOf(out.size, max - 1)) out[it] else 102L }
    }

    private fun mark(c: Char) = c.code in 33..47 || c.code in 58..64 || c.code in 91..96 || c.code in 123..126 ||
        Character.getType(c).let { it in 20..24 || it == 29 || it == 30 }
}
