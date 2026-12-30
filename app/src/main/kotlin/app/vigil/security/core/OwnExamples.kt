package app.vigil.security.core

import app.vigil.security.ml.TextFeaturizer
import app.vigil.security.ml.TextNormalizer
import java.util.Locale
import kotlin.math.ln
import kotlin.math.sqrt

/**
 * Learning from the messages the person marked. A new message that says the same thing in other words gets the same
 * verdict. "Real" is given only when the message leads nowhere new: a copy of the bank's text with another link or number in
 * it is exactly what a scammer sends. Everything stays on this phone.
 */
object OwnExamples {
    private const val LIKE = LessonReplay.DEFAULT
    private const val CLEARER = 0.12
    private const val SHARED = 4
    private val LINK = Regex("""(?i)\b(?:https?://)?((?:[a-z0-9-]+\.)+[a-z]{2,24})(?=[/\s?#:.,)]|$)""")
    private val PHONE = Regex("""\+?\(?\d(?:[\s().-]{0,2}\d){6,}""")
    // Numbers and word order are deliberately lost by the similarity index. Restore them for actionable requests.
    private val request = Regex("""(?i)\b(?:pay|reply|scan|sign in|visit|click|log in|verify|give|send|wire|transfer|forward|share|read back|approve|authorize|confirm|enter|install|download|call|text me|dial|password|otp|pin|gift cards?|voucher|bank details|account number|payez|envoyez|cliquez|tuma|lipa|pague|envie|enviar|pagar|ادفع|ارسل)\b""")
    internal fun sensitiveRequest(text: String) = request.containsMatchIn(text)
    private fun targets(text: String) = LINK.findAll(text).map { match ->
        text.substring(match.range.first).takeWhile { !it.isWhitespace() }
    }.toSet()
    internal fun compatible(original: String, candidate: String): Boolean {
        val destinations = leads(candidate)
        if (!leads(original).containsAll(destinations)) return false
        if (!sensitiveRequest(candidate) && !PHONE.containsMatchIn(candidate) &&
            targets(original).containsAll(targets(candidate))) return true
        // Keep paths, account numbers, negations and recipient details intact.
        return original.trim() == candidate.trim()
    }
    private val COMMON = "a an the to of in on at for and or is are was be been your you we our i my me it this that with from by as if not no have has will can do please hi hello dear".split(' ').toSet()

    private fun words(text: String) = TextFeaturizer.tokens(TextNormalizer.normalize(text)).filter { t -> t.any(Char::isLetter) && t !in COMMON }.toSet()
    /** Where a message leads: its sites and phone numbers. */
    internal fun leads(text: String) = LINK.findAll(text).map { it.groupValues[1].lowercase(Locale.ROOT).removePrefix("www.") }.toSet() +
        PHONE.findAll(text).map { m -> m.value.filter(Char::isDigit).takeLast(10) }.toSet()

    /** Local corrections are ordered by the encrypted log, even after a clock change.
     * Keep the original log for undo. Imported samples never overwrite these lessons. */
    internal fun current(history:List<FeedbackEntry>):List<FeedbackEntry> =
        history.asReversed().distinctBy { Triple(it.channel,it.sender.trim().lowercase(Locale.ROOT),it.text.trim()) }.asReversed()

    /** 1 = like a marked scam, 0 = like a marked real message, null = like neither. */
    fun judge(all: List<FeedbackEntry>, text: String): Int? = Known(all).judge(text)

    /** The marked messages, read once: files can bring thousands, and every message that comes in is compared with all of them. */
    internal data class Match(val label:Int,val similarity:Double)
    class Known(all: List<FeedbackEntry>) {
        private val entries = all.filter { it.text.isNotBlank() }
        private val numbers = HashMap<String, Int>()
        /** The words of each message as numbers, and for each word the messages it is in. */
        private val holds: Array<IntArray>
        private val where: Array<IntArray>
        private val weights: DoubleArray
        private val sizes: DoubleArray
        init {
            holds = Array(entries.size) { i -> words(entries[i].text).map { numbers.getOrPut(it) { numbers.size } }.toIntArray() }
            val count = IntArray(numbers.size); holds.forEach { h -> h.forEach { count[it]++ } }
            weights = DoubleArray(numbers.size) { weight(count[it]).let { x -> x * x } }
            sizes = DoubleArray(entries.size) { i -> sqrt(holds[i].sumOf { weights[it] }) }
            where = Array(numbers.size) { IntArray(count[it]) }
            val at = IntArray(numbers.size); holds.forEachIndexed { i, h -> h.forEach { where[it][at[it]++] = i } }
        }
        private fun weight(seen: Int) = 1.0 + ln((entries.size + 1.0) / (seen + 1.0))

        fun judge(text: String): Int? = match(text)?.label

        internal fun match(text: String): Match? {
            if (entries.isEmpty()) return null
            val now = words(text)
            if (now.size < SHARED) return null
            val sum = DoubleArray(entries.size); val both = IntArray(entries.size); var mine = 0.0
            for (w in now) {
                val n = numbers[w]
                if (n == null) { mine += weight(0).let { it * it }; continue }
                mine += weights[n]
                for (i in where[n]) { sum[i] += weights[n]; both[i]++ }
            }
            mine = sqrt(mine)
            var scam = 0.0; var good = 0.0; var real = -1
            for (i in entries.indices) {
                if (both[i] < SHARED) continue
                val like = sum[i] / (mine * sizes[i])
                if (entries[i].label == 1) { if (like > scam) scam = like } else if (entries[i].label == 0 && like > good) { good = like; real = i }
            }
            return when {
                scam >= LIKE && scam >= good + CLEARER -> Match(1,scam)
                real >= 0 && good >= LIKE && good >= scam + CLEARER && compatible(entries[real].text,text) -> Match(0,good)
                else -> null
            }
        }
    }
}
