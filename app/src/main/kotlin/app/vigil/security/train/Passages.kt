package app.vigil.security.train

import java.text.Normalizer
import kotlin.math.ln

/** Cuts a document into passages small enough to hand to the AI on this phone, and finds the ones a question is about. */
internal object Passages {
    private const val SIZE = 700
    private const val QUOTE = 320
    private val SENTENCE = Regex("(?<=[.!?…])\\s+(?=[\\p{Lu}\\p{N}\"“¿¡(])")

    /** Each passage starts with the heading it stands under, so it can be understood alone. */
    fun cut(text: String): List<String> {
        val out = ArrayList<String>(); val now = StringBuilder(); var heading = ""
        fun end() { val t = now.toString().trim(); if (t.any(Char::isLetterOrDigit)) out += if (heading.isEmpty() || t.startsWith(heading)) t else "$heading\n$t"; now.setLength(0) }
        fun put(piece: String) { if (now.isNotEmpty() && now.length + piece.length > SIZE) end(); if (now.isNotEmpty()) now.append('\n'); now.append(piece) }
        for (block in text.split(Regex("\\n\\s*\\n"))) {
            val b = block.trim(); if (b.isEmpty()) continue
            if ('\n' !in b && titled(b)) { end(); heading = b.trimStart('#', ' ').take(120); continue }
            for (line in b.lines().map { it.trim() }.filter { it.isNotEmpty() }) {
                if (line.startsWith("#") && line.length <= 120) { end(); heading = line.trimStart('#', ' '); continue }
                if (line.length <= SIZE) { put(line); continue }
                for (s in SENTENCE.split(line)) s.chunked(SIZE).forEach(::put)
            }
        }
        end()
        // A file that is nothing but headings still has words in it.
        return out.ifEmpty { listOf(text.trim()).filter { t -> t.any(Char::isLetterOrDigit) }.flatMap { it.chunked(SIZE) } }
    }
    private fun titled(b: String) = b.startsWith("#") || (b.length <= 80 && b.any(Char::isLetter) && b.last() !in ".!?,;:…\"”)" && b.split(' ').size <= 10 && '|' !in b && ": " !in b)

    private val STOP = ("a about above after again all also am an and any are as ask at back be because been before being below between both but by can could did do does doing done down each else ever for from get give go got had has have " +
        "having he her here him his how i if im in into is it its just know let like list long many may me mean might more most much must my need no nor not now of off ok okay on one only or other our out over own please " +
        "said same say says she should show so some such tell than thank thanks that the their them then there these they thing things this those through to today told too under until up us use used using very want was way we were what whats when where which " +
        "while who whom whose why will with would yes yet you your vigil explain describe question answer according document documents file files pdf notes read learn learned taught uploaded gave " +
        "al algo con como cual cuando de del desde donde el ella en es esa ese eso esta este esto hay la las le lo los mas me mi mis muy no nos o para pero por porque que quien se segun ser si sin sobre son su sus te tiene todo tu un una uno y ya yo archivo documento dime").split(' ').toSet()
    private val WORD = Regex("[\\p{L}\\p{N}]+(?:['’][\\p{L}]+)?")

    /** One spelling for the forms of a word: "refunds", "refunded" and "refund". */
    private fun stem(w: String): String {
        var x = w.substringBefore('\'').substringBefore('’')
        if (x.length > 4) x = when {
            x.endsWith("ies") -> x.dropLast(3) + "y"
            x.endsWith("sses") || x.endsWith("ches") || x.endsWith("shes") || x.endsWith("xes") -> x.dropLast(2)
            x.endsWith("s") && !x.endsWith("ss") && !x.endsWith("us") && !x.endsWith("is") -> x.dropLast(1)
            else -> x
        }
        if (x.length > 5) x = when {
            x.endsWith("ing") && x.length > 6 -> x.dropLast(3)
            x.endsWith("ed") -> x.dropLast(2)
            else -> x
        }
        if (x.length > 4 && x.endsWith("e")) x = x.dropLast(1)
        return if (x.length > 4 && x[x.length - 1] == x[x.length - 2] && x.last() !in "sl") x.dropLast(1) else x
    }
    private fun bare(s: String) = Normalizer.normalize(s, Normalizer.Form.NFD).replace(Regex("\\p{Mn}+"), "").lowercase()
    fun terms(text: String): List<String> = WORD.findAll(bare(text)).map { it.value }.filter { it !in STOP && (it.length > 1 || it[0].isDigit()) }.map(::stem).toList()

    /** The few sentences of a passage that are nearest to the question, word for word. */
    fun quote(text: String, question: String, max: Int = QUOTE): String {
        val asked = terms(question).toSet()
        val pieces = text.lines().flatMap { SENTENCE.split(it) }.map { it.trim() }.filter { it.isNotEmpty() }
        if (pieces.isEmpty()) return ""
        val worth = pieces.map { p -> terms(p).toSet().count { it in asked } }
        var best = 0; var score = -1.0; var until = 0
        for (i in pieces.indices) {
            var n = 0; var sum = 0; var j = i
            while (j < pieces.size && (j == i || n + pieces[j].length < max)) {
                n += pieces[j].length + 1; sum += worth[j]
                val s = sum - (j - i) * 0.2
                if (s > score) { score = s; best = i; until = j }
                j++
            }
        }
        // What follows the nearest sentence often holds the rest of the answer: "After day 30 there is no refund."
        var size = (best..until).sumOf { pieces[it].length + 1 }
        while (until + 1 < pieces.size && size + pieces[until + 1].length < max) { until++; size += pieces[until].length + 1 }
        return pieces.subList(best, until + 1).joinToString(" ").let { if (it.length <= max) it else it.take(max).substringBeforeLast(' ') + " …" }
    }

    class Hit(val lesson: Long, val name: String, val text: String, val score: Double, /** How many of the question's words are in it. */ val matched: Int)
    /** [asked]: the telling words of the question. [sure]: the passages are about it, not only near it. */
    class Result(val hits: List<Hit>, val asked: Int, val sure: Boolean)

    class Part(val lesson: Long, val name: String, val text: String)

    class Index(private val parts: List<Part>) {
        val size get() = parts.size
        private val where = HashMap<String, IntList>()
        private val length = IntArray(parts.size)
        private val names: List<Set<String>>
        private val average: Double
        private class IntList { var at = IntArray(4); var n = 0; fun add(a: Int, b: Int) { if (n + 2 > at.size) at = at.copyOf(at.size * 2); at[n++] = a; at[n++] = b } }

        init {
            val byName = HashMap<String, Set<String>>()
            names = parts.map { p -> byName.getOrPut(p.name) { terms(p.name.substringBeforeLast('.').replace('_', ' ').replace('-', ' ')).toSet() } }
            parts.forEachIndexed { i, p ->
                val t = terms(p.text); length[i] = t.size
                t.groupingBy { it }.eachCount().forEach { (w, c) -> where.getOrPut(w) { IntList() }.add(i, c) }
            }
            average = length.average().takeIf { it > 0 } ?: 1.0
        }

        fun search(question: String, max: Int = 4): Result {
            val asked = terms(question).distinct().take(24)
            if (asked.isEmpty() || parts.isEmpty()) return Result(emptyList(), 0, false)
            val n = parts.size.toDouble()
            val score = HashMap<Int, Double>(); val found = HashMap<Int, MutableSet<String>>(); val worth = HashMap<String, Double>()
            for (w in asked) {
                val l = where[w]; val df = (l?.n ?: 0) / 2
                val idf = ln(1 + (n - df + 0.5) / (df + 0.5)); worth[w] = idf
                if (l == null) continue
                for (k in 0 until l.n step 2) {
                    val i = l.at[k]; val tf = l.at[k + 1]
                    score.merge(i, idf * tf * 2.2 / (tf + 1.2 * (0.25 + 0.75 * length[i] / average)), Double::plus)
                    found.getOrPut(i) { HashSet() } += w
                }
            }
            // The name of a file counts for all that is in it: "the deposit in my lease" is about lease.pdf.
            val best = score.entries.map { (i, s) -> val named = asked.filter { it in names[i] }; Triple(i, s + named.size * 1.5, found.getValue(i) + named) }.sortedWith(compareByDescending<Triple<Int, Double, Set<String>>> { it.second }.thenBy { it.first })
            if (best.isEmpty()) return Result(emptyList(), asked.size, false)
            val top = best[0]
            // "After 20 days": a number that is not in the file does not make it another subject.
            val telling = asked.filter { w -> w in top.third || w.any(Char::isLetter) }
            val part = top.third.size / telling.size.toDouble(); val weight = top.third.sumOf { worth.getValue(it) } / telling.sumOf { worth.getValue(it) }
            // In a long book every common word is somewhere. Being about the question takes a rare word, a name, or the file's own name.
            val names1 = WORD.findAll(question.trim().substringAfter(' ')).map { it.value }.filter { it[0].isUpperCase() && it.length > 1 }.flatMap { terms(it) }.toSet()
            val special = parts.size < 50 || top.third.any { w -> w in names1 || w in names[top.first] || (where[w]?.n ?: 0) / 2 <= parts.size * 0.02 }
            val sure = if (asked.size == 1) asked[0] in names[top.first] || parts[top.first].text.lineSequence().first().let { asked[0] in terms(it) } || (where[asked[0]]?.let { l -> (0 until l.n step 2).any { l.at[it] == top.first && l.at[it + 1] >= 3 } } == true)
                else top.third.size >= 2 && part >= 0.6 && special && (parts.size < 50 || weight >= 0.55)
            return Result(best.filter { it.second >= top.second * 0.35 && (parts[it.first].lesson == parts[top.first].lesson || it.third.size >= top.third.size) }.take(max).map { (i, s, w) -> Hit(parts[i].lesson, parts[i].name, parts[i].text, s, w.size) }, asked.size, sure)
        }
    }
}
