package app.vigil.security.email.memory

import java.text.Normalizer
import java.util.Locale
import java.util.PriorityQueue
import kotlin.math.ln

/** Finds the emails that fit a question. Words are weighed by how rare they are; subject and sender count more. Pure Kotlin, unit-tested. */
class MailSearch(question: String) {
    private val terms: List<Set<String>>
    init {
        val words = words(question).filter { it !in STOP && (it.length > 1 || it[0].isDigit()) }.distinct()
        terms = words.map { w -> setOf(stem(w)) + SAME.filter { w in it || stem(w) in it }.flatten().map(::stem) }
    }
    val empty get() = terms.isEmpty()

    private val seen = IntArray(terms.size)
    private var total = 0
    private class Hit(val m: MailItem, val weights: FloatArray)
    private val best = PriorityQueue<Pair<Float, Hit>>(compareBy { it.first })
    private val asked = question.lowercase(Locale.ROOT)

    /** Every word asked for, or one that means the same, is in the email. */
    fun all(m: MailItem): Boolean { val have = stems(m.subject + " " + m.from + " " + m.address.replace('@', ' ').replace('.', ' ') + " " + m.body); return terms.all { t -> t.any { it in have } } }

    /** Call with every email once, in any order. */
    fun offer(m: MailItem) {
        total++
        if (terms.isEmpty()) return
        val subject = stems(m.subject); val from = stems(m.from + " " + m.address.replace('@', ' ').replace('.', ' ')); val body = stems(m.body)
        val w = FloatArray(terms.size)
        for ((i, alternatives) in terms.withIndex()) {
            var v = 0f
            for (a in alternatives) {
                // A word from the question itself counts full, a word that means the same a little less.
                val part = if (a == alternatives.first()) 1f else 0.6f
                if (a in subject) v = maxOf(v, 3f * part)
                if (a in from) v = maxOf(v, 3.5f * part)
                if (a in body) v = maxOf(v, 1f * part)
            }
            if (v > 0) { w[i] = v; seen[i]++ }
        }
        val rough = w.sum()
        if (rough == 0f) return
        best.add(rough + (if (w.count { it > 0 } == terms.size) 4f else 0f) to Hit(m, w))
        if (best.size > POOL) best.poll()
    }

    data class Scored(val mail: MailItem, val score: Double, val share: Double)

    /** Best first. [Scored.share]: how much of the question, by weight, the email has words for. */
    fun top(n: Int, now: Long): List<Scored> {
        if (total == 0) return emptyList()
        val idf = DoubleArray(terms.size) { ln(1.0 + total / (1.0 + seen[it])) }
        val all = idf.sum().coerceAtLeast(1e-9)
        return best.map { (_, h) ->
            val found = h.weights.indices.sumOf { if (h.weights[it] > 0) idf[it] else 0.0 }
            var s = h.weights.indices.sumOf { h.weights[it] * idf[it] } * (0.4 + 0.6 * found / all)
            val days = ((now - h.m.at) / 86_400_000.0).coerceAtLeast(0.0)
            s *= 0.55 + 0.45 / (1 + days / 60)                    // newer mail is meant more often than not
            if (h.m.bulk && !asked.contains("newsletter")) s *= 0.75
            Scored(h.m, s, found / all)
        }.sortedByDescending { it.score }.distinctBy { it.mail.subject + it.mail.address + it.mail.body.take(200) }.take(n)
    }

    companion object {
        private const val POOL = 200
        fun words(s: String): List<String> = Normalizer.normalize(s.lowercase(Locale.ROOT), Normalizer.Form.NFD).replace(Regex("\\p{M}+"), "").split(Regex("[^\\p{L}\\p{N}]+")).filter { it.isNotEmpty() }
        fun stem(w: String): String = when {
            w.length > 5 && w.endsWith("ies") -> w.dropLast(3) + "y"
            w.length > 5 && w.endsWith("ing") -> w.dropLast(3)
            w.length > 4 && w.endsWith("ed") -> w.dropLast(2)
            w.length > 4 && w.endsWith("es") -> w.dropLast(2)
            w.length > 3 && w.endsWith("s") && !w.endsWith("ss") -> w.dropLast(1)
            else -> w
        }.removeSuffix("e")
        private fun stems(s: String) = words(s).mapTo(HashSet(), ::stem)

        val STOP = ("a an the my your our his her their i me we you he she it they is are was were be been do does did has have had of in on at to from for with about by and or not no so that this these those " +
            "what when where who whom whose which why how much many long any all some email emails mail mails inbox inboxes mailbox mailboxes account message messages find search look show tell give get check read list " +
            "please can could would will say said says get got send sent anything something there if as am im ive latest last recent new unread today yesterday week month " +
            "el la los las un una mi mis de del en para por con que cuando donde quien cual cuanto correo correos busca dime hay tengo").split(' ').toSet()
        /** Words that mean the same thing in someone's mail. */
        val SAME: List<Set<String>> = listOf(
            setOf("flight", "flights", "airline", "itinerary", "boarding", "departure", "depart", "vuelo"),
            setOf("hotel", "reservation", "booking", "stay", "checkin", "reserva"),
            setOf("package", "parcel", "delivery", "shipped", "shipment", "arriving", "tracking", "paquete", "entrega"),
            setOf("order", "ordered", "purchase", "pedido"),
            setOf("bill", "invoice", "statement", "due", "factura"),
            setOf("receipt", "paid", "payment", "charged", "charge", "cost", "spent", "recibo", "pago"),
            setOf("appointment", "scheduled", "visit", "cita"),
            setOf("interview", "recruiter", "hiring", "entrevista"),
            setOf("refund", "refunded", "reembolso"),
            setOf("renew", "renewal", "renews", "expires", "subscription"),
            setOf("meeting", "call", "calendar", "invite", "reunion"),
            setOf("password", "reset", "login", "signin"),
        )

        /** The part of [body] with the words asked for, at most [max] characters, starting with the opening line. */
        fun part(body: String, question: String, max: Int): String {
            if (body.length <= max) return body
            val asked = MailSearch(question).terms.flatten().toSet()
            val lines = body.split('\n').flatMap { l -> if (l.length <= 300) listOf(l) else l.split(Regex("(?<=[.!?]) ")) }
            val value = lines.mapIndexed { i, l -> val s = stems(l); (s.count { it in asked } * 3 + (if (l.any(Char::isDigit)) 1 else 0) + (if (i < 2) 2 else 0)) to i }
            val keep = java.util.TreeSet<Int>(); var used = 0
            for ((v, i) in value.sortedWith(compareByDescending<Pair<Int, Int>> { it.first }.thenBy { it.second })) {
                for (j in listOf(i, i + 1)) if (j < lines.size && j !in keep && used + lines[j].length + 1 <= max && (j == i || v >= 3)) { keep += j; used += lines[j].length + 1 }
                if (used > max * 9 / 10) break
            }
            return keep.joinToString("\n") { lines[it] }.ifBlank { body.take(max) }
        }
    }
}
