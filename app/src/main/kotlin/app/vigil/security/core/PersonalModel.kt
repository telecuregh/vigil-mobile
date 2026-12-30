package app.vigil.security.core

import app.vigil.security.ml.ScamAnalyzer
import app.vigil.security.ml.ScamJudge
import app.vigil.security.ml.TextFeaturizer
import app.vigil.security.ml.TextVerdict
import app.vigil.security.ml.Proof
import kotlin.math.exp

/** Local logistic classifier. Rules are adjacent word pairs with learned weights,
 * never executable code. Only explicit corrections are used as labels. */
internal class PersonalModel private constructor(
    private val weights: Map<String, Double>, val real: Int, val scams: Int, val tested: Int
) {
    val active get() = weights.isNotEmpty()
    val rules get() = weights.size

    fun predict(text: String): Int? = if (!active) null else predict(weights, features(text))

    /** Never clear a warning with more than a weak wording finding, and never
     * make a personal prediction a high alert, trusted sender or payment approval. */
    fun apply(text: String, base: TextVerdict): TextVerdict {
        if (!active || base.unread || base.overridesSender || base.severity >= Severity.HIGH ||
            base.proofs.any { it.strong || it.id != ScamAnalyzer.WORDING }) return base
        return when (predict(text)) {
            1 -> {
                if (base.isScam || !base.lookTwice) return base
                val reason = "This resembles messages you marked as scams. Check the request independently."
                val evidence = Proof("personal-pattern", reason, false)
                base.copy(score = .55f, severity = Severity.MEDIUM, summary = reason, verdictStage = "personal-review",
                    proofs = base.proofs + evidence, proofIds = base.proofIds + evidence.id,
                    evidence = base.evidence + reason, lookTwice = false)
            }
            0 -> {
                if (base.severity != Severity.MEDIUM || base.proofs.size != 1 || base.urls.isNotEmpty() ||
                    base.patterns.isNotEmpty() || OwnExamples.sensitiveRequest(text) || OwnExamples.leads(text).isNotEmpty() ||
                    ScamJudge.neverAsked(text) || text.any(Char::isDigit) || '@' in text || TextFeaturizer.MONEY.containsMatchIn(text)) return base
                base.copy(score = .4f, severity = Severity.LOW, verdictStage = "personal-routine",
                    summary = "This resembles messages you marked as routine. Check the sender before acting.",
                    proofs = emptyList(), proofIds = emptyList(), evidence = emptyList())
            }
            else -> base
        }
    }

    companion object {
        private val common = "the and this that have your with you our for are from has was will not into his her".split(' ').toSet()
        private fun features(text: String) = TextFeaturizer.tokens(text.take(2000))
            .filter { it.length in 3..30 && it.all(Char::isLetter) && it !in common }
            .take(100).zipWithNext { a, b -> "$a $b" }.toSet()

        private fun predict(weights: Map<String, Double>, keys: Set<String>): Int? {
            val hits = keys.mapNotNull(weights::get)
            if (hits.size < 2 || hits.any { it < 0 } && hits.any { it > 0 }) return null
            val margin = hits.sum()
            return when {
                margin >= 1.5 -> 1
                margin <= -1.5 -> 0
                else -> null
            }
        }

        fun train(history: List<FeedbackEntry>): PersonalModel {
            // Collapse duplicate examples across senders and channels. A correction wins.
            val labels = linkedMapOf<Set<String>, Int>()
            for (e in history.takeLast(400)) {
                val x = features(e.text)
                if (x.size < 2 || e.label !in 0..1) continue
                labels.remove(x)
                labels[x] = e.label
            }
            val real = labels.filterValues { it == 0 }.keys.toList()
            val scams = labels.filterValues { it == 1 }.keys.toList()
            fun inactive(tested: Int = 0) = PersonalModel(emptyMap(), real.size, scams.size, tested)
            if (minOf(real.size, scams.size) < 5) return inactive()
            val a = real.dropLast(2)
            val b = scams.dropLast(2)
            val counts = HashMap<String, IntArray>()
            for ((label, group) in listOf(a,b).withIndex()) for (x in group) for (key in x)
                counts.getOrPut(key) { IntArray(2) }[label]++
            // Generate new rules from recurring phrases. Conflicting phrases cannot vote.
            val w = counts.filterValues { minOf(it[0], it[1]) == 0 && maxOf(it[0], it[1]) >= 3 }
                .keys.associateWith { 0.0 }.toMutableMap()
            if (w.isEmpty()) return inactive()
            val rows = (a + b).map { x -> x.filter { it in w } to labels.getValue(x) }
            repeat(10) {
                for ((keys, label) in rows) {
                    val delta = label - 1.0 / (1.0 + exp(-keys.sumOf { w.getValue(it) }))
                    for (key in keys) w[key] = .998 * w.getValue(key) + .25 * delta
                }
            }
            val holdout = real.takeLast(2) + scams.takeLast(2)
            if (holdout.any { predict(w,it) != labels[it] }) return inactive(4)
            return PersonalModel(w, real.size, scams.size, 4)
        }
    }
}
