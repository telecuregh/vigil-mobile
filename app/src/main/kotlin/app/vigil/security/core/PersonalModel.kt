package app.vigil.security.core

import app.vigil.security.ml.ScamAnalyzer
import app.vigil.security.ml.ScamJudge
import app.vigil.security.ml.TextFeaturizer
import app.vigil.security.ml.TextVerdict
import app.vigil.security.ml.Proof
import kotlin.math.exp

/** Local logistic classifier. Rules are short phrases with learned weights,
 * never executable code. Only explicit corrections are used as labels. */
internal class PersonalModel private constructor(
    private val weights: Map<String, Double>, val real: Int, val scams: Int, val tested: Int, val width: Int = 2
) {
    val active get() = weights.isNotEmpty()
    val rules get() = weights.size

    fun predict(text: String): Int? = if (!active) null else predict(weights, features(text, width))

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
        private val common = "the and this that have your with you our for are from has was will into his her".split(' ').toSet()
        private fun terms(text: String) = TextFeaturizer.tokens(text.take(2000))
            .filter { it.length in 3..30 && it.all(Char::isLetter) && it !in common }
            .take(100)
        private fun features(text: String, width: Int) = terms(text).windowed(width) { it.joinToString(" ") }.toSet()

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
            val unique = linkedMapOf<List<String>, FeedbackEntry>()
            for (e in history.takeLast(400)) {
                val x = terms(e.text)
                if (x.size < 3 || e.label !in 0..1) continue
                unique.remove(x)
                unique[x] = e
            }
            val real = unique.values.filter { it.label == 0 }
            val scams = unique.values.filter { it.label == 1 }
            fun inactive(tested: Int = 0) = PersonalModel(emptyMap(), real.size, scams.size, tested)
            if (minOf(real.size, scams.size) < 5) return inactive()
            val training = real.dropLast(2) + scams.dropLast(2)
            // Select the shortest phrase size that explains the training corrections.
            // Do not search against the four unseen examples or retry after a failure.
            for (width in 2..4) {
                val rows = training.map { features(it.text, width) to it.label }
                val w = fit(rows)
                if (w.isEmpty() || rows.any { (x, label) -> predict(w, x) != label }) continue
                val holdout = real.takeLast(2) + scams.takeLast(2)
                if (holdout.any { predict(w, features(it.text, width)) != it.label }) return inactive(4)
                return PersonalModel(w, real.size, scams.size, 4, width)
            }
            return inactive()
        }

        private fun fit(examples: List<Pair<Set<String>, Int>>): Map<String, Double> {
            val counts = HashMap<String, IntArray>()
            for ((x, label) in examples) for (key in x)
                counts.getOrPut(key) { IntArray(2) }[label]++
            // Generate new rules from recurring phrases. Conflicting phrases cannot vote.
            val w = counts.filterValues { minOf(it[0], it[1]) == 0 && maxOf(it[0], it[1]) >= 3 }
                .keys.associateWith { 0.0 }.toMutableMap()
            if (w.isEmpty()) return emptyMap()
            val rows = examples.map { (x,label) -> x.filter { it in w } to label }
            repeat(10) {
                for ((keys, label) in rows) {
                    val delta = label - 1.0 / (1.0 + exp(-keys.sumOf { w.getValue(it) }))
                    for (key in keys) w[key] = .998 * w.getValue(key) + .25 * delta
                }
            }
            return w
        }
    }
}
