package app.vigil.security.ml

import android.content.Context
import java.util.Locale

/** A description of the writing, never authentication or a score adjustment.
 * Mirrors tools/message-eval/train_routine_mail.py. Only the bundled pair weights persist. */
internal object RoutineLanguage {
    private const val FILE = "models/routine_mail.txt"
    private val word = Regex("[a-z]+")
    private val row = Regex("([a-z]{1,24} [a-z]{1,24}) (-?[2-6])")
    @Volatile private var model: Map<String, Int>? = null

    internal fun parse(data: String): Map<String, Int> {
        val weights = HashMap<String, Int>()
        for (line in data.trim().lineSequence()) {
            val match = row.matchEntire(line) ?: return emptyMap()
            if (weights.put(match.groupValues[1], match.groupValues[2].toInt()) != null) return emptyMap()
        }
        return weights.takeIf { it.size == 1631 } ?: emptyMap()
    }

    internal fun loadForTest(data: String) { model = parse(data) }

    private fun weights(ctx: Context?): Map<String, Int> {
        model?.let { return it }
        if (ctx == null) return emptyMap()
        return synchronized(this) {
            model ?: runCatching {
                ctx.assets.open(FILE).bufferedReader().use { parse(it.readText()) }
            }.getOrDefault(emptyMap()).also { model = it }
        }
    }

    fun matches(ctx: Context?, text: String): Boolean {
        val weights = weights(ctx)
        if (weights.isEmpty()) return false
        var prior = ""
        val seen = HashSet<String>()
        var points = 0
        var positive = 0
        for (token in word.findAll(text.take(3000).lowercase(Locale.ROOT))) {
            val pair = prior + " " + token.value
            prior = token.value
            val weight = weights[pair] ?: continue
            if (seen.add(pair)) {
                points += weight
                if (weight > 0) positive++
            }
        }
        // Negative evidence later in the text must count, even after an ordinary opening.
        return positive >= 3 && points >= 65
    }
}
