package app.vigil.security.ml

import android.content.Context
import java.util.Locale

/** A mail genre, never evidence about sender identity, consent or payment.
 * This can describe an imitation. It is deliberately independent of the risk score. */
internal object CampaignFormat {
    private const val FILE = "models/campaign_format.tsv"
    private data class Cue(val group: String, val term: String, val weight: Int)
    private val groups = setOf("list", "delivery", "format", "news", "sale", "shop", "paid", "cycle",
        "campaign", "appeal", "pressure", "account")
    private val space = Regex("""\s+""")
    private val term = Regex("""[a-z% -]{2,36}""")
    @Volatile private var model: List<Cue>? = null

    private fun parse(data: String): List<Cue> {
        val items = data.trim().lineSequence().map { line ->
            val fields = line.split('\t')
            require(fields.size == 3 && fields[0] in groups && term.matches(fields[1]))
            Cue(fields[0], fields[1], fields[2].toInt().also { require(it in -6..6) })
        }.toList()
        require(items.map { it.group }.toSet() == groups)
        require(items.map { it.term }.toSet().size == items.size && items.size == 127)
        return items
    }

    private fun read(ctx: Context?): List<Cue> {
        model?.let { return it }
        if (ctx == null) return emptyList()
        return synchronized(this) {
            model ?: runCatching {
                ctx.assets.open(FILE).bufferedReader().use { parse(it.readText()) }
            }.getOrDefault(emptyList()).also { model = it }
        }
    }

    internal fun loadForTest(data: String) { model = parse(data) }
    internal fun valid(data: String) = runCatching { parse(data) }.isSuccess

    fun describe(ctx: Context?, subject: String, body: String): String {
        val cues = read(ctx)
        if (cues.isEmpty()) return ""
        val text = space.replace((subject.take(12000) + "\n" + body.take(12000)).take(12000).lowercase(Locale.ROOT), " ")
        val votes = HashMap<String, Int>()
        for (cue in cues) if (cue.term in text) {
            votes[cue.group] = maxOf(votes[cue.group] ?: -6, cue.weight)
        }
        if (votes.values.sum() < 6) return ""
        return when {
            "paid" in votes && "cycle" in votes -> "Recurring payment wording"
            "sale" in votes && "shop" in votes -> "Retail offer"
            "appeal" in votes && "campaign" in votes -> "Campaign appeal"
            "list" in votes && ("delivery" in votes || "format" in votes || "news" in votes) -> "Mailing list or newsletter"
            else -> ""
        }
    }
}
