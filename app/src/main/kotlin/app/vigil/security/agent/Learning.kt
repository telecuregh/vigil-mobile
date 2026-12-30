package app.vigil.security.agent

import kotlinx.serialization.Serializable
import java.time.Instant
import java.time.ZoneId

/*
 * What Vigil learns from the owner's own use, and the rules for it. It only ever adds care (asks before repeating a
 * mistake) or suggests (a routine the owner may add with a tap). It never runs anything and never removes an approval.
 * Kept: switch and level steps in Vigil's own fixed words, and short requests the owner marked wrong or stopped.
 */

/** A switch or level that worked. It counts only after [Learning.PROBATION] passes with no sign that it was a mistake. */
@Serializable data class Success(val plan: String, val at: Long)
@Serializable data class Habit(val plan: String, val times: List<Long>)
/** [said]: the owner's words as compared. [plan]: the steps in fixed words, empty when the request was not switches. */
@Serializable data class Mistake(val said: String, val plan: String, val at: Long)
@Serializable data class Learned(val pending: List<Success> = emptyList(), val habits: List<Habit> = emptyList(), val mistakes: List<Mistake> = emptyList())

/** A habit worth offering as a routine. [minute]: the usual time of day, or null when there is none. */
data class Suggestion(val plan: String, val minute: Int?)

object Learning {
    const val PROBATION = 10 * 60_000L
    const val DAYS_NEEDED = 3
    private const val DAY = 86_400_000L
    const val HABIT_KEEP = 60 * DAY
    const val MISTAKE_KEEP = 180 * DAY
    private const val MAX = 40

    // ── What may be learned ──────────────────────────────────────────

    private val NAMES = mapOf("wifi" to "wifi", "bluetooth" to "bluetooth", "mobile_data" to "mobile data", "airplane" to "airplane mode",
        "location" to "location", "hotspot" to "hotspot", "dnd" to "do not disturb", "auto_rotate" to "auto rotate",
        "dark_mode" to "dark mode", "battery_saver" to "battery saver")
    private val KINDS = mapOf("media" to "volume", "ring" to "ring volume", "brightness" to "brightness")

    private fun words(step: AgentStep): String? = when (step) {
        is AgentStep.Toggle -> NAMES[step.setting]?.let { "turn ${if (step.on) "on" else "off"} $it" }
        is AgentStep.Level -> KINDS[step.kind]?.let { "set $it to ${step.percent}%" }
        else -> null
    }

    /** The steps in fixed words, or "" when the requests are anything but switches and levels. */
    fun plan(requests: List<Request>): String {
        val steps = requests.map { (it as? Request.Act)?.step?.let(::words) ?: return "" }
        return steps.joinToString(" and ")
    }

    /** Turning off what helps find a lost phone is never a habit. */
    fun habitForming(requests: List<Request>) = plan(requests).isNotEmpty() && requests.none {
        val s = (it as Request.Act).step as? AgentStep.Toggle
        s != null && ((s.setting == "location" && !s.on) || (s.setting == "airplane" && s.on))
    }

    private val MESSAGE = Regex("(?i)\\b(send|text|sms|message|reply|email|e-mail|mail|post|comment|tweet|whatsapp|say|saying|says|tell|write|type|note|" +
        "envía|enviar|manda|mensaje|responde|escribe|correo|publica|di|dile)\\b|[\"“”:@]|\\d{4,}")

    /** The request as it may be kept and compared, or "" when it could hold a secret or the words of a message. */
    fun keep(said: String): String {
        val t = Understand.clean(said).lowercase()
        return if (t.length > 120 || '\n' in t || MESSAGE.containsMatchIn(t) || Facts.secret(t)) "" else t
    }

    // ── The owner's words about what was just done ───────────────────

    private val WRONG = Regex("(?i)^(?:no[,.]? )?(?:(?:that|it|this) (?:was|is) (?:wrong|a mistake|not right)|(?:that's|it's) (?:wrong|not right)|wrong|" +
        "(?:don'?t|do not|never) do (?:that|it|this)(?: again| anymore)?|(?:that's|that is|that was) not what i (?:asked|meant|wanted)(?: for)?|" +
        "eso (?:estuvo|est[aá]|fue) mal|(?:eso )?fue un error|est[aá] mal|no (?:vuelvas a hacer (?:eso|esto)|lo vuelvas a hacer|hagas eso(?: otra vez| de nuevo)?|lo hagas (?:de nuevo|otra vez))|" +
        "(?:eso )?no es lo que (?:ped[ií]|quer[ií]a))[.!]*$")
    private val ANYWAY = Regex("(?i)^(?:do (?:it|that) anyway|run it anyway|h[aá]zlo (?:de todos modos|igual|de todas formas))[.!]*$")
    fun isWrong(said: String) = WRONG.matches(Understand.clean(said))
    fun isAnyway(said: String) = ANYWAY.matches(Understand.clean(said))

    // ── Rules ────────────────────────────────────────────────────────

    /** Counts what has waited long enough, and drops what is stale. */
    fun settle(s: Learned, now: Long): Learned {
        val (ripe, waiting) = s.pending.partition { now - it.at >= PROBATION }
        var habits = s.habits
        for (p in ripe) {
            val times = habits.firstOrNull { it.plan == p.plan }?.times.orEmpty() + p.at
            habits = habits.filterNot { it.plan == p.plan } + Habit(p.plan, times.takeLast(10))
        }
        habits = habits.map { h -> h.copy(times = h.times.filter { now - it < HABIT_KEEP }) }.filter { it.times.isNotEmpty() }
        return Learned(waiting, habits.takeLast(MAX), s.mistakes.filter { now - it.at < MISTAKE_KEEP })
    }

    /** "turn off wifi" is about "turn off wifi" and "turn on wifi" alike: the step without its value. */
    private fun subjects(plan: String) = plan.split(" and ").map { it.replace(Regex("^turn (?:on|off) |^set | to \\d+%$"), "") }.toSet()

    /**
     * The owner asked for these switches again. Anything about the same switch still waiting is forgotten: it was either
     * changed back, corrected, or had to be asked for twice. Call before the steps run.
     */
    fun asked(s: Learned, requests: List<Request>, now: Long): Learned {
        val about = subjects(requests.mapNotNull { (it as? Request.Act)?.step?.let(::words) }.joinToString(" and "))
        val t = settle(s, now)
        return t.copy(pending = t.pending.filter { p -> subjects(p.plan).none { it in about } })
    }

    fun success(s: Learned, requests: List<Request>, now: Long): Learned =
        if (!habitForming(requests)) s else s.copy(pending = (s.pending + Success(plan(requests), now)).takeLast(MAX))

    /** "That was wrong", Stop or Cancel. Nothing is kept of a request whose words may not be kept and has no plan. */
    fun mistake(s: Learned, said: String, requests: List<Request>, now: Long): Learned {
        val words = keep(said)
        val plan = plan(requests)
        if (words.isEmpty() && plan.isEmpty()) return s
        val t = settle(s, now)
        return Learned(
            t.pending.filterNot { it.plan == plan }, t.habits.filterNot { it.plan == plan },
            (t.mistakes.filterNot { it.said == words && it.plan == plan } + Mistake(words, plan, now)).takeLast(MAX))
    }

    /** The mistake this request would repeat, or null. */
    fun avoided(s: Learned, said: String, requests: List<Request>, now: Long): Mistake? {
        val words = keep(said)
        val plan = plan(requests)
        return s.mistakes.firstOrNull { now - it.at < MISTAKE_KEEP && ((words.isNotEmpty() && it.said == words) || (plan.isNotEmpty() && it.plan == plan)) }
    }

    /** Done on [DAYS_NEEDED] different days. The time is offered only when most of them were near each other. */
    fun suggestion(h: Habit, zone: ZoneId): Suggestion? {
        val at = h.times.map { Instant.ofEpochMilli(it).atZone(zone) }
        if (at.map { it.toLocalDate() }.distinct().size < DAYS_NEEDED) return null
        val minutes = at.map { it.hour * 60 + it.minute }
        fun apart(a: Int, b: Int) = minOf(Math.floorMod(a - b, 1440), Math.floorMod(b - a, 1440))
        val usual = minutes.maxBy { m -> minutes.count { apart(it, m) <= 45 } }
        val near = at.filter { apart(it.hour * 60 + it.minute, usual) <= 45 }.map { it.toLocalDate() }.distinct().size
        val steady = near >= DAYS_NEEDED && near * 4 >= at.map { it.toLocalDate() }.distinct().size * 3
        return Suggestion(h.plan, if (steady) usual else null)
    }

    /** For the planner, as background. Advice only: the fixed safety rules do not depend on it. */
    fun forPlanner(s: Learned, max: Int): String {
        val wrong = s.mistakes.takeLast(8).map { it.said.ifEmpty { it.plan } }
        return if (wrong.isEmpty()) "" else ("The owner said these went wrong or stopped them; do not do them the same way, and ask if unsure: " + wrong.joinToString("; ")).take(max)
    }
}
