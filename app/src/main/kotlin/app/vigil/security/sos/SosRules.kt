package app.vigil.security.sos

import kotlinx.serialization.Serializable

/** What started an alert. A [STRANGER] alert shows nothing on the phone, because the stranger is holding it. */
enum class SosSource { BUTTON, FALL, CRASH, WATCH, FAMILY, STRANGER }
enum class TextState { WAITING, SENDING, SENT, FAILED, STOPPED }

/** Why a text did not go. The first three stop the whole alert before it starts. */
enum class SosProblem { NO_PERMISSION, NO_CONTACTS, NO_SMS, BAD_NUMBER, BLOCKED, NO_SIGNAL, RADIO_OFF, NO_SIM, REFUSED, NO_ANSWER, LIMIT }

/** Where the phone was, and when. [at] is the time of the fix itself, not the time it was read. */
@Serializable data class SosPlace(val lat: Double, val lon: Double, val at: Long, val near: String = "")

/** One text to one person. [follow]: the single later text with a fresh position. */
@Serializable data class SosSending(
    val to: String, val nextAt: Long, val follow: Boolean = false, val state: TextState = TextState.WAITING,
    val tries: Int = 0, val changedAt: Long = 0,
    /** For each try, how many pieces it had and which of them Android called sent. */
    val pieces: Map<Int, Int> = emptyMap(), val ok: Map<Int, Set<Int>> = emptyMap(),
    /** The place it carried was no older than [SosRules.FRESH] when it was handed over. */
    val fresh: Boolean = false, val why: SosProblem? = null,
)

@Serializable data class SosAlert(
    val id: Long, val at: Long, val source: SosSource, val from: String, val message: String, val wantsPlace: Boolean,
    val battery: Int = -1, val place: SosPlace? = null, val texts: List<SosSending> = emptyList(), val problem: SosProblem? = null,
    /** The watch that asked, and whether it is still owed the news that a text left after all. */
    val watch: String = "", val owesWatch: Boolean = false, val watchRequest: String = "",
)

/** [parts]: when each piece was handed over, to stay under Android's own limit. */
@Serializable data class SosBook(val alerts: List<SosAlert> = emptyList(), val parts: List<Long> = emptyList())

/** What an alert did so far. [sent] counts only texts that Android says left the phone. */
data class SosResult(val alert: Long, val source: SosSource, val at: Long, val total: Int, val sent: Int, val waiting: Int, val failed: Int, val stopped: Int,
    /** Every text was tried once and answered. */
    val answered: Boolean, val problem: SosProblem?) {
    val over get() = waiting == 0
}

/** The rules of an emergency text. Pure Kotlin; times are epoch milliseconds. */
object SosRules {
    /** Vigil keeps trying this long. */
    const val GOOD_FOR = 2 * 60 * 60_000L
    /** A place this young may be called the current one. */
    const val FRESH = 2 * 60_000L
    /** The first text waits this long for a place. */
    const val PLACE_WAIT = 8_000L
    /** A fresh place is looked for this long. */
    const val FIND_FOR = 5 * 60_000L
    /** Android normally answers in seconds. Better the same emergency text twice than not at all. */
    const val ANSWER = 3 * 60_000L
    /** With no line at all Vigil still tries this often, because Wi-Fi calling can carry a text that Android's signal state does not show. */
    const val BLIND_TRY = 15 * 60_000L
    /** Android stops an app and asks the person after 30 pieces in 30 minutes. Nobody answers that question in an emergency. */
    const val PARTS = 28
    const val PARTS_SPAN = 31 * 60_000L
    const val AGAIN_AFTER = 60_000L
    const val SOS_LASTS = 4 * 60 * 60_000L
    private const val KEEP = 24 * 60 * 60_000L

    private val noLine = setOf(SosProblem.NO_SIGNAL, SosProblem.RADIO_OFF, SosProblem.NO_SIM)
    private val open = setOf(TextState.WAITING, TextState.SENDING)

    // ---- starting ----

    /** The last ten digits, so one person saved in two ways gets one text. */
    private fun person(n: String) = n.filter(Char::isDigit).takeLast(10)

    fun open(id: Long, now: Long, source: SosSource, from: String, message: String, to: Collection<String>, wantsPlace: Boolean, battery: Int, mayText: Boolean, canText: Boolean, watch: String = ""): SosAlert {
        val people = to.map { it.trim() }.filter { it.isNotEmpty() }.distinctBy { person(it).ifEmpty { it } }
        val problem = when { people.isEmpty() -> SosProblem.NO_CONTACTS; !canText -> SosProblem.NO_SMS; !mayText -> SosProblem.NO_PERMISSION; else -> null }
        // Kept with a time of its own, so the texts go even if Vigil is closed while it still looks for the place.
        return SosAlert(id, now, source, from, message, wantsPlace, battery, problem = problem, watch = watch, texts = people.map { n ->
            val number = SosManager.normalizeNumber(n)
            when {
                problem != null -> SosSending(n, 0, state = TextState.FAILED, changedAt = now, why = problem)
                number == null -> SosSending(n, 0, state = TextState.FAILED, changedAt = now, why = SosProblem.BAD_NUMBER)
                else -> SosSending(number, now + PLACE_WAIT + 2_000, changedAt = now)
            }
        })
    }

    /** A newer alert to the same person takes the place of an older text that never left. */
    fun replaceOlder(older: SosAlert, newer: SosAlert, now: Long): SosAlert {
        if (older.source == SosSource.STRANGER || newer.source == SosSource.STRANGER) return older
        val reached = newer.texts.filter { it.state in open }.map { person(it.to) }.toSet()
        if (reached.isEmpty()) return older
        return older.copy(wantsPlace = false, texts = older.texts.map { if (it.state == TextState.WAITING && person(it.to) in reached) it.copy(state = TextState.STOPPED, changedAt = now) else it })
    }

    enum class Trigger { START, AGAIN, TOO_SOON }

    /** What a new call for help does. While an SOS runs it texts again, except right after texts that are already on their way. */
    fun onTrigger(active: Boolean, last: SosResult?, now: Long): Trigger = when {
        !active -> Trigger.START
        last != null && now - last.at in 0 until AGAIN_AFTER && (last.sent > 0 || last.waiting > 0) -> Trigger.TOO_SOON
        else -> Trigger.AGAIN
    }

    /** An SOS nobody ended is over by itself. A clock that was set back does not end it. */
    fun ranOut(since: Long, now: Long) = since > 0 && now - since >= SOS_LASTS

    // ---- places ----

    fun fresh(p: SosPlace?, now: Long) = p != null && now - p.at < FRESH

    /** The newest place there is, however old. The text says its age. */
    fun best(places: List<SosPlace?>): SosPlace? = places.filterNotNull().maxByOrNull { it.at }

    fun withPlace(a: SosAlert, p: SosPlace): SosAlert = if (a.place != null && a.place.at >= p.at) a else a.copy(place = p)

    /** One more text to each person whose text left without a current place, once there is one. */
    fun followUps(a: SosAlert, now: Long): SosAlert {
        if (!a.wantsPlace || !fresh(a.place, now)) return a
        val had = a.texts.filter { it.follow }.map { it.to }.toSet()
        val more = a.texts.filter { !it.follow && it.state == TextState.SENT && !it.fresh && it.to !in had }.map { SosSending(it.to, now, follow = true, changedAt = now) }
        return if (more.isEmpty()) a else a.copy(texts = a.texts + more)
    }

    /** Still worth looking for a fresh place. */
    fun searching(a: SosAlert, now: Long) = a.problem == null && a.wantsPlace && now - a.at in 0 until FIND_FOR && (a.place == null || a.place.at < a.at - FRESH) &&
        a.texts.any { it.state in open || it.state == TextState.SENT }

    // ---- sending ----

    fun pause(tries: Int): Long = when (tries) { 0, 1 -> 15_000L; 2 -> 30_000L; 3 -> 60_000L; 4 -> 120_000L; else -> 300_000L }

    /** Which texts to hand over now. After a "no signal" one text goes ahead to test the line, so the others keep their turn for when it is back. */
    fun due(a: SosAlert, now: Long): List<Int> {
        val ready = a.texts.withIndex().filter { (_, t) -> t.state == TextState.WAITING && now >= t.nextAt }
        val (scouts, others) = ready.partition { (_, t) -> t.tries > 0 && t.why in noLine }
        val busy = a.texts.any { it.state == TextState.SENDING && it.tries > 1 }
        return (others + if (busy) emptyList() else listOfNotNull(scouts.minByOrNull { it.value.changedAt })).map { it.index }
    }

    /** Whether to hand this one over at all, or when to look again. Null: hand it over. The first try always goes. */
    fun hold(t: SosSending, a: SosAlert, now: Long, line: Boolean, needs: Int, parts: List<Long>): Long? {
        if (t.tries == 0 && !t.follow) return null
        val recent = parts.filter { now - it in 0 until PARTS_SPAN }.sorted()
        if (recent.size + needs > PARTS) return (recent.getOrNull(recent.size + needs - PARTS - 1) ?: now) + PARTS_SPAN
        if (line || (t.tries > 0 && now - t.changedAt >= BLIND_TRY)) return null
        return now + if (now - a.at < 10 * 60_000L) 30_000L else 120_000L
    }

    fun handed(t: SosSending, now: Long, pieces: Int, fresh: Boolean): SosSending = (t.tries + 1).let { n ->
        t.copy(state = TextState.SENDING, tries = n, changedAt = now, pieces = t.pieces + (n to pieces), fresh = fresh) }

    private fun again(t: SosSending, now: Long, why: SosProblem) = t.copy(state = TextState.WAITING, changedAt = now, nextAt = now + pause(t.tries), why = why)
    /** One text got through, so the line is back: all the others go now. */
    private fun wake(a: SosAlert, now: Long) = a.copy(texts = a.texts.map { if (it.state == TextState.WAITING && it.tries > 0) it.copy(nextAt = now, why = null) else it })

    /** The ones that were ready but let another go ahead look again later. */
    fun rest(a: SosAlert, chosen: Collection<Int>, now: Long) = a.copy(texts = a.texts.mapIndexed { i, t ->
        if (t.state == TextState.WAITING && now >= t.nextAt && i !in chosen) t.copy(nextAt = now + pause(t.tries)) else t })

    /** Android's answer for piece [piece] of try [n] of text [i]. [code] is Android's result, -1 for sent. */
    fun answered(a: SosAlert, i: Int, n: Int, piece: Int, code: Int, now: Long): SosAlert {
        val t = a.texts.getOrNull(i) ?: return a
        if (t.state == TextState.SENT) return a
        fun with(x: SosSending) = a.copy(texts = a.texts.mapIndexed { j, y -> if (j == i) x else y })
        if (code == SENT_OK) {
            val ok = t.ok[n].orEmpty() + piece
            val noted = t.copy(ok = t.ok + (n to ok))
            // A late "yes" to an earlier try counts too: the text did leave.
            return if (ok.size < (t.pieces[n] ?: return a)) with(noted)
                else wake(with(noted.copy(state = TextState.SENT, changedAt = now, why = null)), now)
        }
        if (t.state != TextState.SENDING || n != t.tries) return a
        val why = why(code)
        if (forGood(code)) return with(t.copy(state = TextState.FAILED, changedAt = now, why = why))
        val next = with(again(t, now, why))
        if (why !in noLine) return next
        // All of them wait for the same line, so they share one pause that grows with every test of it.
        val at = now + pause(1 + next.texts.sumOf { (it.tries - 1).coerceAtLeast(0) })
        return next.copy(texts = next.texts.map { if (it.state == TextState.WAITING && it.why in noLine) it.copy(nextAt = at) else it })
    }

    /** Handing it over failed at once. */
    fun refused(t: SosSending, now: Long, why: SosProblem): SosSending =
        if (why == SosProblem.NO_PERMISSION || why == SosProblem.BAD_NUMBER) t.copy(state = TextState.FAILED, changedAt = now, why = why) else again(t, now, why)

    /** A text without an answer may have arrived all the same. The second goes at once; after that the pauses are long, so nobody gets dozens. */
    private fun unanswered(tries: Int) = if (tries < 2) 0L else 20 * 60_000L

    /** Time has passed: no answer means try again, and after [GOOD_FOR] Vigil gives up and says so. */
    fun settle(a: SosAlert, now: Long): SosAlert = a.copy(texts = a.texts.map { t ->
        val x = if (t.state == TextState.SENDING && now - t.changedAt !in 0 until ANSWER) t.copy(state = TextState.WAITING, nextAt = now + unanswered(t.tries), why = SosProblem.NO_ANSWER) else t
        if (x.state == TextState.WAITING && now - a.at >= GOOD_FOR) x.copy(state = TextState.FAILED, changedAt = now, why = x.why ?: SosProblem.NO_ANSWER) else x
    })

    /** The person ended it: nothing more goes, a later place neither. */
    fun stop(a: SosAlert, now: Long): SosAlert = a.copy(wantsPlace = false, texts = a.texts.map { if (it.state in open) it.copy(state = TextState.STOPPED, changedAt = now) else it })

    /** When something has to be looked at next, or null when all is done. */
    fun nextAt(a: SosAlert): Long? = a.texts.mapNotNull { when (it.state) { TextState.WAITING -> it.nextAt; TextState.SENDING -> it.changedAt + ANSWER; else -> null } }.minOrNull()

    fun keep(b: SosBook, now: Long) = SosBook(b.alerts.filter { nextAt(it) != null || now - it.at < KEEP }, b.parts.filter { now - it in 0 until PARTS_SPAN })

    fun result(a: SosAlert): SosResult = a.texts.filter { !it.follow }.let { m ->
        fun n(s: TextState) = m.count { it.state == s }
        SosResult(a.id, a.source, a.at, m.size, n(TextState.SENT), n(TextState.WAITING) + n(TextState.SENDING), n(TextState.FAILED), n(TextState.STOPPED),
            m.none { it.state == TextState.SENDING && it.tries == 1 || it.state == TextState.WAITING && it.tries == 0 },
            a.problem ?: m.firstNotNullOfOrNull { t -> t.why.takeIf { t.state != TextState.SENT } })
    }

    // ---- Android's answers (SmsManager.RESULT_*) ----

    const val SENT_OK = -1

    /** Only what another try cannot change: a number the phone may not text, or words it cannot send. */
    fun forGood(code: Int) = code in setOf(6, 7, 8, 11, 14, 18, 33, 104, 107, 109)

    fun why(code: Int): SosProblem = when (code) {
        2 -> SosProblem.RADIO_OFF
        4, 9, 100, 116, 135 -> SosProblem.NO_SIGNAL
        120, 128, 130, 134 -> SosProblem.NO_SIM
        5, 106 -> SosProblem.LIMIT
        6, 7, 8, 20, 29, 33, 117 -> SosProblem.BLOCKED
        11, 104 -> SosProblem.BAD_NUMBER
        else -> SosProblem.REFUSED
    }
}
