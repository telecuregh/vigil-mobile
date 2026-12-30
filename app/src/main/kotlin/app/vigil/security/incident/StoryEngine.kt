package app.vigil.security.incident

import kotlinx.serialization.Serializable
import kotlin.math.abs
import kotlin.math.max
import kotlin.math.min
import kotlin.math.pow
import kotlin.math.roundToInt

/**
 * The attack-story engine: reads what all of Vigil's tools found, together, and decides when separate findings are
 * one attack. Plain Kotlin with no Android, clock or storage of its own, so every rule here is unit-tested.
 *
 * A story starts FORMING (listed quietly). It becomes ACTIVE (the person is alerted) only when the rules in
 * [StoryRules] are met, and CLOSED when the person closes it or it goes quiet.
 */
@Serializable
enum class StoryState { FORMING, ACTIVE, CLOSED }

@Serializable
enum class CloseReason {
    /** The person dealt with it. */
    RESOLVED,
    /** The person said it was their own doing; the same thing is not raised again for 30 days. */
    THIS_WAS_ME,
    /** Nothing more happened within the time a follow-up could have come. */
    EXPIRED,
    /** The person gave the all-clear for every sign in it on other screens (confirmed, their own doing, not a scam). */
    CLEARED,
}

/** One thing to do, in plain words, optionally with the screen where it is done. */
@Serializable
data class StoryAction(val text: String, val route: String? = null)

@Serializable
data class StoryNote(val ts: Long, val actor: String, val text: String)

@Serializable
data class Story(
    /** Stable: made from the first event's id, so the same events always give the same story id. */
    val id: String,
    val state: StoryState = StoryState.FORMING,
    val closeReason: CloseReason? = null,
    val firstTs: Long,
    val lastTs: Long,
    /** When anything about the story last changed (a new sign, or it was closed). */
    val changedAt: Long,
    val title: String,
    /** One sentence saying what happened, in order. */
    val summary: String = "",
    /** The named chain that is complete, if any ([Pattern.id]). */
    val pattern: String? = null,
    /** The named chain that has started but is not complete. */
    val forming: String? = null,
    /** 0 to 100, see [StoryRules.score]. */
    val score: Int = 0,
    /** Highest alert level already raised for this story: 0 none, 1 high, 2 critical. A level is raised once. */
    val band: Int = 0,
    /** True when it would have alerted but matches something the person said was their own doing. */
    val muted: Boolean = false,
    val signals: List<Signal> = emptyList(),
    val entities: List<String> = emptyList(),
    val actions: List<StoryAction> = emptyList(),
    /** Why each later event was added, newest last. */
    val why: List<String> = emptyList(),
    val notes: List<StoryNote> = emptyList(),
    /** Events of a record that has no signals: one opened by hand, or carried over from the older incident list. */
    val extraEventIds: List<Long> = emptyList(),
    val baseSeverity: Int = 0,
    val manual: Boolean = false,
    /** A story the person reopened stays open at least until this time. */
    val openUntil: Long = 0,
    /**
     * Events whose sign the person cleared on another screen. They are no longer part of the story, and are kept only
     * so the same event is never read back in.
     */
    val clearedEventIds: List<Long> = emptyList(),
) {
    /** The signs in the order they happened. */
    val timeline: List<Signal> get() = signals.sortedWith(compareBy({ it.ts }, { it.eventId }))
    val eventIds: List<Long> get() = (extraEventIds + timeline.map { it.eventId }).distinct()
    val open: Boolean get() = state != StoryState.CLOSED
    /** True once it has been an attack in progress, whether or not the phone was allowed to alert. */
    val wasActive: Boolean get() = band > 0
    /** Severity ordinal (0 INFO to 4 CRITICAL) for lists that sort by it. */
    val severity: Int get() = max(max(baseSeverity, signals.maxOfOrNull { it.severity } ?: 0), if (band >= 2) 4 else if (band == 1) 3 else 0)
}

/** "This was me": the same chain about the same number, site or app is not raised again until [until]. */
@Serializable
data class Suppression(val pattern: String, val entities: List<String>, val until: Long, val storyId: String = "")

/** Everything the engine keeps between runs. */
@Serializable
data class StoryBook(
    val version: Int = 2,
    val stories: List<Story> = emptyList(),
    val suppressions: List<Suppression> = emptyList(),
    /** Time of the newest event already read, so history is not read twice. */
    val seenThroughTs: Long = 0,
)

/** Every number the engine uses, in one place. */
object StoryRules {
    const val MINUTE = 60_000L
    const val HOUR = 60 * MINUTE
    const val DAY = 24 * HOUR

    /** Two findings about the same number, site or app join when the newer one comes within this of the story's last sign. */
    const val ENTITY_WINDOW = 30 * MINUTE
    /** Two detectors logging the same moment can be this far out of order. */
    const val SKEW = 2 * MINUTE
    /** Text-based findings this close together are treated as one message seen by more than one detector. */
    const val ORIGIN_WINDOW = 2 * MINUTE

    /** A HINT counts for half of its type's weight. */
    const val HINT_FACTOR = 0.5
    /** Of several signals of one type, the best counts in full, the second at a quarter, the rest not at all. */
    const val REPEAT_FACTOR = 0.25
    /** Added for each different kind of sign after the first, up to [MAX_STEP_BONUS]. */
    const val STEP_BONUS = 8
    const val MAX_STEP_BONUS = 24
    /** Added when a named chain is complete. */
    const val PATTERN_BONUS = 20
    /** A sign loses half its weight every six hours before the story's newest sign, but never more than half in total. */
    const val DECAY_HALF_LIFE = 6 * HOUR
    const val DECAY_FLOOR = 0.5

    /** At or above this score (and only with the proof rules met) a story is an attack in progress. */
    const val ACTIVE_MIN = 60
    /** At or above this score the alert is critical. */
    const val CRITICAL_MIN = 85
    /**
     * A story built from one message, however many detectors read it, never reaches the critical level. Since such a
     * story no longer alerts at all (see [singleObservation]), this only caps the score shown while it is watched.
     */
    const val SINGLE_MESSAGE_CAP = CRITICAL_MIN - 1

    /** An attack in progress with no new sign for this long is closed. */
    const val ACTIVE_TTL = DAY
    const val SUPPRESS_FOR = 30 * DAY
    const val MANUAL_TTL = 30 * DAY

    const val MAX_STORIES = 300
    const val MAX_SIGNALS = 60
    const val MAX_NOTES = 40
    const val MAX_WHY = 20
    const val MAX_ENTITIES = 40

    const val GENERIC = "generic"

    /**
     * Things that seldom happen on a phone (a new accessibility service, a certificate, a fake tower). Timing alone may
     * tie one of these to a call or message. Calls, messages and links arrive all day, so two of those need a shared
     * number or website.
     */
    fun rare(t: SignalType): Boolean = !t.textBorne && t != SignalType.FLAGGED_CALL && t != SignalType.OTHER_ALERT &&
        t != SignalType.BREACH_HIT && t != SignalType.REMOTE_COMMAND

    /** False when the two are most likely one message read by two detectors. */
    fun independent(a: Signal, b: Signal): Boolean =
        a.eventId != b.eventId && !(a.type.textBorne && b.type.textBorne && abs(a.ts - b.ts) <= ORIGIN_WINDOW)

    fun value(s: Signal, newest: Long): Double {
        val age = max(0L, newest - s.ts).toDouble()
        val decay = max(DECAY_FLOOR, 0.5.pow(age / DECAY_HALF_LIFE))
        return s.type.weight * (if (s.proof) 1.0 else HINT_FACTOR) * decay
    }

    fun score(signals: List<Signal>, patternComplete: Boolean): Int {
        if (signals.isEmpty()) return 0
        val newest = signals.maxOf { it.ts }
        var total = 0.0
        for ((_, same) in signals.groupBy { it.type }) {
            val best = same.map { value(it, newest) }.sortedDescending()
            total += best[0] + (best.getOrNull(1) ?: 0.0) * REPEAT_FACTOR
        }
        val kinds = signals.filter { !it.type.marker }.map { it.type }.distinct().size
        total += min(MAX_STEP_BONUS, STEP_BONUS * max(0, kinds - 1))
        if (patternComplete) total += PATTERN_BONUS
        if (singleObservation(signals)) total = min(total, SINGLE_MESSAGE_CAP.toDouble())
        return total.roundToInt().coerceIn(0, 100)
    }

    /**
     * True when everything in the story could be one message (or it is a single event). Two detectors flagging the same
     * text, for example the message alert and the trusted-payee check a moment apart, are one thing that happened, seen
     * twice. Such a story is listed and can grow, but it is never an attack in progress: that takes a second, separate
     * occurrence (another message later, a call, a change on the phone).
     */
    fun singleObservation(signals: List<Signal>): Boolean {
        val main = signals.filter { !it.type.marker }
        for (i in main.indices) for (j in i + 1 until main.size) if (independent(main[i], main[j])) return false
        return true
    }
}

/** Finds named chains in a set of signals. */
object StoryMatcher {
    class Match(val pattern: Pattern, val steps: List<Signal>)

    /** True when the two signals may be tied together inside [p]: by a shared detail within the window, or by tight timing. */
    fun tied(p: Pattern, a: Signal, b: Signal): Boolean {
        val delta = abs(a.ts - b.ts)
        if (p == StoryPatterns.REPEATED_SITE) return delta <= p.window && RiskLinks.keys(a).any { it in RiskLinks.keys(b) }
        if (delta <= p.window && a.entities.any { it in b.entities }) return true
        return timingOnly(p, a, b, delta)
    }

    fun timingOnly(p: Pattern, a: Signal, b: Signal, delta: Long = abs(a.ts - b.ts), gap: Long = p.gap): Boolean = when {
        p == StoryPatterns.REPEATED_SITE -> false
        a.type.textBorne && b.type.textBorne -> delta <= StoryRules.ORIGIN_WINDOW
        gap > 0 && (StoryRules.rare(a.type) || StoryRules.rare(b.type)) -> delta <= gap
        else -> false
    }

    /** The first chain (in [StoryPatterns.ALL] order) whose every required step is present, each from a different event. */
    fun complete(signals: List<Signal>): Match? {
        val main = signals.filter { !it.type.marker }
        if (main.size < 2) return null
        for (p in StoryPatterns.ALL) assign(p, main)?.let { return Match(p, it) }
        return null
    }

    private fun assign(p: Pattern, main: List<Signal>): List<Signal>? {
        val options = p.required.map { step ->
            main.filter { step.fits(it) }.sortedWith(compareByDescending<Signal> { it.proof }.thenByDescending { it.type.weight }.thenByDescending { it.ts })
        }
        if (options.any { it.isEmpty() }) return null
        fun search(i: Int, chosen: List<Signal>): List<Signal>? {
            if (i == p.required.size) return chosen.takeIf { valid(p, it) }
            for (c in options[i]) {
                if (chosen.any { it.eventId == c.eventId }) continue
                if (p.ordered && chosen.isNotEmpty() && c.ts < chosen.last().ts - StoryRules.SKEW) continue
                if (chosen.isNotEmpty() && abs(c.ts - chosen.first().ts) > p.window) continue
                search(i + 1, chosen + c)?.let { return it }
            }
            return null
        }
        return search(0, emptyList())
    }

    private fun valid(p: Pattern, chosen: List<Signal>): Boolean {
        if (chosen.maxOf { it.ts } - chosen.minOf { it.ts } > p.window) return false
        // A chain made only of "worth a look" findings is still only worth a look.
        if (chosen.none { it.proof }) return false
        // Timing alone cannot identify a different known destination as the link in a message.
        if (p == StoryPatterns.PHISHING) {
            val sites = RiskLinks.keys(chosen[0])
            val observed = RiskLinks.key(chosen[1].subject)
            if (sites.isNotEmpty() && observed != null && observed !in sites) return false
        }
        if (chosen.any { a -> chosen.none { b -> b !== a && tied(p, a, b) } }) return false
        if (!p.sameMessageOk && chosen.none { a -> chosen.any { b -> StoryRules.independent(a, b) } }) return false
        return true
    }

    /** The chain that has started: the one with the most required steps seen. Null when no chain has a first step. */
    fun partial(signals: List<Signal>): Pattern? {
        val main = signals.filter { !it.type.marker }
        var best: Pattern? = null
        var bestCount = 0
        for (p in StoryPatterns.ALL) {
            val filled = p.required.map { step -> main.any { step.fits(it) } }
            // In an ordered chain a later step on its own is not the start of anything.
            if (p.ordered && !filled.first()) continue
            val n = filled.count { it }
            if (n > bestCount) { best = p; bestCount = n }
        }
        return best
    }
}

class StoryEngine(book: StoryBook = StoryBook()) {

    /** A story that has just become an attack in progress, or risen to the critical level. */
    class Alert(val story: Story, val band: Int)

    class Result(
        /** The story the event belongs to; null when the event carried no signal. */
        val story: Story?,
        val alert: Alert? = null,
        /** True when this call changed anything. */
        val changed: Boolean = false,
    )

    private val stories = LinkedHashMap<String, Story>()
    private val byEvent = HashMap<Long, String>()
    private var suppressions: List<Suppression> = book.suppressions
    var seenThroughTs: Long = book.seenThroughTs
        private set
    private var manualSeq = 0

    init { book.stories.forEach { put(it) } }

    private fun put(s: Story) {
        stories[s.id] = s
        s.signals.forEach { byEvent[it.eventId] = s.id }
        s.extraEventIds.forEach { byEvent[it] = s.id }
        s.clearedEventIds.forEach { byEvent[it] = s.id }
    }

    fun snapshot(): StoryBook = StoryBook(stories = stories.values.toList(), suppressions = suppressions, seenThroughTs = seenThroughTs)

    /** Newest change first. */
    fun all(): List<Story> = stories.values.sortedByDescending { it.changedAt }
    fun get(id: String): Story? = stories[id]
    fun storyOfEvent(eventId: Long): Story? = byEvent[eventId]?.let { stories[it] }
    fun suppressions(now: Long): List<Suppression> = suppressions.filter { it.until > now }

    /** Company names from breach alerts that are still open, for the mapper to look for in new messages. */
    fun watchWords(): List<String> = stories.values.asSequence().filter { it.open && it.signals.any { s -> s.type == SignalType.BREACH_HIT } }
        .flatMap { it.entities.asSequence() }.filter { it.startsWith(Entities.BRAND) }.map { it.removePrefix(Entities.BRAND) }.distinct().take(40).toList()

    /**
     * Takes in the signals of one event (all with the same event id and time).
     *
     * @param quiet true when reading history or when the plan does not include attack stories: the story is built and
     *   its alert level is marked as already raised, but nothing is returned to alert on.
     */
    fun ingest(signals: List<Signal>, quiet: Boolean = false): Result {
        if (signals.isEmpty()) return Result(null)
        val eventId = signals.first().eventId
        val ts = signals.first().ts
        // The same event again (history read after a restart): nothing new.
        storyOfEvent(eventId)?.let { return Result(it) }
        seenThroughTs = max(seenThroughTs, ts)

        val lead = signals.firstOrNull { !it.type.marker } ?: signals.first()
        val keys = signals.flatMap { it.entities }.distinct()
        var target: Story? = null
        var link: Link? = null
        for (s in stories.values) {
            if (!s.open || s.manual || s.signals.isEmpty()) continue
            val l = linkTo(s, lead, keys, ts) ?: continue
            val cur = link
            if (cur == null || l.rank > cur.rank || (l.rank == cur.rank && s.lastTs > target!!.lastTs)) { target = s; link = l }
        }

        val base = target ?: Story(id = newId(eventId), firstTs = ts, lastTs = ts, changedAt = ts, title = "",
            notes = listOf(StoryNote(ts, "system", "created from event $eventId")))
        val joined = if (target == null) base else base.copy(
            why = (base.why + link!!.text).takeLast(StoryRules.MAX_WHY),
            notes = capNotes(base.notes + StoryNote(ts, "system", "linked event $eventId: ${link.text}")),
        )
        val (updated, alert) = evaluate(joined.copy(signals = capSignals(joined.signals + signals), changedAt = max(joined.changedAt, ts)), quiet)
        put(updated)
        prune()
        return Result(updated, alert, changed = true)
    }

    /**
     * Reads events that were logged while the engine was not looking (an upgrade, or a restart mid-event). They build
     * state and never alert. Events at or before the last one already read are skipped. Returns how many were taken in.
     */
    fun replay(events: List<List<Signal>>): Int {
        val mark = seenThroughTs
        var n = 0
        for (sig in events.filter { it.isNotEmpty() }.sortedBy { it.first().ts }) {
            if (sig.first().ts <= mark || byEvent.containsKey(sig.first().eventId)) continue
            ingest(sig, quiet = true); n++
        }
        return n
    }

    /** Closes stories that have gone quiet. Returns true when anything changed. */
    fun sweep(now: Long): Boolean {
        var changed = false
        for (s in stories.values.toList()) {
            if (!s.open) continue
            // A story still forming waits as long as its chain allows. An attack in progress that has shown nothing new
            // for a day is over as far as "in progress" goes; later signs start a new story.
            val ttl = if (s.manual) StoryRules.MANUAL_TTL else if (s.state == StoryState.ACTIVE) StoryRules.ACTIVE_TTL else waitFor(s)
            if (now > max(s.lastTs + ttl, s.openUntil)) {
                stories[s.id] = s.copy(state = StoryState.CLOSED, closeReason = CloseReason.EXPIRED, changedAt = max(s.changedAt, s.lastTs + ttl),
                    notes = capNotes(s.notes + StoryNote(now, "system", "closed: no further signs")))
                changed = true
            }
        }
        val live = suppressions.filter { it.until > now }
        if (live.size != suppressions.size) { suppressions = live; changed = true }
        return changed
    }

    /** "Resolved" or "This was me". The second also mutes the same chain about the same number, site or app for 30 days. */
    fun close(id: String, reason: CloseReason, now: Long, actor: String = "user", note: String = ""): Story? {
        val s = stories[id] ?: return null
        if (reason == CloseReason.THIS_WAS_ME) {
            suppressions = suppressions.filter { it.storyId != id && it.until > now } +
                suppressionKeys(s).map { Suppression(it, s.entities, now + StoryRules.SUPPRESS_FOR, id) }
        }
        val label = when (reason) {
            CloseReason.RESOLVED -> "resolved"
            CloseReason.THIS_WAS_ME -> "closed: this was me"
            CloseReason.EXPIRED -> "closed: no further signs"
            CloseReason.CLEARED -> "closed: every sign was cleared"
        }
        val updated = s.copy(state = StoryState.CLOSED, closeReason = reason, changedAt = now, muted = false,
            notes = capNotes(s.notes + StoryNote(now, actor, if (note.isBlank()) label else "$label: $note")))
        stories[id] = updated
        return updated
    }

    /** Opens a closed story again (and takes back its "this was me"). It never alerts a second time for a level already raised. */
    fun reopen(id: String, now: Long, actor: String = "user"): Story? {
        val s = stories[id] ?: return null
        if (s.open) return s
        suppressions = suppressions.filter { it.storyId != id }
        val opened = s.copy(state = StoryState.FORMING, closeReason = null, changedAt = now, openUntil = now + StoryRules.ACTIVE_TTL,
            notes = capNotes(s.notes + StoryNote(now, actor, "reopened")))
        val updated = if (opened.signals.isEmpty()) opened else evaluate(opened, quiet = true).first.copy(changedAt = now)
        stories[id] = updated
        return updated
    }

    /**
     * The person gave the all-clear for the finding behind one event, on that finding's own screen: they confirmed a
     * payee request was real, said a change to the phone was their own doing, or marked a message "not a scam". That
     * sign leaves its story and the story is judged again on what is left, from the start: an attack in progress stays
     * one only if the remaining signs still add up to it. This never alerts. A story left with nothing is closed.
     *
     * Returns the story as it is now, or null when the event is in no story (or only in a record opened by hand).
     */
    fun retract(eventId: Long, now: Long, actor: String = "user"): Story? {
        val s = storyOfEvent(eventId) ?: return null
        if (s.manual || s.signals.none { it.eventId == eventId }) return null
        val rest = s.signals.filter { it.eventId != eventId }
        val cleared = (s.clearedEventIds + eventId).distinct().takeLast(StoryRules.MAX_SIGNALS)
        val notes = capNotes(s.notes + StoryNote(now, actor, "a sign was removed: the owner said it was fine (event $eventId)"))
        val updated = if (rest.isEmpty()) {
            s.copy(
                state = StoryState.CLOSED, closeReason = if (s.open) CloseReason.CLEARED else s.closeReason, signals = emptyList(),
                score = 0, band = if (s.open) 0 else s.band, pattern = null, forming = null, muted = false, actions = emptyList(),
                changedAt = now, clearedEventIds = cleared, notes = notes,
            )
        } else {
            // An open story starts again from "forming" with no level raised, so that what is left decides what it is,
            // and a later, separate sign can alert again. A closed story stays closed; only its contents change.
            val base = if (s.open) s.copy(signals = rest, state = StoryState.FORMING, band = 0) else s.copy(signals = rest)
            evaluate(base, quiet = true).first.copy(changedAt = now, clearedEventIds = cleared, notes = notes)
        }
        stories[s.id] = updated
        return updated
    }

    fun addNote(id: String, now: Long, actor: String, text: String): Story? {
        val s = stories[id] ?: return null
        val updated = s.copy(changedAt = now, notes = capNotes(s.notes + StoryNote(now, actor, text)))
        stories[id] = updated
        return updated
    }

    /** A record opened by hand from chosen events. It is listed, never scored and never alerts. */
    fun createManual(title: String, eventIds: List<Long>, indicators: List<String>, severity: Int, explanation: String, now: Long): Story {
        val s = Story(id = "inc-m" + now.toString(36) + (manualSeq++).toString(36), firstTs = now, lastTs = now, changedAt = now,
            title = title, summary = explanation, entities = indicators.distinct().take(StoryRules.MAX_ENTITIES),
            extraEventIds = eventIds.distinct(), baseSeverity = severity, manual = true,
            why = listOf(explanation), notes = listOf(StoryNote(now, "analyst", "manual creation")))
        put(s)
        prune()
        return s
    }

    // ── Linking ────────────────────────────────────────────────────────────────────────────────────────────────

    private class Link(val rank: Int, val text: String)

    private fun linkTo(s: Story, lead: Signal, keys: List<String>, ts: Long): Link? {
        val shared = keys.filter { it in s.entities }
        var best: Link? = null
        // How far the event is from the story in time; 0 when it falls inside it. Stale events never join.
        val distance = if (ts < s.firstTs) s.firstTs - ts else if (ts > s.lastTs) ts - s.lastTs else 0L
        if (shared.isNotEmpty() && distance <= StoryRules.ENTITY_WINDOW) best = Link(2, "Linked by ${Entities.describe(shared.first())}")
        if (lead.type.marker) return best
        for (p in StoryPatterns.ALL) {
            val mine = p.stepsFor(lead)
            if (mine.isEmpty()) continue
            for (other in s.signals) {
                if (other.type.marker || other.eventId == lead.eventId) continue
                val delta = abs(ts - other.ts)
                for (theirStep in p.requiredFor(other)) for (myStep in mine) {
                    // The new sign has to be a different step from the one already there; a second copy of a step adds nothing.
                    if (myStep === theirStep) continue
                    if (p.ordered && !inOrder(p, myStep, theirStep, ts, other.ts)) continue
                    // An optional step is extra weight on a chain. On timing alone it may only join one that is already complete.
                    val optional = myStep !in p.required
                    val l = when {
                        shared.isNotEmpty() && delta <= p.window -> Link(3, "Linked by ${Entities.describe(shared.first())}")
                        (!optional || s.pattern == p.id) && StoryMatcher.timingOnly(p, lead, other, delta, if (optional) p.optionalGap else p.gap) ->
                            Link(1, "It came ${StoryText.duration(delta)} ${if (ts >= other.ts) "after" else "before"} ${StoryText.phrase(other)}")
                        else -> null
                    } ?: continue
                    if (best == null || l.rank > best.rank) best = l
                }
            }
        }
        return best
    }

    /** In an ordered chain, a later step may not come before an earlier one (allowing for two detectors logging at once). */
    private fun inOrder(p: Pattern, mine: Step, theirs: Step, myTs: Long, theirTs: Long): Boolean {
        val i = p.required.indexOf(mine)
        val j = p.required.indexOf(theirs)
        if (i < 0 || j < 0) return true   // an optional step can come at any point
        return if (i > j) myTs >= theirTs - StoryRules.SKEW else myTs <= theirTs + StoryRules.SKEW
    }

    // ── Scoring and state ──────────────────────────────────────────────────────────────────────────────────────

    private fun evaluate(s: Story, quiet: Boolean): Pair<Story, Alert?> {
        val signals = s.signals
        val first = signals.minOf { it.ts }
        val last = signals.maxOf { it.ts }
        val entities = signals.flatMap { it.entities }.distinct().take(StoryRules.MAX_ENTITIES)
        val match = StoryMatcher.complete(signals)
        val partial = if (match == null) StoryMatcher.partial(signals) else null
        val score = StoryRules.score(signals, match != null)

        val main = signals.filter { !it.type.marker }
        // The hard rules. One signal never alerts; copies of one signal never alert; "worth a look" findings alone never
        // alert; and one message read by several detectors never alerts, even when it completes a chain by itself
        // (the message alert plus the trusted-payee check on the same text). The story is still built and named, so the
        // next separate sign finds it.
        val twoKinds = main.any { a -> main.any { b -> a.type != b.type && StoryRules.independent(a, b) } }
        val eligible = main.any { it.proof } && (match != null || twoKinds) && !StoryRules.singleObservation(signals)
        val wouldAlert = eligible && score >= StoryRules.ACTIVE_MIN
        val alreadyActive = s.state == StoryState.ACTIVE
        val muted = !alreadyActive && wouldAlert && suppressed(match?.pattern?.id ?: StoryRules.GENERIC, entities, last)
        val state = when {
            s.state == StoryState.CLOSED -> StoryState.CLOSED
            alreadyActive || (wouldAlert && !muted) -> StoryState.ACTIVE
            else -> StoryState.FORMING
        }
        val level = if (state == StoryState.ACTIVE) (if (score >= StoryRules.CRITICAL_MIN) 2 else 1) else 0
        val text = StoryText.describe(signals, match, entities)
        var updated = s.copy(
            state = state, firstTs = first, lastTs = last, title = text.title, summary = text.summary, actions = text.actions,
            pattern = match?.pattern?.id, forming = partial?.id, score = score, band = max(s.band, level), muted = muted, entities = entities,
        )
        if (state == StoryState.ACTIVE && !alreadyActive)
            updated = updated.copy(notes = capNotes(updated.notes + StoryNote(last, "system", "attack in progress (score $score)")))
        val alert = if (level > s.band && !quiet) Alert(updated, level) else null
        return updated to alert
    }

    /**
     * What "this was me" covers. For a complete chain: that chain. For a story still forming: the chain it had started
     * and the plain "same number, site or app" link, so the same things do not alert once one more sign arrives.
     */
    private fun suppressionKeys(s: Story): List<String> = s.pattern?.let { listOf(it) } ?: listOfNotNull(s.forming, StoryRules.GENERIC)

    private fun suppressed(pattern: String, entities: List<String>, at: Long): Boolean = suppressions.any {
        it.until > at && it.pattern == pattern && (if (it.entities.isEmpty()) entities.isEmpty() else it.entities.any { e -> e in entities })
    }

    /** How long a story may wait for its next sign: the longest window of any chain it has started, or the plain link window. */
    private fun waitFor(s: Story): Long {
        var wait = StoryRules.ENTITY_WINDOW
        val main = s.signals.filter { !it.type.marker }
        for (p in StoryPatterns.ALL) {
            val filled = p.required.map { step -> main.any { step.fits(it) } }
            if (filled.none { it }) continue
            // Nothing can follow the last step of an ordered chain on its own.
            if (p.ordered && !filled.dropLast(1).any { it }) continue
            wait = max(wait, if (s.entities.isNotEmpty()) p.window else p.gap)
        }
        return wait
    }

    // ── Limits ─────────────────────────────────────────────────────────────────────────────────────────────────

    private fun newId(eventId: Long): String {
        val base = "inc-" + java.lang.Long.toUnsignedString(eventId, 36)
        var id = base
        var n = 1
        while (stories.containsKey(id)) id = "$base-${n++}"
        return id
    }

    private fun capNotes(notes: List<StoryNote>): List<StoryNote> =
        if (notes.size <= StoryRules.MAX_NOTES) notes else notes.take(1) + notes.takeLast(StoryRules.MAX_NOTES - 1)

    /** Keeps a long-running story bounded: repeats of a kind go first, oldest first; one of each kind always stays. */
    private fun capSignals(signals: List<Signal>): List<Signal> {
        if (signals.size <= StoryRules.MAX_SIGNALS) return signals
        val list = signals.sortedBy { it.ts }.toMutableList()
        while (list.size > StoryRules.MAX_SIGNALS) {
            val counts = list.groupingBy { it.type }.eachCount()
            val drop = list.indexOfFirst { counts.getValue(it.type) > 1 && !it.proof }.takeIf { it >= 0 }
                ?: list.indexOfFirst { counts.getValue(it.type) > 1 }.takeIf { it >= 0 } ?: 0
            list.removeAt(drop)
        }
        return list
    }

    /**
     * Keeps the newest [StoryRules.MAX_STORIES]. Closed single-event records go first, then other closed ones, then
     * quiet open ones; an attack in progress is dropped only if there is nothing else left to drop.
     */
    private fun prune() {
        if (stories.size <= StoryRules.MAX_STORIES) return
        fun rank(s: Story) = when {
            !s.open && !s.wasActive && s.eventIds.size <= 1 -> 0
            !s.open -> 1
            s.state == StoryState.FORMING -> 2
            else -> 3
        }
        val order = stories.values.sortedWith(compareBy<Story> { rank(it) }.thenBy { it.changedAt })
        for (s in order.take(stories.size - StoryRules.MAX_STORIES)) {
            stories.remove(s.id)
            s.signals.forEach { byEvent.remove(it.eventId) }
            s.extraEventIds.forEach { byEvent.remove(it) }
            s.clearedEventIds.forEach { byEvent.remove(it) }
        }
    }
}
