package app.vigil.security.baseline

import app.vigil.security.core.Severity

/**
 * Learns what is normal on this phone and turns what changes into reviewable entries. Pure Kotlin: state in, state out,
 * no Android, no clock of its own, no storage. [Baseline] feeds it observations from [BaselineCollector] and saves the
 * state it returns.
 *
 * Rules it keeps:
 *  - The first snapshot of a facet is silent. Critical facets are watched from then on; the app lists learn first
 *    ([Policy.LEARN_MIN_MS] and [Policy.LEARN_MIN_OBSERVATIONS]) and only keep HIGH findings until they are done.
 *  - A facet that could not be read is left exactly as it was. Nothing is ever inferred from a failed read.
 *  - Vigil's own package is never drift.
 *  - A system update takes in changes to built-in apps without flagging them.
 *  - Many lower-rated changes at once are one entry. HIGH findings always stand alone.
 *  - A locked list flags every addition at HIGH, whatever else is true about it.
 *  - Undoing a flagged change is never a new finding: when a value goes back to what it was before the change Vigil
 *    flagged, the flagged entry closes as "reverted" and the way back is a history note only.
 *
 * @param own Vigil's package name on this phone.
 * @param timeText how a time is written in the texts shown to the person.
 */
class BaselineEngine(private val own: String, private val timeText: (Long) -> String = Texts::defaultTime) {

    data class Changed(val old: Item, val new: Item, val attrs: List<String>)
    data class Diff(val added: List<Item>, val removed: List<Item>, val changed: List<Changed>) {
        val isEmpty: Boolean get() = added.isEmpty() && removed.isEmpty() && changed.isEmpty()
    }

    /**
     * Compares two snapshots of one facet. Only tracked attributes count as a change. A single-value item that is
     * missing from the new snapshot was not read this time, so it is not reported as removed.
     */
    fun diff(facet: Facet, old: List<Item>, new: List<Item>): Diff {
        val before = old.associateBy { it.key }
        val after = new.associateBy { it.key }
        val tracked = Policy.tracked(facet)
        return Diff(
            added = new.filter { it.key !in before },
            removed = old.filter { it.key !in after && !it.attrs.containsKey(Attr.VALUE) },
            changed = new.mapNotNull { n ->
                val o = before[n.key] ?: return@mapNotNull null
                val attrs = tracked.filter { o.attr(it) != n.attr(it) }
                if (attrs.isEmpty()) null else Changed(o, n, attrs)
            },
        )
    }

    private class Cand(val change: Change, val old: Item?, val item: Item, val attrs: List<String>, val rating: Rating)

    fun observe(state: BaselineState, obs: Observation): Outcome {
        val now = obs.at
        val facets = LinkedHashMap(state.facets)
        val drifts = ArrayList(state.drifts)
        var seq = state.seq
        val created = HashSet<String>()
        val closed = HashSet<String>()
        var learned = 0
        var absorbed = 0
        val systemUpdated = state.fingerprint.isNotEmpty() && obs.fingerprint.isNotEmpty() && state.fingerprint != obs.fingerprint

        for (facet in Facet.entries) {
            val reading = obs.readings[facet] ?: continue
            val prev = facets[facet.key] ?: FacetState(facet.key)
            if (reading is Reading.Unavailable) {
                facets[facet.key] = prev.copy(available = false, unavailableReason = reading.reason.take(Limits.MAX_ATTR_VALUE))
                continue
            }
            val read = (reading as Reading.Ok)
            var items = clean(read.items)
            if (items.size > Limits.MAX_ITEMS_PER_FACET) {
                facets[facet.key] = prev.copy(available = false, unavailableReason = "There are too many items here for ShieldLark to track.")
                continue
            }
            val note = read.note.take(Limits.MAX_ATTR_VALUE)

            if (prev.firstAt == 0L) {
                // First snapshot: everything on the phone right now is what "normal" starts from. Nothing is flagged.
                val status = if (facet.critical) FacetStatus.ESTABLISHED else FacetStatus.LEARNING
                var allowed = prev.allowed
                if (prev.locked) {
                    // Only after a re-learn: the lock now covers what is there, except what the person said was not theirs.
                    val rejected = drifts.filter { it.facet == facet.key && it.status == DriftStatus.REJECTED }.flatMap { keysOf(it) }.toSet()
                    allowed = (prev.allowed + items.filter { it.key !in rejected }.map { it.identity }).distinct().take(Limits.MAX_ITEMS_PER_FACET)
                }
                closeLive(drifts, facet, items.associateBy { it.key }, now, closed, HashSet())
                facets[facet.key] = prev.copy(
                    status = status, firstAt = now, observations = 1, lastAt = now,
                    establishedAt = if (status == FacetStatus.ESTABLISHED) now else 0L,
                    items = items, available = true, unavailableReason = "", note = note, fingerprint = obs.fingerprint, shape = obs.shape, allowed = allowed,
                )
                continue
            }
            if (items.isEmpty() && prev.items.size > Policy.EMPTY_GUARD) {
                facets[facet.key] = prev.copy(available = false, unavailableReason = "The last read came back empty, so ShieldLark kept what it already knew.")
                continue
            }
            // Single-value items that were not read this time keep their last known value.
            val seen = items.map { it.key }.toSet()
            val carried = prev.items.filter { it.attrs.containsKey(Attr.VALUE) && it.key !in seen }
            if (carried.isNotEmpty()) items = (items + carried).sortedBy { it.key }

            val revertedKeys = HashSet<String>()
            val closedKeys = closeLive(drifts, facet, items.associateBy { it.key }, now, closed, revertedKeys)
            if (prev.shape != obs.shape) {
                // A Vigil update changed how this facet is read. Old and new snapshots are not comparable, so the new
                // one simply replaces the old. A locked list keeps covering what it covered: everything that is there
                // and not waiting for a decision.
                val pending = drifts.filter { it.facet == facet.key && it.live }.flatMap { keysOf(it) }.toSet()
                facets[facet.key] = prev.copy(
                    observations = minOf(prev.observations + 1, MAX_COUNT), lastAt = now, items = items, available = true, unavailableReason = "",
                    note = note, fingerprint = obs.fingerprint.ifEmpty { prev.fingerprint }, shape = obs.shape,
                    allowed = if (prev.locked) items.filter { it.key !in pending }.map { it.identity } else prev.allowed,
                )
                continue
            }
            val d = diff(facet, prev.items, items)
            val facetUpdated = prev.fingerprint.isNotEmpty() && obs.fingerprint.isNotEmpty() && prev.fingerprint != obs.fingerprint
            val lock = if (prev.locked) prev.allowed.toSet() else null

            val cands = ArrayList<Cand>()
            val firstSeen = ArrayList<String>()
            fun consider(change: Change, old: Item?, new: Item?, attrs: List<String>) {
                val item = new ?: old ?: return
                // A setting Vigil reads for the first time (a newer Android made it readable) has no "before" to
                // compare with, so like any first snapshot it is taken in without a word.
                if (change == Change.ADDED && item.attrs.containsKey(Attr.VALUE)) { firstSeen += item.identity; return }
                var rating = Policy.rate(facet, change, old, new, attrs, lock, own) ?: return
                // The entry that was waiting on this item already says it is gone; a second line would only repeat it.
                if (change == Change.REMOVED && item.key in closedKeys) return
                // The person undid a change Vigil had flagged (switched the texting app back, put their own DNS server
                // back): the flagged entry just closed as "reverted". The way back is what Vigil's own advice asks for,
                // so it is a history note, never a new finding, a notification or a security event. The one exception
                // is a value that was itself flagged earlier and never accepted: going "back" to that is not going
                // back to normal, and it is rated like any other change.
                if (change == Change.CHANGED && item.key in revertedKeys && rating.severity > Severity.INFO && !flaggedBefore(drifts, facet, item)) {
                    rating = Rating(Severity.INFO, Policy.WHY_REVERTED)
                    // A locked list covers the value it went back to, as it did before the flagged change.
                    if (lock != null) firstSeen += item.identity
                }
                val lockHit = rating.why == "locked"
                if (!lockHit && facetUpdated && item.isSystem) { absorbed++; return }
                if (!lockHit && prev.status == FacetStatus.LEARNING && rating.severity < Severity.HIGH) { learned++; return }
                cands += Cand(change, old, item, attrs, rating)
            }
            d.added.forEach { consider(Change.ADDED, null, it, emptyList()) }
            d.changed.forEach { consider(Change.CHANGED, it.old, it.new, it.attrs) }
            d.removed.forEach { consider(Change.REMOVED, it, null, emptyList()) }

            val since = prev.lastAt
            for (c in cands.filter { it.rating.severity >= Severity.HIGH }) {
                val entry = single("d${++seq}", facet, c, now, since, obs)
                drifts.add(0, entry); created += entry.id
            }
            val classes = listOf(
                GROUP_REVIEW to cands.filter { it.rating.severity == Severity.LOW || it.rating.severity == Severity.MEDIUM },
                GROUP_ROUTINE to cands.filter { it.rating.severity == Severity.INFO },
            )
            for ((cls, list) in classes) {
                if (list.isEmpty()) continue
                val open = drifts.indexOfFirst {
                    it.facet == facet.key && it.group == cls && it.status == DriftStatus.OPEN && now - it.lastAt in 0..Policy.BURST_WINDOW_MS
                }
                when {
                    open >= 0 -> drifts[open] = extend(drifts[open], facet, list, now)
                    list.size >= Policy.BURST_MIN -> {
                        val entry = group("d${++seq}", facet, cls, list, now, since, obs.reason)
                        drifts.add(0, entry); created += entry.id
                    }
                    else -> for (c in list) {
                        val entry = single("d${++seq}", facet, c, now, since, obs)
                        drifts.add(0, entry); created += entry.id
                    }
                }
            }

            val count = prev.observations + 1
            val done = prev.status == FacetStatus.LEARNING && count >= Policy.LEARN_MIN_OBSERVATIONS && now - prev.firstAt >= Policy.LEARN_MIN_MS
            facets[facet.key] = prev.copy(
                status = if (done) FacetStatus.ESTABLISHED else prev.status,
                establishedAt = if (done) now else prev.establishedAt,
                observations = minOf(count, MAX_COUNT), lastAt = now, items = items,
                available = true, unavailableReason = "", note = note,
                fingerprint = obs.fingerprint.ifEmpty { prev.fingerprint },
                allowed = if (prev.locked && firstSeen.isNotEmpty()) (prev.allowed + firstSeen).distinct() else prev.allowed,
            )
        }

        if (systemUpdated || absorbed > 0) {
            val i = drifts.indexOfFirst { it.why == WHY_SYSTEM_UPDATE && now - it.firstAt in 0..SYSTEM_NOTE_WINDOW_MS }
            if (i >= 0) {
                val total = (drifts[i].after[COUNT]?.toIntOrNull() ?: 0) + absorbed
                drifts[i] = drifts[i].copy(after = mapOf(COUNT to total.toString()), detail = Texts.systemUpdateDetail(drifts[i].firstAt, total, timeText), lastAt = now)
            } else {
                val entry = Drift(
                    id = "d${++seq}", facet = Facet.APPS.key, change = Change.CHANGED, severity = Severity.INFO, key = "", label = "Android",
                    title = "Android was updated", detail = Texts.systemUpdateDetail(now, absorbed, timeText), summary = "Built-in apps were learned again without flagging them.",
                    why = WHY_SYSTEM_UPDATE, after = mapOf(COUNT to absorbed.toString()), firstAt = now, sinceAt = state.lastCheckAt, trigger = obs.reason,
                    status = DriftStatus.APPROVED, resolution = WHY_SYSTEM_UPDATE,
                )
                drifts.add(0, entry); created += entry.id
            }
        }

        val next = state.copy(
            facets = facets, drifts = trim(drifts, now), fingerprint = obs.fingerprint.ifEmpty { state.fingerprint },
            lastCheckAt = now, lastReason = obs.reason, seq = seq,
        )
        return Outcome(
            state = next,
            created = next.drifts.filter { it.id in created },
            closed = next.drifts.filter { it.id in closed },
            announce = pendingAnnouncements(next),
            learned = learned, systemAbsorbed = absorbed,
        )
    }

    /** Entries whose security event has not been written yet (also after a restart between finding and writing). */
    fun pendingAnnouncements(state: BaselineState): List<Drift> =
        state.drifts.filter { it.status == DriftStatus.OPEN && it.severity >= Severity.MEDIUM && !it.announced }

    fun markAnnounced(state: BaselineState, id: String, eventId: Long, alerted: Boolean): BaselineState =
        state.copy(drifts = state.drifts.map { if (it.id == id) it.copy(announced = true, eventId = if (eventId != 0L) eventId else it.eventId, alerted = it.alerted || alerted) else it })

    /** "This was me": the item becomes part of what is normal (and of the locked list, when the facet is locked). */
    fun approve(state: BaselineState, id: String, now: Long): BaselineState {
        val d = state.drifts.firstOrNull { it.id == id } ?: return state
        if (d.status != DriftStatus.OPEN && d.status != DriftStatus.REJECTED) return state
        var facets = state.facets
        val f = facets[d.facet]
        if (f != null && f.locked) {
            val keys = keysOf(d).toSet()
            val ids = f.items.filter { it.key in keys }.map { it.identity }
            facets = facets + (d.facet to f.copy(allowed = (f.allowed + ids).distinct().take(Limits.MAX_ITEMS_PER_FACET)))
        }
        return state.copy(facets = facets, drifts = state.drifts.map {
            if (it.id == id) it.copy(status = DriftStatus.APPROVED, resolution = "me", decidedAt = now, severity = it.raisedFrom ?: it.severity, raisedFrom = null) else it
        })
    }

    /**
     * "Not me": the owner says they did not do this, which is stronger evidence than any rule, so the entry is rated
     * at least HIGH and stays flagged until the thing is no longer on the phone.
     */
    fun reject(state: BaselineState, id: String, now: Long): BaselineState {
        val d = state.drifts.firstOrNull { it.id == id } ?: return state
        if (d.status != DriftStatus.OPEN && d.status != DriftStatus.APPROVED) return state
        if (d.why == WHY_SYSTEM_UPDATE) return state
        var facets = state.facets
        val f = facets[d.facet]
        if (f != null && f.locked) {
            val keys = keysOf(d).toSet()
            val ids = f.items.filter { it.key in keys }.map { it.identity }.toSet()
            facets = facets + (d.facet to f.copy(allowed = f.allowed.filter { it !in ids }))
        }
        return state.copy(facets = facets, drifts = state.drifts.map {
            if (it.id != id) it
            else if (it.severity < Severity.HIGH) it.copy(status = DriftStatus.REJECTED, resolution = "not_me", decidedAt = now, severity = Severity.HIGH, raisedFrom = it.severity)
            else it.copy(status = DriftStatus.REJECTED, resolution = "not_me", decidedAt = now)
        })
    }

    /**
     * Declares the facet's list as it stands: later additions are HIGH. Items still waiting for a decision are left
     * off the list on purpose, so locking can never quietly accept something that was just flagged.
     */
    fun lock(state: BaselineState, facet: Facet, now: Long): BaselineState {
        val f = state.facets[facet.key] ?: return state
        if (!facet.critical || f.firstAt == 0L) return state
        val pending = state.drifts.filter { it.facet == facet.key && it.live }.flatMap { keysOf(it) }.toSet()
        val allowed = f.items.filter { it.key !in pending }.map { it.identity }
        return state.copy(facets = state.facets + (facet.key to f.copy(locked = true, lockedAt = now, allowed = allowed)))
    }

    fun unlock(state: BaselineState, facet: Facet): BaselineState {
        val f = state.facets[facet.key] ?: return state
        return state.copy(facets = state.facets + (facet.key to f.copy(locked = false, lockedAt = 0L, allowed = emptyList())))
    }

    /**
     * Start over: the next snapshot of every facet is the new normal. Undecided entries are accepted with it; anything
     * the person marked "Not me" stays flagged, because re-learning must not undo what they told us.
     */
    fun relearn(state: BaselineState, now: Long): BaselineState = state.copy(
        care = state.care?.let { CareHistory() },
        activity = state.activity?.let { ActivityProfile() },
        facets = state.facets.mapValues { (_, f) ->
            f.copy(status = FacetStatus.LEARNING, firstAt = 0L, observations = 0, lastAt = 0L, establishedAt = 0L, items = emptyList(), fingerprint = "", note = "")
        },
        drifts = state.drifts.map {
            if (it.status == DriftStatus.OPEN) it.copy(status = DriftStatus.APPROVED, resolution = "relearn", decidedAt = now) else it
        },
    )

    /** The person looked at what was learned and wants every change reported from now on. */
    fun establish(state: BaselineState, now: Long): BaselineState = state.copy(
        facets = state.facets.mapValues { (_, f) ->
            if (f.status == FacetStatus.LEARNING && f.firstAt != 0L) f.copy(status = FacetStatus.ESTABLISHED, establishedAt = now) else f
        },
    )

    /** Undecided and serious first, then what the person rejected; most serious and newest on top. */
    fun needsReview(state: BaselineState): List<Drift> =
        state.drifts.filter { it.live }.sortedWith(compareByDescending<Drift> { it.severity }.thenByDescending { it.lastAt })

    /** What was decided, closed or noted at LOW: the history worth reading. Routine notes are listed separately. */
    fun recent(state: BaselineState, limit: Int = 40): List<Drift> =
        state.drifts.filter { !it.live && !it.routine }.sortedByDescending { maxOf(it.lastAt, it.decidedAt, it.closedAt) }.take(limit)

    /** Store installs and updates, and removals: recorded, with nothing to do. */
    fun routine(state: BaselineState, limit: Int = 40): List<Drift> =
        state.drifts.filter { !it.live && it.routine }.sortedByDescending { it.lastAt }.take(limit)

    fun summary(state: BaselineState): Summary {
        val all = Facet.entries.map { state.facet(it) }
        val read = all.filter { it.firstAt != 0L }
        val learning = read.filter { it.status == FacetStatus.LEARNING }
        return Summary(
            everChecked = state.lastCheckAt != 0L,
            watchedItems = read.sumOf { it.items.size },
            facetsRead = read.size,
            facetsUnavailable = all.count { !it.available },
            learning = learning.isNotEmpty(),
            learningEndsAt = learning.maxOfOrNull { it.firstAt + Policy.LEARN_MIN_MS } ?: 0L,
            needsReview = state.drifts.count { it.live },
            lockedFacets = all.count { it.locked },
        )
    }

    // ---- internals ----

    /** Drops Vigil's own entries, bounds every field, and removes duplicates. Sorted so equal snapshots compare equal. */
    private fun clean(items: List<Item>): List<Item> {
        val out = LinkedHashMap<String, Item>()
        for (raw in items) {
            if (raw.key.isBlank()) continue
            if (own.isNotEmpty()) {
                val single = raw.attrs.containsKey(Attr.VALUE)
                if (!single && raw.pkg == own) continue
                if (raw.key == own || raw.key.startsWith("$own/") || raw.key == Policy.VPN_APP_PREFIX + own) continue
            }
            val key = raw.key.take(Limits.MAX_KEY)
            if (key in out) continue
            out[key] = Item(
                key = key,
                label = raw.label.ifBlank { raw.key }.take(Limits.MAX_LABEL),
                pkg = raw.pkg.take(Limits.MAX_KEY),
                attrs = raw.attrs.entries.take(Limits.MAX_ATTRS).associate { it.key.take(40) to it.value.take(Limits.MAX_ATTR_VALUE) },
            )
        }
        return out.values.sortedBy { it.key }
    }

    private fun keysOf(d: Drift): List<String> = if (d.group.isNotEmpty()) d.members.map { it.key } else listOf(d.key)

    /**
     * Closes the live entries of [facet] whose subject left, went back, or changed again. Returns the keys those
     * entries now account for, so the same departure is not written a second time as a "removed" line.
     */
    private fun closeLive(
        drifts: MutableList<Drift>, facet: Facet, after: Map<String, Item>, now: Long, closed: MutableSet<String>,
        /** Filled with the keys whose flagged change was undone: the item is back to what it was before. */
        reverted: MutableSet<String>,
    ): Set<String> {
        val keys = HashSet<String>()
        for (i in drifts.indices) {
            val d = drifts[i]
            if (d.facet != facet.key || !d.live) continue
            val updated = recheck(d, after, now)
            if (updated == d) continue
            drifts[i] = updated
            if (updated.status == DriftStatus.GONE && updated.resolution == RESOLVED_REVERTED) reverted += d.key
            if (updated.status == DriftStatus.GONE) { closed += updated.id; keys += keysOf(d) }
            // A grouped entry that stays open still records which of its members left.
            else keys += updated.members.filter { it.gone }.map { it.key } - d.members.filter { it.gone }.map { it.key }.toSet()
        }
        return keys
    }

    private fun recheck(d: Drift, after: Map<String, Item>, now: Long): Drift {
        if (d.group.isNotEmpty()) {
            val members = d.members.map { m -> if (m.gone || (m.change != Change.REMOVED && m.key in after)) m else m.copy(gone = true) }
            // Members that did not fit in the list cannot be re-checked, so such an entry is never closed for the person.
            return if (members.all { it.gone } && d.more == 0) d.copy(members = members, status = DriftStatus.GONE, resolution = "gone", closedAt = now)
            else d.copy(members = members)
        }
        val item = after[d.key] ?: return d.copy(status = DriftStatus.GONE, resolution = "gone", closedAt = now)
        if (d.after.isEmpty() || matches(d.after, item)) return d
        val back = d.before.isNotEmpty() && matches(d.before, item)
        return d.copy(status = DriftStatus.GONE, resolution = if (back) RESOLVED_REVERTED else "replaced", closedAt = now)
    }

    /**
     * Whether [item] has the recorded [values]. An app's version number moves with every update, so it is compared only
     * when it is all that was recorded. Otherwise a copy signed by someone else would stop being "still there" the
     * moment it updated itself, and the real app put back by the person would not count as "back" because it is newer.
     */
    private fun matches(values: Map<String, String>, item: Item): Boolean {
        val keys = if (values.keys.any { it != Attr.VERSION }) values.keys.filter { it != Attr.VERSION } else values.keys
        return keys.all { item.attr(it) == values[it] }
    }

    /**
     * True when [item] as it is now was flagged before (MEDIUM or higher, or marked "Not me") and the person never
     * said it was theirs. Such a value is not "what was normal", whatever came between.
     */
    private fun flaggedBefore(drifts: List<Drift>, facet: Facet, item: Item): Boolean = drifts.any { d ->
        d.facet == facet.key && d.group.isEmpty() && d.key == item.key && d.change != Change.REMOVED &&
            d.status != DriftStatus.APPROVED && maxOf(d.severity, d.raisedFrom ?: Severity.INFO) >= Severity.MEDIUM &&
            d.after.isNotEmpty() && matches(d.after, item)
    }

    private fun single(id: String, facet: Facet, c: Cand, now: Long, since: Long, obs: Observation): Drift {
        val trigger = obs.reason
        val removed = c.change == Change.REMOVED
        val after = when {
            c.change == Change.CHANGED -> c.attrs.associateWith { c.item.attr(it) }
            c.change == Change.ADDED && c.item.attrs.containsKey(Attr.VALUE) -> mapOf(Attr.VALUE to c.item.attr(Attr.VALUE))
            else -> emptyMap()
        }
        return Drift(
            id = id, facet = facet.key, change = c.change, severity = c.rating.severity, key = c.item.key, label = c.item.label, pkg = c.item.pkg,
            title = Texts.title(facet, c.change, c.rating.why, c.old, c.item, c.attrs),
            detail = Texts.detail(facet, c.change, c.rating, c.old, c.item, c.attrs, now, since, trigger, obs.callEndedAt, timeText),
            summary = Texts.alertText(facet, c.change, c.rating.why, c.old, c.item),
            why = c.rating.why,
            before = if (c.change == Change.CHANGED) c.attrs.associateWith { c.old?.attr(it).orEmpty() } else emptyMap(),
            after = after,
            firstAt = now, sinceAt = since, trigger = trigger,
            status = if (removed) DriftStatus.GONE else DriftStatus.OPEN,
            resolution = if (removed) "removed" else "",
            closedAt = if (removed) now else 0L,
        )
    }

    private fun member(facet: Facet, c: Cand) =
        Member(c.item.key, c.item.label, c.item.pkg, c.change, c.rating.severity, Texts.memberNote(facet, c.change, c.rating.why))

    private fun group(id: String, facet: Facet, cls: String, list: List<Cand>, now: Long, since: Long, trigger: String): Drift =
        grouped(
            Drift(id = id, facet = facet.key, change = Change.CHANGED, severity = Severity.INFO, key = "", label = "", title = "", detail = "",
                why = WHY_BURST, firstAt = now, sinceAt = since, trigger = trigger, group = cls),
            facet, list.map { member(facet, it) }, 0, now,
        )

    /** Adds what arrived shortly after to an entry that is already open, instead of starting a new one. */
    private fun extend(d: Drift, facet: Facet, list: List<Cand>, now: Long): Drift {
        val known = d.members.map { it.key to it.change }.toSet()
        val fresh = list.map { member(facet, it) }.filter { (it.key to it.change) !in known }
        return grouped(d, facet, d.members + fresh, d.more, now)
    }

    private fun grouped(d: Drift, facet: Facet, all: List<Member>, moreBefore: Int, now: Long): Drift {
        // The most serious members are the ones kept when the list is too long to store.
        val shown = all.sortedWith(compareByDescending<Member> { it.severity }.thenBy { it.label.lowercase() }).take(Limits.MAX_MEMBERS)
        val more = moreBefore + (all.size - shown.size)
        val change = when {
            shown.any { it.change == Change.ADDED } -> Change.ADDED
            shown.any { it.change == Change.CHANGED } -> Change.CHANGED
            else -> Change.REMOVED
        }
        val severity = maxOf(d.severity, shown.maxOfOrNull { it.severity } ?: Severity.INFO)
        return d.copy(
            change = change, severity = severity, label = Texts.countNoun(facet, shown.size + more),
            title = Texts.groupTitle(facet, shown, more),
            detail = Texts.groupDetail(facet, shown, more, d.group == GROUP_REVIEW, d.firstAt, d.sinceAt, timeText),
            summary = "${Texts.facetTitle(facet)}: ${shown.size + more} changes found together.",
            lastAt = now, members = shown, more = more,
        )
    }

    /**
     * Keeps the list bounded. Live entries are kept longest, then the history of what was decided or closed, and
     * routine notes (which arrive every time an app updates) only fill what is left, up to their own cap.
     */
    private fun trim(drifts: List<Drift>, now: Long): List<Drift> {
        val fresh = drifts.filter { it.live || now - maxOf(it.lastAt, it.decidedAt, it.closedAt) <= Limits.NOTE_MAX_AGE_MS }
        if (fresh.size <= Limits.MAX_DRIFTS && fresh.count { it.routine } <= Limits.MAX_ROUTINE) return fresh
        val live = fresh.filter { it.live }.sortedByDescending { it.lastAt }.take(Limits.MAX_DRIFTS)
        val history = fresh.filter { !it.live && !it.routine }.sortedByDescending { it.lastAt }.take(Limits.MAX_DRIFTS - live.size)
        val routine = fresh.filter { it.routine }.sortedByDescending { it.lastAt }.take(minOf(Limits.MAX_ROUTINE, Limits.MAX_DRIFTS - live.size - history.size))
        val keep = (live + history + routine).map { it.id }.toSet()
        return fresh.filter { it.id in keep }
    }

    companion object {
        const val GROUP_REVIEW = "review"
        const val GROUP_ROUTINE = "routine"
        const val WHY_BURST = "burst"
        const val WHY_SYSTEM_UPDATE = "system_update"
        /** [Drift.resolution] of an entry whose change was undone. */
        const val RESOLVED_REVERTED = "reverted"
        private const val COUNT = "count"
        private const val MAX_COUNT = 1_000_000
        /** Facets read in a later check than the one that noticed the update add to the same note. */
        private const val SYSTEM_NOTE_WINDOW_MS = 48L * 3600_000
    }
}
