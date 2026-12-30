package app.vigil.security.vault

/**
 * Merges two copies of a vault, item by item, so that every phone ends with the same vault no matter in which order
 * the copies reach it.
 *
 * The rules:
 *  - Every copy of an item knows which edits it includes ([VaultVersions]). A copy that is merely behind gives way to the
 *    one that includes it, whatever the clocks say.
 *  - Copies that were changed apart, on phones that had not seen each other's change, are all kept and shown as one item:
 *    parts changed on only one side come from that side; where both changed the same part, the newest is current and the
 *    other value stays listed in the item. The person's next edit of the item folds the copies into one.
 *  - A deletion (a [VaultTombstone]) removes the edits the person had seen when deleting. An edit they had not seen
 *    brings the item back.
 *  - A passkey's use counter and last-used time are the highest seen in any copy, whichever copy wins, and a
 *    deletion carries them along so they cannot go backwards if the passkey comes back.
 *
 * [merge] is a join: merging is commutative, associative and idempotent on normalized states (the unit tests check
 * this with random sequences). It works on the set of copies: put them together, drop each copy that another one or the
 * deletion includes. What an item shows is computed from the copies that remain, so it is the same on every phone.
 * One precondition: an item id never changes its type, which the app guarantees.
 *
 * Tombstones cannot be kept forever. [prune] drops the oldest ones (by age and by count). It is deliberately not part
 * of [merge]: it depends on the phone's clock, and it is the one step that can let a deleted item return, in exactly
 * one case: a phone (or a replayed old copy) that never saw the deletion brings the item back after the tombstone has
 * been dropped everywhere, which takes [TOMBSTONE_MAX_AGE_MS] without a sync, or more than [MAX_TOMBSTONES] newer
 * deletions.
 *
 * Clocks. Phones disagree about the time. Two things limit the damage: [stampUpdate] and [stampDelete] always
 * stamp a change later than the copy it was made from, so an edit or a deletion made on a phone with a slow clock
 * still replaces what that phone was looking at; and [futureDated] lets the sync screen warn when a phone has
 * written dates far ahead. What remains: when two phones change the same part of an item without syncing in between,
 * their clocks decide which value is current; the other one is listed in the item.
 */
object VaultMerge {
    /**
     * More than one import can add (VaultImport.MAX_ROWS is 20,000), so deleting a whole wrong import never brings part of it back. A
     * tombstone takes about 90 bytes in the synced copy: this many are 2.3 MB of the 4 MB a copy may have.
     */
    const val MAX_TOMBSTONES = 25_000
    const val TOMBSTONE_MAX_AGE_MS = 365L * 86_400_000L
    const val MAX_DEVICES = 24
    const val DEVICE_MAX_AGE_MS = 365L * 86_400_000L
    const val DEVICE_LEFT_MAX_AGE_MS = 90L * 86_400_000L
    const val FUTURE_TOLERANCE_MS = 86_400_000L

    const val FIELD_SIGN_COUNT = "signCount"
    const val FIELD_LAST_USED = "lastUsed"

    data class State(val items: List<VaultItem> = emptyList(), val tombstones: List<VaultTombstone> = emptyList())

    /**
     * What a merge did to the local copy. [conflicts]: items where another phone had changed the same part, so both values
     * are now kept. [returned]: items deleted here that came back because another phone had changed them.
     */
    data class Stats(val added: Int = 0, val updated: Int = 0, val removed: Int = 0, val conflicts: Int = 0, val returned: Int = 0)

    data class Result(val state: State, val stats: Stats, val changed: Boolean)

    // ---- Merge -------------------------------------------------------------------------------------------------------

    /** The join of two states, in canonical form: one entry per id, items and tombstones each sorted by id. */
    fun merge(a: State, b: State): State {
        val cells = HashMap<String, Cell>()
        offerAll(cells, a)
        offerAll(cells, b)
        return materialize(cells)
    }

    /** The canonical form of one state: duplicates resolved by the merge rules, passkey counters written canonically, sorted. */
    fun normalize(state: State): State {
        val cells = HashMap<String, Cell>()
        offerAll(cells, state)
        return materialize(cells)
    }

    /** True when both states hold the same items and tombstones, whatever their order. */
    fun same(a: State, b: State): Boolean = normalize(a) == normalize(b)

    /**
     * Merges what came from the server into this phone's copy and says what changed for this phone.
     * Remote items flagged as decoys are ignored: decoys are per-phone tripwires and are never synced.
     */
    fun mergeInto(local: State, remote: State): Result {
        val before = normalize(local)
        val cleanRemote = State(remote.items.filter { !it.decoy }, remote.tombstones)
        val after = merge(before, cleanRemote)
        val beforeById = before.items.associateBy { it.id }
        val afterIds = HashSet<String>(after.items.size * 2).apply { after.items.forEach { add(it.id) } }
        val deletedBefore = before.tombstones.mapTo(HashSet()) { it.id }
        var added = 0; var updated = 0; var conflicts = 0; var returned = 0
        for (item in after.items) {
            val old = beforeById[item.id]
            if (old == null) { added++; if (item.id in deletedBefore) returned++ } else if (old != item) updated++
            val listed = item.version?.others
            if (!listed.isNullOrEmpty()) {
                val known = old?.version?.others.orEmpty().mapTo(HashSet()) { it.cell to it.value }
                if (listed.any { (it.cell to it.value) !in known }) conflicts++
            }
        }
        val removed = before.items.count { it.id !in afterIds }
        return Result(after, Stats(added, updated, removed, conflicts, returned), after != before)
    }

    /**
     * What a phone does with a copy from the server: merge it in ([remote] null means nothing usable came), then drop
     * expired tombstones. `changed` says whether the phone's own content is different afterwards and has to be saved.
     */
    fun apply(local: State, remote: State?, now: Long): Result {
        val before = normalize(local)
        val merged = if (remote != null) mergeInto(before, remote) else Result(before, Stats(), false)
        val pruned = prune(merged.state, now)
        return Result(pruned, merged.stats, pruned != before)
    }

    private class Cell {
        val copies = ArrayList<VaultItem>(1)
        var deleted: VaultTombstone? = null
        var signCount = 0L
        var lastUsed = 0L

        fun offer(item: VaultItem) {
            count(item)   // the item as shown can have counted further than the copies it is computed from
            for (copy in VaultVersions.copies(item)) { count(copy); take(copy) }
        }

        private fun count(item: VaultItem) {
            if (item.type != ItemType.PASSKEY) return
            signCount = maxOf(signCount, counter(item, FIELD_SIGN_COUNT))
            lastUsed = maxOf(lastUsed, counter(item, FIELD_LAST_USED))
        }

        private fun take(copy: VaultItem) {
            for (i in copies.indices) {
                val have = copies[i]
                if (have == copy) return
                if (have.version == null && copy.version == null && have.updated == copy.updated && contentKey(have) == contentKey(copy)) return
                if ((have.version != null || copy.version != null) && VaultVersions.seenOf(have) == VaultVersions.seenOf(copy)) {
                    // The same edits must mean the same content. Should that ever fail, keep the copy with more files, and the same one everywhere.
                    if (VaultVersions.COPIES.compare(copy, have) > 0) copies[i] = copy
                    return
                }
            }
            copies += copy
        }

        fun offer(tombstone: VaultTombstone) {
            deleted = deleted?.let { joinTombstones(it, tombstone) } ?: tombstone
            signCount = maxOf(signCount, tombstone.signCount)
            lastUsed = maxOf(lastUsed, tombstone.lastUsed)
        }

        /** The copies nothing else includes. */
        fun standing(): List<VaultItem> {
            val tomb = deleted
            if (copies.size == 1 && tomb == null) return copies
            val seen = copies.map { VaultVersions.seenOf(it) }
            val byTime = tomb?.let { legacyTime(it) } ?: 0L
            return copies.filterIndexed { i, copy ->
                val gone = (tomb != null && (VaultVersions.covers(tomb.seen, seen[i]) || (copy.version == null && byTime > 0 && copy.updated <= byTime))) ||
                    seen.indices.any { j -> j != i && VaultVersions.covers(seen[j], seen[i]) }
                !gone
            }
        }
    }

    private fun legacyTime(t: VaultTombstone): Long = if (t.before > 0) t.before else if (t.seen.isEmpty()) t.deletedAt else 0L

    /** Two deletions of one item as one that does what both do. */
    internal fun joinTombstones(a: VaultTombstone, b: VaultTombstone): VaultTombstone {
        val seen = VaultVersions.join(a.seen, b.seen)
        return VaultTombstone(a.id, maxOf(a.deletedAt, b.deletedAt), maxOf(a.signCount, b.signCount), maxOf(a.lastUsed, b.lastUsed),
            seen, if (seen.isEmpty()) 0 else maxOf(legacyTime(a), legacyTime(b)))
    }

    private fun offerAll(cells: HashMap<String, Cell>, state: State) {
        for (item in state.items) if (item.id.isNotEmpty()) cells.getOrPut(item.id) { Cell() }.offer(item)
        for (tombstone in state.tombstones) if (tombstone.id.isNotEmpty()) cells.getOrPut(tombstone.id) { Cell() }.offer(tombstone)
    }

    private fun materialize(cells: Map<String, Cell>): State {
        val items = ArrayList<VaultItem>()
        val tombstones = ArrayList<VaultTombstone>()
        for ((_, cell) in cells) {
            fun tidy(item: VaultItem): VaultItem {
                val counted = if (item.type == ItemType.PASSKEY) withCounters(item, cell.signCount, cell.lastUsed) else item
                return if (sorted(counted.attachments)) counted else counted.copy(attachments = counted.attachments.sorted())
            }
            val standing = cell.standing()
            if (standing.isNotEmpty()) items += tidy(VaultVersions.combine(standing.map(::tidy)))
            // Kept beside an item that came back: it still holds off the copies the person did see when deleting.
            cell.deleted?.let { tombstones += it.copy(signCount = cell.signCount, lastUsed = cell.lastUsed) }
        }
        items.sortBy { it.id }
        tombstones.sortBy { it.id }
        return State(items, tombstones)
    }

    private fun sorted(list: List<String>) = (1 until list.size).all { list[it - 1] <= list[it] }

    /**
     * Everything in an item except `updated`, its record of edits and, for a passkey, its two counters (they are merged
     * separately and must not decide which copy wins). Each part carries its length, so two different items never give the same key.
     */
    internal fun contentKey(item: VaultItem): String = key(item, everything = false)

    /** Every field of an item, `updated`, passkey counters and the record of edits included: equal exactly when the items are equal. */
    internal fun fullKey(item: VaultItem): String = key(item, everything = true)

    private fun key(item: VaultItem, everything: Boolean): String = buildString {
        fun part(s: String) { append(s.length).append(':').append(s).append(';') }
        part(item.id); part(item.type.name); part(item.title); part(item.notes)
        part(item.created.toString()); part(if (item.favorite) "1" else "0"); part(if (item.decoy) "1" else "0")
        if (everything) part(item.updated.toString())
        append("F")
        for (key in item.fields.keys.sorted()) {
            if (!everything && item.type == ItemType.PASSKEY && (key == FIELD_SIGN_COUNT || key == FIELD_LAST_USED)) continue
            part(key); part(item.fields[key].orEmpty())
        }
        append("A")
        for (attachment in item.attachments.sorted()) part(attachment)
        if (everything && item.version != null) { append("V"); part(VaultVersions.text(item)) }
    }

    internal fun isCounter(type: ItemType, cell: String) = type == ItemType.PASSKEY && (cell == VaultVersions.FIELD + FIELD_SIGN_COUNT || cell == VaultVersions.FIELD + FIELD_LAST_USED)

    /** A passkey counter as a number; missing, empty or unreadable counts as 0. */
    fun counter(item: VaultItem, field: String): Long = item.fields[field]?.trim()?.toLongOrNull()?.coerceAtLeast(0) ?: 0

    /** Writes the two counters in their one canonical spelling, so equal values always give equal items. */
    private fun withCounters(item: VaultItem, signCount: Long, lastUsed: Long): VaultItem {
        val signText = signCount.toString()
        val usedText = if (lastUsed > 0) lastUsed.toString() else ""
        if (item.fields[FIELD_SIGN_COUNT] == signText && item.fields[FIELD_LAST_USED] == usedText) return item
        return item.copy(fields = item.fields + (FIELD_SIGN_COUNT to signText) + (FIELD_LAST_USED to usedText))
    }

    // ---- Bounding the tombstones ---------------------------------------------------------------------------------------

    /**
     * Drops tombstones older than [maxAgeMs], then the oldest ones beyond [maxCount]. Items are never touched.
     * A tombstone dated in the future (a phone with a wrong clock wrote it) never ages out; the count bound removes it.
     */
    fun prune(state: State, now: Long, maxAgeMs: Long = TOMBSTONE_MAX_AGE_MS, maxCount: Int = MAX_TOMBSTONES): State {
        var kept = state.tombstones.filter { it.deletedAt >= now - maxAgeMs }
        if (kept.size > maxCount) {
            kept = kept.sortedWith(compareByDescending<VaultTombstone> { it.deletedAt }.thenBy { it.id }).take(maxCount).sortedBy { it.id }
        }
        return if (kept.size == state.tombstones.size) state else State(state.items, kept)
    }

    // ---- Clocks ----------------------------------------------------------------------------------------------------------

    private fun after(t: Long) = if (t == Long.MAX_VALUE) t else t + 1

    /** The `updated` stamp for a local edit: now, but always later than the copy it replaces and than a deletion it undoes. */
    fun stampUpdate(previous: VaultItem?, tombstone: VaultTombstone?, now: Long): Long {
        var stamp = now
        if (previous != null) stamp = maxOf(stamp, after(previous.updated))
        if (tombstone != null) stamp = maxOf(stamp, after(tombstone.deletedAt))
        return stamp
    }

    // ---- What the person does on this phone ------------------------------------------------------------------------------

    /**
     * Adds or replaces an item. [actor] names this vault in the records of edits; see [VaultVersions.edit] for the rest.
     * The deletion record stays if there is one: other phones may still hold the copy it was about.
     */
    fun save(state: State, item: VaultItem, actor: String, now: Long, keep: Set<String> = emptySet(), dropOther: VaultVersions.Other? = null): State {
        val previous = state.items.firstOrNull { it.id == item.id }
        val tombstone = state.tombstones.firstOrNull { it.id == item.id }
        var saved = VaultVersions.edit(previous, tombstone, item, actor, now, keep, dropOther)
        // A passkey's use counter must never go down, even if the caller worked from a copy that sync has since updated.
        if (saved.type == ItemType.PASSKEY) saved = withCounters(saved,
            maxOf(counter(saved, FIELD_SIGN_COUNT), previous?.let { counter(it, FIELD_SIGN_COUNT) } ?: 0, tombstone?.signCount ?: 0),
            maxOf(counter(saved, FIELD_LAST_USED), previous?.let { counter(it, FIELD_LAST_USED) } ?: 0, tombstone?.lastUsed ?: 0))
        return State(if (previous == null) state.items + saved else state.items.map { if (it.id == item.id) saved else it }, state.tombstones)
    }

    /** Deletes an item; with [remember] it leaves a deletion record, so it also goes from the other phones. */
    fun delete(state: State, id: String, now: Long, remember: Boolean): State {
        val victim = state.items.firstOrNull { it.id == id } ?: return state
        val rest = state.items.filter { it.id != id }
        if (!remember || victim.decoy) return State(rest, state.tombstones)
        val fresh = tombstoneFor(victim, now)
        val earlier = state.tombstones.firstOrNull { it.id == id }
        return State(rest, state.tombstones.filter { it.id != id } + (if (earlier == null) fresh else joinTombstones(earlier, fresh)))
    }

    /** The tombstone for deleting [item] now: always later than the copy being deleted, so the deletion wins over it everywhere. */
    fun tombstoneFor(item: VaultItem, now: Long): VaultTombstone {
        val passkey = item.type == ItemType.PASSKEY
        return VaultTombstone(
            id = item.id,
            deletedAt = maxOf(now, after(item.updated)),
            signCount = if (passkey) counter(item, FIELD_SIGN_COUNT) else 0,
            lastUsed = if (passkey) counter(item, FIELD_LAST_USED) else 0,
            seen = VaultVersions.seenOf(item),
        )
    }

    /** How many items or tombstones are dated more than [toleranceMs] after [now]: a sign that a phone's clock is wrong. */
    fun futureDated(state: State, now: Long, toleranceMs: Long = FUTURE_TOLERANCE_MS): Int =
        state.items.count { it.updated - toleranceMs > now } + state.tombstones.count { it.deletedAt - toleranceMs > now }

    // ---- The list of phones ------------------------------------------------------------------------------------------------

    /** One entry per phone id: the one seen most recently; on a tie "left" wins, then the name, so every phone agrees. */
    fun mergeDevices(a: List<VaultSyncDevice>, b: List<VaultSyncDevice>): List<VaultSyncDevice> {
        val best = HashMap<String, VaultSyncDevice>()
        for (device in a + b) {
            if (device.id.isEmpty()) continue
            val current = best[device.id]
            if (current == null || compareDevices(device, current) > 0) best[device.id] = device
        }
        return best.values.sortedBy { it.id }
    }

    private fun compareDevices(a: VaultSyncDevice, b: VaultSyncDevice): Int {
        if (a.seen != b.seen) return a.seen.compareTo(b.seen)
        if (a.left != b.left) return if (a.left) 1 else -1
        return a.name.compareTo(b.name)
    }

    /** Forgets phones not seen for a year, phones that left 90 days ago, and all but the [MAX_DEVICES] most recent. */
    fun pruneDevices(devices: List<VaultSyncDevice>, now: Long): List<VaultSyncDevice> {
        var kept = devices.filter { it.seen >= now - (if (it.left) DEVICE_LEFT_MAX_AGE_MS else DEVICE_MAX_AGE_MS) }
        if (kept.size > MAX_DEVICES) kept = kept.sortedWith(compareByDescending<VaultSyncDevice> { it.seen }.thenBy { it.id }).take(MAX_DEVICES)
        return kept.sortedBy { it.id }
    }
}
