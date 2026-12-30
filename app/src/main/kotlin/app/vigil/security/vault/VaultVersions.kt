package app.vigil.security.vault

/**
 * What an item remembers about its own changes, so that two phones that changed it without seeing each other can be
 * told apart from one phone that is simply behind, and so that neither side is dropped.
 *
 * Every saved edit gets a [VaultDot]: which vault made it, that vault's count of edits to this item, and the time.
 * An item carries
 *  - `seen`: for each vault, the highest count this copy includes. Copy X is out of date compared with copy Y exactly
 *    when everything in X's `seen` is in Y's. Clocks play no part in that.
 *  - the dot of the edit that last set each part of it (title, notes, each field, each attached file, the star).
 *  - `others`: values that lost to a different value set at the same time on another phone. They stay until the person
 *    removes them, and the item's screen lists them as "Also saved on another phone".
 *  - `siblings`: while copies changed apart have not been edited since, those copies themselves, unchanged. What the
 *    app shows is computed from them, the same way on every phone.
 *
 * An item that was never edited since it was made carries none of this; its one edit is named after its content.
 */
object VaultVersions {
    /** How many "also saved" values one item keeps. When there are more, the oldest go. */
    const val MAX_OTHERS = 20
    /** And how many characters they may hold together, so long notes can't make the vault too large to sync. The newest one always stays. */
    const val MAX_OTHERS_CHARS = 64 * 1024

    const val TITLE = "title"
    const val NOTES = "notes"
    const val FAVORITE = "favorite"
    const val FIELD = "f:"
    const val FILE = "a:"
    private const val SET = "1"
    /** Follows the password and is worthless without it. */
    private const val PASSWORD_CHANGED = FIELD + "pw_changed"

    /** One value that lost, for the item's screen. [field] is "title", "notes" or the name of the field. */
    data class Other(val field: String, val value: String, val at: Long)

    fun others(item: VaultItem): List<Other> = item.version?.others.orEmpty().map { Other(it.cell.removePrefix(FIELD), it.value, it.dot.t) }

    /** Every file any copy of this item mentions. A file may only be deleted from a phone or the server when it is not in here. */
    fun attachments(item: VaultItem): Set<String> = item.version?.siblings.orEmpty().flatMapTo(LinkedHashSet(item.attachments)) { it.attachments }

    // ---- The parts of an item --------------------------------------------------------------------------------------------

    /** The parts of an item that have a value. A blank field and a missing one are the same thing. */
    internal fun cells(item: VaultItem): Map<String, String> {
        val out = LinkedHashMap<String, String>()
        if (item.title.isNotBlank()) out[TITLE] = item.title
        if (item.notes.isNotBlank()) out[NOTES] = item.notes
        if (item.favorite) out[FAVORITE] = SET
        for ((k, v) in item.fields) if (v.isNotBlank()) out[FIELD + k] = v
        for (id in item.attachments) out[FILE + id] = SET
        return out
    }

    /** [item] with one part set, or cleared when [value] is null. */
    private fun with(item: VaultItem, cell: String, value: String?): VaultItem = when {
        cell == TITLE -> item.copy(title = value.orEmpty())
        cell == NOTES -> item.copy(notes = value.orEmpty())
        cell == FAVORITE -> item.copy(favorite = value != null)
        cell.startsWith(FIELD) -> cell.removePrefix(FIELD).let { k -> item.copy(fields = if (value == null) item.fields - k else item.fields + (k to value)) }
        cell.startsWith(FILE) -> cell.removePrefix(FILE).let { id -> item.copy(attachments = if (value == null) item.attachments - id else if (id in item.attachments) item.attachments else item.attachments + id) }
        else -> item
    }

    /** Whether a value that loses in this part is worth keeping for the person. A star or a date is not; a file never loses. */
    private fun worthKeeping(cell: String) = cell != FAVORITE && cell != PASSWORD_CHANGED && !cell.startsWith(FILE)

    // ---- Edits ------------------------------------------------------------------------------------------------------------

    /** The one edit of an item that carries no record: named after its content, so the same copy has the same name on every phone. */
    private fun first(item: VaultItem): VaultDot =
        VaultDot("~" + VaultSyncCrypto.sha256Hex((item.updated.toString() + "|" + VaultMerge.contentKey(item)).toByteArray(Charsets.UTF_8)).substring(0, 10), 1, item.updated)

    private fun recordOf(item: VaultItem): VaultVersion = item.version ?: first(item).let { VaultVersion(seen = mapOf(it.a to it.n), base = it) }

    fun seenOf(item: VaultItem): Map<String, Int> = recordOf(item).seen

    internal fun join(a: Map<String, Int>, b: Map<String, Int>): Map<String, Int> {
        if (a.isEmpty()) return b
        if (b.isEmpty()) return a
        return HashMap(a).apply { for ((k, n) in b) if (n > (this[k] ?: 0)) put(k, n) }
    }
    internal fun covers(seen: Map<String, Int>, other: Map<String, Int>) = other.all { (k, n) -> (seen[k] ?: 0) >= n }

    /**
     * Records an edit: [next] is what the person saved, [previous] the item as it was in the vault at that moment (null
     * for a new one), [deleted] the deletion it undoes, if any. Only the parts that really changed count as changed, so
     * a star set here never competes with a password set on another phone. For parts named in [keep], the value that is
     * replaced is not thrown away but listed under "also saved".
     */
    fun edit(previous: VaultItem?, deleted: VaultTombstone?, next: VaultItem, actor: String, now: Long, keep: Set<String> = emptySet(), dropOther: Other? = null): VaultItem {
        val stamp = VaultMerge.stampUpdate(previous, deleted, now)
        if (previous == null && deleted == null) return next.copy(updated = stamp, version = null)
        val before = previous?.let { recordOf(it) }
        val old = previous?.let { cells(it) }.orEmpty(); val new = cells(next)
        val changed = (old.keys + new.keys).filterTo(HashSet()) { old[it] != new[it] }
        // Nothing but a passkey's counters, which are merged by themselves and are not an edit.
        if (previous != null && changed.none { !VaultMerge.isCounter(next.type, it) } && dropOther == null) return next.copy(updated = previous.updated, version = previous.version)
        val seen = join(before?.seen.orEmpty(), deleted?.seen.orEmpty())
        val dot = VaultDot(actor, (seen[actor] ?: 0) + 1, stamp)
        val whole = previous == null || next.type == ItemType.PASSKEY   // a passkey is one thing: its parts are never mixed
        val dots = if (whole) emptyMap() else new.keys.mapNotNull { c -> (if (c in changed) dot else before!!.cells[c])?.let { c to it } }.toMap()
        val lost = keep.filter { it in changed && worthKeeping(it) }.mapNotNull { c -> old[c]?.let { VaultOther(c, it, before!!.cells[c] ?: before.base) } }
        val others = (before?.others.orEmpty() + lost)
            .filter { new[it.cell] != it.value && !(dropOther != null && it.cell.removePrefix(FIELD) == dropOther.field && it.value == dropOther.value) }
        return next.copy(updated = stamp, version = VaultVersion(seen = seen + (actor to dot.n), base = if (whole) dot else before!!.base, cells = dots, others = tidy(others)))
    }

    /** One entry per value, newest last, at most [MAX_OTHERS] and [MAX_OTHERS_CHARS]. */
    private fun tidy(others: List<VaultOther>): List<VaultOther> =
        others.sortedWith(compareBy<VaultOther, VaultDot>(DOTS) { it.dot }.thenBy { it.cell }.thenBy { it.value }).associateBy { it.cell to it.value }.values
            .sortedWith(compareBy<VaultOther, VaultDot>(DOTS) { it.dot }.thenBy { it.cell }.thenBy { it.value }).takeLast(MAX_OTHERS)
            .let { list -> var room = MAX_OTHERS_CHARS; list.takeLastWhile { o -> room -= o.value.length; room >= 0 || o === list.last() } }

    /** "Use this one": the listed value becomes the current one, and the current one is listed in its place. */
    fun swapIn(item: VaultItem, other: Other): VaultItem = with(item, cellOf(other), other.value)
    internal fun cellOf(other: Other) = if (other.field == TITLE || other.field == NOTES) other.field else FIELD + other.field

    // ---- Saving a form ------------------------------------------------------------------------------------------------------

    /** What saving a form does: the item to store, and the parts that had meanwhile been changed elsewhere too. */
    class FormSave(val item: VaultItem, val alsoChanged: Set<String>)

    /**
     * The form was filled from [opened] and holds [form] now; [live] is the item as it is in the vault at this moment,
     * which sync may have changed since. Only what the person changed in the form is applied to [live].
     */
    fun saveForm(opened: VaultItem, form: VaultItem, live: VaultItem): FormSave {
        val was = cells(opened); val typed = cells(form); val now = cells(live)
        var item = live
        val also = HashSet<String>()
        for (cell in was.keys + typed.keys) {
            if (typed[cell] == was[cell] || typed[cell] == now[cell]) continue
            if (now[cell] != null && now[cell] != was[cell] && worthKeeping(cell)) also += cell
            item = with(item, cell, typed[cell])
        }
        return FormSave(item, also)
    }

    // ---- Copies that were changed apart ---------------------------------------------------------------------------------------

    /** The stored copies behind an item: itself, or the ones it was computed from. */
    internal fun copies(item: VaultItem): List<VaultItem> = item.version?.siblings?.takeIf { it.isNotEmpty() } ?: listOf(item)

    /** An order that is the same on every phone: by time, then by what the copy includes. */
    internal val COPIES: Comparator<VaultItem> = compareBy<VaultItem> { it.updated }.thenBy { seenText(seenOf(it)) }.thenBy { it.attachments.size }.thenBy { VaultMerge.contentKey(it) }
    private val DOTS: Comparator<VaultDot> = compareBy<VaultDot> { it.t }.thenBy { it.a }.thenBy { it.n }
    private fun seenText(seen: Map<String, Int>) = seen.entries.sortedBy { it.key }.joinToString(",") { it.key + "=" + it.value }

    private class Entry(val cell: String, val value: String, val dot: VaultDot, val other: Boolean)
    private fun entries(copy: VaultItem): List<Entry> {
        val record = recordOf(copy)
        return cells(copy).map { (c, v) -> Entry(c, v, record.cells[c] ?: record.base, other = false) } + record.others.map { Entry(it.cell, it.value, it.dot, other = true) }
    }

    /**
     * One item from [copies] that were changed apart (none of them includes another). A part changed in only one of them
     * comes from that one. A part changed in several goes to the newest change; the values that lose are listed under
     * "also saved". A part removed in one and changed in another keeps the change. Attached files are all kept unless
     * they were removed by someone who saw them. The result depends only on the set of copies.
     */
    internal fun combine(copies: List<VaultItem>): VaultItem {
        if (copies.size == 1) return copies[0]
        val sorted = copies.sortedWith(COPIES)
        val newest = sorted.last(); val record = recordOf(newest)
        val seen = sorted.fold(emptyMap<String, Int>()) { all, c -> join(all, seenOf(c)) }
        val version = VaultVersion(seen = seen, base = record.base, siblings = sorted)
        // A passkey is one thing: the newest copy whole, never one copy's key with another's name.
        if (newest.type == ItemType.PASSKEY) return newest.copy(version = version.copy(cells = record.cells, others = record.others))

        val parts = sorted.map { it to entries(it) }
        val alive = ArrayList<Entry>()
        for ((copy, list) in parts) for (e in list) {
            // Gone if some other copy knew this edit and no longer has it: it was replaced or removed there.
            val replaced = parts.any { (other, theirs) -> other !== copy && (seenOf(other)[e.dot.a] ?: 0) >= e.dot.n && theirs.none { it.cell == e.cell && it.dot == e.dot && it.value == e.value } }
            if (!replaced) alive += e
        }
        var item = newest.copy(title = "", notes = "", favorite = false, attachments = emptyList(), fields = newest.fields.filterValues { it.isBlank() },
            created = sorted.minOf { it.created }, updated = sorted.maxOf { it.updated })
        val dots = HashMap<String, VaultDot>(); val others = ArrayList<VaultOther>()
        for ((cell, found) in alive.groupBy { it.cell }) {
            val listed = found.filter { it.other }.map { it.dot to it.value }.toSet()
            val current = found.filter { !it.other && (it.dot to it.value) !in listed }.maxWithOrNull(compareBy<Entry, VaultDot>(DOTS) { it.dot }.thenBy { it.value })
            if (current != null) { item = with(item, cell, current.value); if (current.dot != record.base) dots[cell] = current.dot }
            if (worthKeeping(cell)) for (e in found) if (e.value != current?.value) others += VaultOther(cell, e.value, e.dot)
        }
        if (item.title.isBlank()) item = item.copy(title = newest.title)
        return item.copy(attachments = item.attachments.sorted(), version = version.copy(cells = dots, others = tidy(others)))
    }

    /** The record as text in one fixed order, for the content fingerprint. */
    internal fun text(item: VaultItem): String {
        val v = item.version ?: return ""
        fun dot(d: VaultDot) = "${d.a}/${d.n}/${d.t}"
        return buildString {
            append(seenText(v.seen)).append('|').append(dot(v.base)).append('|')
            for (c in v.cells.keys.sorted()) append(c.length).append(':').append(c).append('=').append(dot(v.cells.getValue(c))).append(',')
            append('|')
            for (o in v.others) append(o.cell.length).append(':').append(o.cell).append('=').append(o.value.length).append(':').append(o.value).append('=').append(dot(o.dot)).append(',')
            append('|')
            for (s in v.siblings) VaultMerge.fullKey(s).let { append(it.length).append(':').append(it) }
        }
    }

    /**
     * For an item taken from a backup without its files: the same content as a copy of its own, not as the copy the other
     * phones know, because it lacks the files they still have.
     */
    fun withoutFiles(item: VaultItem): VaultItem = withFiles(item, emptySet())

    /** The same for a backup that has files: [have] are the ones that were really in it. With all of them it is the item as it was. */
    fun withFiles(item: VaultItem, have: Set<String>): VaultItem {
        if (attachments(item).all { it in have }) return item
        val bare = item.copy(attachments = item.attachments.filter { it in have }, version = null)
        val others = item.version?.others.orEmpty()
        return if (others.isEmpty()) bare else bare.copy(version = recordOf(bare).copy(others = others))
    }
}
