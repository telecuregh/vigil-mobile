package app.vigil.security.vault

import app.vigil.security.vault.VaultMerge.State
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.Random

/** Two phones change one item without seeing each other: nothing is dropped, and every phone ends up showing the same. */
class VaultVersionsTest {
    private val t0 = 1_800_000_000_000L
    private val day = 86_400_000L

    /** One phone's vault, with the operations the app has. */
    private class Vault(val name: String, var state: State = State()) {
        fun item(id: String = "a") = state.items.firstOrNull { it.id == id }
        fun save(item: VaultItem, at: Long, keep: Set<String> = emptySet()) { state = VaultMerge.save(state, item, name, at, keep) }
        fun field(k: String, v: String?, at: Long, id: String = "a") = item(id)!!.let { save(it.copy(fields = if (v == null) it.fields - k else it.fields + (k to v)), at) }
        fun delete(at: Long, id: String = "a") { state = VaultMerge.delete(state, id, at, remember = true) }
        fun copy(name: String) = Vault(name, state)
        fun others(id: String = "a") = VaultVersions.others(item(id)!!).map { it.field to it.value }
    }
    private fun login(id: String = "a", vararg fields: Pair<String, String> = arrayOf("username" to "sam", "password" to "old")) =
        VaultItem(id = id, type = ItemType.LOGIN, title = "Bank", fields = mapOf(*fields), created = t0, updated = t0)
    private fun start(vararg names: String): List<Vault> { val first = Vault("start"); first.save(login(), t0); return names.map { first.copy(it) } }
    /** Everyone's copy, merged in both orders, which must agree. */
    private fun meet(vararg v: Vault): State {
        val one = v.fold(State()) { s, x -> VaultMerge.merge(s, x.state) }; val two = v.reversed().fold(State()) { s, x -> VaultMerge.merge(x.state, s) }
        assertEquals(one, two); for (x in v) x.state = one
        return one
    }

    // ---- Different parts, same part --------------------------------------------------------------------------------------

    @Test fun changesToDifferentPartsAreCombined() {
        val (a, b) = start("A", "B")
        a.field("password", "NEW", t0 + 1); b.save(b.item()!!.copy(favorite = true, notes = "call them"), t0 + 9); b.field("url", "https://bank.example", t0 + 10)
        meet(a, b)
        val item = a.item()!!
        assertEquals("NEW", item.fields["password"]); assertTrue(item.favorite); assertEquals("call them", item.notes); assertEquals("https://bank.example", item.fields["url"])
        assertEquals("sam", item.fields["username"]); assertTrue(a.others().isEmpty()); assertEquals(t0 + 10, item.updated)
    }

    @Test fun theSamePartChangedTwiceKeepsBothValues() {
        val (a, b) = start("A", "B")
        a.field("password", "from-A", t0 + 5); b.field("password", "from-B", t0 + 3); b.save(b.item()!!.copy(notes = "n"), t0 + 9)
        meet(a, b)
        assertEquals("the later change of the password itself, not of the item, is current", "from-A", a.item()!!.fields["password"])
        assertEquals(listOf("password" to "from-B"), a.others()); assertEquals("n", a.item()!!.notes)
    }

    @Test fun theSameValueSetOnBothIsNoConflict() {
        val (a, b) = start("A", "B"); a.field("password", "same", t0 + 1); b.field("password", "same", t0 + 2); meet(a, b)
        assertTrue(a.others().isEmpty())
    }

    @Test fun titleAndNotesAreKeptToo() {
        val (a, b) = start("A", "B")
        a.save(a.item()!!.copy(title = "Chase", notes = "pin in the drawer"), t0 + 1); b.save(b.item()!!.copy(title = "My bank", notes = "ask Ama"), t0 + 2); meet(a, b)
        assertEquals("My bank", a.item()!!.title); assertEquals(setOf("title" to "Chase", "notes" to "pin in the drawer"), a.others().toSet())
    }

    @Test fun aValueChangedOnOnePhoneSurvivesItsRemovalOnAnother() {
        val (a, b) = start("A", "B"); a.field("password", "NEW", t0 + 1); b.field("password", null, t0 + 5); meet(a, b)
        assertEquals("NEW", a.item()!!.fields["password"])
    }

    @Test fun aRemovalEveryoneSawStaysRemoved() {
        val (a, b) = start("A", "B"); a.field("username", null, t0 + 1); b.save(b.item()!!.copy(favorite = true), t0 + 5); meet(a, b)
        assertFalse(a.item()!!.fields.containsKey("username"))
    }

    @Test fun starsAndDatesAreNotListedAsVersions() {
        val (a, b) = start("A", "B")
        a.save(a.item()!!.let { it.copy(fields = it.fields + mapOf("password" to "x", "pw_changed" to "1")) }, t0 + 1); b.save(b.item()!!.let { it.copy(fields = it.fields + mapOf("password" to "y", "pw_changed" to "2")) }, t0 + 2); meet(a, b)
        assertEquals(listOf("password" to "x"), a.others()); assertEquals("the date belongs to the password in use", "2", a.item()!!.fields["pw_changed"])
    }

    @Test fun clocksDoNotDecideWhatIsOutOfDate() {
        val (a, b) = start("A", "B")
        a.field("password", "first", t0 + 5 * day); meet(a, b)          // A's clock is five days fast
        b.field("password", "second", t0 + 1); meet(a, b)               // B saw it and replaced it
        assertEquals("second", a.item()!!.fields["password"]); assertTrue("B's change was made after seeing A's: no conflict", a.others().isEmpty())
    }

    @Test fun threePhonesThreeValues() {
        val (a, b, c) = start("A", "B", "C"); a.field("password", "1", t0 + 1); b.field("password", "2", t0 + 2); c.field("password", "3", t0 + 3); meet(a, b, c)
        assertEquals("3", a.item()!!.fields["password"]); assertEquals(setOf("password" to "1", "password" to "2"), a.others().toSet())
    }

    // ---- What happens next -------------------------------------------------------------------------------------------------

    @Test fun editingAnotherPartDoesNotForgetTheOtherVersion() {
        val (a, b) = start("A", "B"); a.field("password", "x", t0 + 1); b.field("password", "y", t0 + 2); meet(a, b)
        a.save(a.item()!!.copy(notes = "hello"), t0 + 9); assertTrue("the copies are folded into one", a.item()!!.version!!.siblings.isEmpty()); meet(a, b)
        assertEquals("y", b.item()!!.fields["password"]); assertEquals(listOf("password" to "x"), b.others())
    }

    @Test fun usingTheOtherVersionSwapsThemAndRemovingItEndsIt() {
        val (a, b) = start("A", "B"); a.field("password", "x", t0 + 1); b.field("password", "y", t0 + 2); meet(a, b)
        val other = VaultVersions.others(a.item()!!).single()
        a.save(VaultVersions.swapIn(a.item()!!, other), t0 + 10, setOf(VaultVersions.cellOf(other))); meet(a, b)
        assertEquals("x", b.item()!!.fields["password"]); assertEquals(listOf("password" to "y"), b.others())
        b.state = VaultMerge.save(b.state, b.item()!!, "B", t0 + 20, dropOther = VaultVersions.others(b.item()!!).single()); meet(a, b)
        assertEquals("x", a.item()!!.fields["password"]); assertTrue(a.others().isEmpty())
    }

    @Test fun aValueRemovedFromTheListDoesNotComeBackFromAPhoneThatWasAway() {
        val (a, b, c) = start("A", "B", "C"); a.field("password", "x", t0 + 1); b.field("password", "y", t0 + 2); meet(a, b, c)
        a.state = VaultMerge.save(a.state, a.item()!!, "A", t0 + 20, dropOther = VaultVersions.others(a.item()!!).single())
        meet(a, c); assertTrue(c.others().isEmpty()); assertEquals("y", c.item()!!.fields["password"])
    }

    @Test fun oneItemKeepsAtMostTwentyOtherValues() {
        val (a, b) = start("A", "B")
        for (i in 1..30) { a.field("password", "a$i", t0 + 2L * i); b.field("password", "b$i", t0 + 2L * i + 1); meet(a, b); a.save(a.item()!!.copy(notes = "n$i"), t0 + 2L * i + 1); b.state = a.state }
        assertEquals(VaultVersions.MAX_OTHERS, a.others().size); assertEquals("b30", a.item()!!.fields["password"]); assertTrue(a.others().contains("password" to "a30")); assertFalse(a.others().contains("password" to "a1"))
    }

    // ---- Files ---------------------------------------------------------------------------------------------------------------

    @Test fun filesAddedOnBothPhonesAreAllKept() {
        val (a, b) = start("A", "B"); a.save(a.item()!!.copy(attachments = listOf("2_a.pdf")), t0 + 1); b.save(b.item()!!.copy(attachments = listOf("1_b.pdf")), t0 + 2); meet(a, b)
        assertEquals(listOf("1_b.pdf", "2_a.pdf"), a.item()!!.attachments)
    }

    @Test fun aFileRemovedOnPurposeStaysRemovedUnlessItIsNew() {
        val (a, b) = start("A", "B"); a.save(a.item()!!.copy(attachments = listOf("1_x")), t0 + 1); meet(a, b)
        a.save(a.item()!!.copy(attachments = emptyList()), t0 + 2); b.save(b.item()!!.copy(notes = "n", attachments = listOf("1_x", "2_y")), t0 + 3); meet(a, b)
        assertEquals(listOf("2_y"), a.item()!!.attachments)
        assertTrue("B's copy is still behind the item: its file is not to be deleted yet", "1_x" in VaultVersions.attachments(a.item()!!))
    }

    // ---- Deletions --------------------------------------------------------------------------------------------------------------

    @Test fun aDeletionDoesNotTakeAChangeItNeverSaw() {
        val (a, b, c) = start("A", "B", "C"); a.field("password", "NEW", t0 + 1); b.delete(t0 + 9); val s = meet(a, b)
        assertEquals("NEW", a.item()!!.fields["password"]); assertEquals("the whole item is there, not only the part that changed", "sam", a.item()!!.fields["username"])
        assertEquals("a phone that is merely behind changes nothing", s, meet(a, c))
        a.delete(t0 + 20); meet(a, b, c); assertNull(c.item())
    }

    @Test fun aDeletionTakesWhatItSawWhateverTheClock() {
        val (a, b) = start("A", "B"); a.field("password", "x", t0 + 9 * day); meet(a, b); b.delete(t0 + 1); meet(a, b); assertNull(a.item())
    }

    @Test fun twoDeletionsEachTakeWhatTheySaw() {
        val (a, b, c, d) = start("A", "B", "C", "D"); a.field("password", "x", t0 + 1); b.field("notes2", "y", t0 + 2)
        c.state = a.state; c.delete(t0 + 5); d.state = b.state; d.delete(t0 + 6)
        meet(a, b, c, d); assertNull(a.item())
    }

    @Test fun anItemPutBackOnPurposeStays() {
        val (a, b) = start("A", "B"); val backup = a.item()!!; a.delete(t0 + 5); meet(a, b); a.save(backup, t0 + 9); meet(a, b); assertEquals("old", b.item()!!.fields["password"])
    }

    // ---- Copies from before this record existed --------------------------------------------------------------------------------------

    @Test fun twoVaultsRestoredFromOneBackupKeepBothSides() {
        // Both were edited by a version that kept no record, so nothing says which is newer than which.
        val a = Vault("A", State(listOf(login().copy(updated = t0 + 1, fields = mapOf("password" to "pc"))))); val b = Vault("B", State(listOf(login().copy(updated = t0 + 2, fields = mapOf("password" to "phone")))))
        meet(a, b); assertEquals("phone", a.item()!!.fields["password"]); assertEquals(listOf("password" to "pc"), a.others())
    }

    @Test fun identicalCopiesFromBeforeAreOneCopy() {
        val x = login(); val y = x.copy(fields = x.fields.entries.reversed().associate { it.key to it.value })
        assertNull(VaultMerge.merge(State(listOf(x)), State(listOf(y))).items.single().version)
    }

    @Test fun aNewItemCarriesNoRecordUntilItIsEdited() {
        val (a) = start("A"); assertNull(a.item()!!.version); a.field("password", "x", t0 + 1)
        val v = a.item()!!.version!!; assertEquals(2, v.seen.size); assertEquals(setOf("f:password"), v.cells.keys)
    }

    @Test fun savingWithoutAChangeIsNotAnEdit() {
        val (a) = start("A"); val before = a.item()!!; a.save(before.copy(), t0 + 50); assertEquals(before, a.item())
    }

    @Test fun anItemRestoredWithoutItsFilesDoesNotTakeThemFromTheOtherPhone() {
        val (a, b) = start("A", "B"); a.save(a.item()!!.copy(attachments = listOf("1_x")), t0 + 1)
        b.state = State(listOf(VaultVersions.withoutFiles(a.item()!!))); meet(a, b)
        assertEquals(listOf("1_x"), b.item()!!.attachments); assertTrue(b.others().isEmpty())
        val plain = login("p"); assertSame(plain, VaultVersions.withoutFiles(plain))
    }

    @Test fun theRecordSurvivesTheSyncedCopy() {
        val (a, b) = start("A", "B"); a.field("password", "x", t0 + 1); b.field("password", "y", t0 + 2); val s = meet(a, b); b.delete(t0 + 9)
        for (state in listOf(s, b.state)) { val back = VaultSyncCodec.decode(VaultSyncCodec.encode(VaultSyncDoc(items = state.items, tombstones = state.tombstones))); assertEquals(state.items, back.items); assertEquals(state.tombstones, back.tombstones) }
    }

    // ---- Passkeys -----------------------------------------------------------------------------------------------------------------

    private fun passkey(fields: Map<String, String> = emptyMap()) = VaultItem(id = "a", type = ItemType.PASSKEY, title = "example.com", created = t0, updated = t0,
        fields = mapOf("rpId" to "example.com", "privateKey" to "k0", "credentialId" to "c0", "algorithm" to "-7", "signCount" to "0", "lastUsed" to "") + fields)

    @Test fun usingAPasskeyIsNotAnEdit() {
        val a = Vault("A"); a.save(passkey(), t0); val b = a.copy("B")
        a.field("signCount", "4", t0 + 1); b.field("signCount", "9", t0 + 2); b.field("lastUsed", "77", t0 + 2); meet(a, b)
        assertEquals("9", a.item()!!.fields["signCount"]); assertEquals("77", a.item()!!.fields["lastUsed"]); assertNull(a.item()!!.version)
        a.delete(t0 + 5); b.field("signCount", "12", t0 + 9); meet(a, b); assertNull("being used elsewhere does not undo a deletion", b.item())
    }

    @Test fun aPasskeyIsNeverMixedFromTwo() {
        val a = Vault("A"); a.save(passkey(), t0); val b = a.copy("B")
        a.save(passkey(mapOf("privateKey" to "kA", "credentialId" to "cA", "algorithm" to "-8", "signCount" to "3")), t0 + 5); b.save(passkey(mapOf("privateKey" to "kB", "credentialId" to "cB")), t0 + 9); meet(a, b)
        val f = a.item()!!.fields
        assertEquals(listOf("kB", "cB", "-7", "3"), listOf("privateKey", "credentialId", "algorithm", "signCount").map { f[it] })
        a.field("signCount", "20", t0 + 10); meet(a, b); assertEquals("counting goes on while two copies wait", "20", b.item()!!.fields["signCount"])
    }

    // ---- The edit form --------------------------------------------------------------------------------------------------------------

    @Test fun savingAFormNeverPutsOldValuesBack() {
        // The form opened with the old password; sync brings the new one; the person changed only the note.
        val opened = login(); val live = VaultVersions.edit(opened, null, opened.copy(fields = opened.fields + ("password" to "NEW") + ("url" to "https://x.example"), attachments = listOf("1_f")), "B", t0 + 5)
        val r = VaultVersions.saveForm(opened, opened.copy(notes = "only a note"), live)
        assertEquals("NEW", r.item.fields["password"]); assertEquals("https://x.example", r.item.fields["url"]); assertEquals(listOf("1_f"), r.item.attachments); assertEquals("only a note", r.item.notes)
        assertTrue(r.alsoChanged.isEmpty())
    }

    @Test fun aFieldChangedInTheFormAndElsewhereKeepsBoth() {
        val opened = login(); val v = Vault("A", State(listOf(opened)))
        v.field("password", "from-B", t0 + 5)
        val r = VaultVersions.saveForm(opened, opened.copy(fields = opened.fields + ("password" to "typed")), v.item()!!)
        assertEquals(setOf("f:password"), r.alsoChanged); v.save(r.item, t0 + 9, r.alsoChanged)
        assertEquals("typed", v.item()!!.fields["password"]); assertEquals(listOf("password" to "from-B"), v.others())
    }

    @Test fun whatTheFormClearedIsCleared() {
        val opened = login(); val r = VaultVersions.saveForm(opened, opened.copy(fields = opened.fields - "username"), opened)
        assertEquals(mapOf("password" to "old"), r.item.fields)
        val same = VaultVersions.saveForm(opened, opened.copy(fields = opened.fields + ("password" to "x")), opened.copy(fields = opened.fields + ("password" to "x")))
        assertTrue("both chose the same value", same.alsoChanged.isEmpty())
    }

    // ---- Random histories --------------------------------------------------------------------------------------------------------------

    /**
     * Several phones edit, delete, attach, detach, choose, open stale forms and meet in random order, with clocks that disagree. Every
     * value is unique, and the test keeps its own list of what a person has knowingly replaced or removed.
     */
    private class World(val r: Random, val t0: Long, val phones: Int, val ids: List<String>) {
        val vaults = Array(phones) { Vault("P$it") }
        val skew = LongArray(phones) { (r.nextInt(5) - 2) * 40L }
        val written = HashSet<Pair<String, String>>(); val settled = HashSet<Pair<String, String>>()   // (item, password)
        val attached = HashSet<Pair<String, String>>(); val detached = HashSet<Pair<String, String>>()
        val snapshots = ArrayList<State>()
        private var n = 0; private var clock = 0L

        private fun current(i: VaultItem) = i.fields["password"]?.let { i.id to it }
        fun step() {
            clock += r.nextInt(3); val p = r.nextInt(phones); val v = vaults[p]; val at = t0 + clock + skew[p]; val id = ids[r.nextInt(ids.size)]; val item = v.item(id)
            when (val what = r.nextInt(12)) {
                0, 1, 2 -> {   // a password, or a new item
                    val value = "v${n++}"; written += id to value
                    if (item == null) { v.save(VaultItem(id = id, type = ItemType.LOGIN, title = "T", fields = mapOf("password" to value), created = t0, updated = at), at) }
                    else { current(item)?.let { settled += it }; v.field("password", value, at, id) }
                }
                3 -> if (item != null) v.save(item.copy(favorite = !item.favorite), at)
                4 -> if (item != null) v.save(item.copy(notes = "n${n++}"), at)
                5 -> if (item != null) { val f = "${n++}_f"; attached += id to f; v.save(item.copy(attachments = item.attachments + f), at) }
                6 -> if (item != null && item.attachments.isNotEmpty()) { val f = item.attachments[r.nextInt(item.attachments.size)]; detached += id to f; v.save(item.copy(attachments = item.attachments - f), at) }
                7 -> if (item != null && r.nextInt(2) == 0) {
                    current(item)?.let { settled += it }; VaultVersions.others(item).forEach { settled += id to it.value }; item.attachments.forEach { detached += id to it }
                    v.delete(at, id)
                }
                8 -> if (item != null) VaultVersions.others(item).filter { it.field == "password" }.firstOrNull()?.let { o ->
                    if (r.nextBoolean()) { settled += id to o.value; v.state = VaultMerge.save(v.state, item, v.name, at, dropOther = o) }
                    else v.save(VaultVersions.swapIn(item, o), at, setOf(VaultVersions.cellOf(o)))
                }
                else -> {   // two phones meet, either way round
                    val q = r.nextInt(phones); val m = VaultMerge.merge(v.state, vaults[q].state); assertEquals(m, VaultMerge.merge(vaults[q].state, v.state))
                    v.state = m; if (what > 9) vaults[q].state = m
                }
            }
            if (r.nextInt(4) == 0) snapshots += v.state
        }
    }

    @Test fun nothingIsLostInRandomHistories() {
        val r = Random(20261223)
        repeat(400) { round ->
            val w = World(r, t0, 2 + r.nextInt(3), listOf("a", "b")); repeat(10 + r.nextInt(30)) { w.step() }
            val end = w.vaults.fold(State()) { s, v -> VaultMerge.merge(s, v.state) }
            for ((id, value) in w.written - w.settled) {
                val item = end.items.firstOrNull { it.id == id }
                assertTrue("round $round: $id=$value vanished", item != null && (item.fields["password"] == value || VaultVersions.others(item).any { it.field == "password" && it.value == value }))
            }
            for ((id, file) in w.attached - w.detached) assertTrue("round $round: the file $file of $id vanished", end.items.any { it.id == id && file in it.attachments })
        }
    }

    @Test fun phonesConvergeWhateverTheOrder_randomHistories() {
        val r = Random(8)
        repeat(300) {
            val w = World(r, t0, 4, listOf("a", "b", "c")); repeat(40) { w.step() }
            val states = w.vaults.map { it.state } + w.snapshots
            val all = states.fold(State()) { s, x -> VaultMerge.merge(s, x) }
            repeat(4) { assertEquals(all, states.shuffled(r).fold(State()) { s, x -> if (r.nextBoolean()) VaultMerge.merge(s, x) else VaultMerge.merge(x, s) }) }
            // Through a shared copy, the way the app does it, with the synced copy written and read each time.
            var server = State()
            for (v in w.vaults.toList().shuffled(r) + w.vaults) { v.state = VaultMerge.merge(v.state, server); server = VaultSyncCodec.decode(VaultSyncCodec.encode(VaultSyncDoc(items = v.state.items, tombstones = v.state.tombstones))).let { State(it.items, it.tombstones) } }
            for (v in w.vaults) { v.state = VaultMerge.merge(v.state, server); assertEquals(v.state, w.vaults[0].state) }
            assertEquals(VaultSyncCodec.digest(w.vaults[0].state, emptyList()), VaultSyncCodec.digest(VaultMerge.normalize(server), emptyList()))
        }
    }

    @Test fun mergeIsAJoin_randomHistories() {
        val r = Random(77)
        repeat(300) {
            val w = World(r, t0, 4, listOf("a")); repeat(30) { w.step() }
            val pool = w.vaults.map { it.state } + w.snapshots
            repeat(15) {
                val a = pool[r.nextInt(pool.size)]; val b = pool[r.nextInt(pool.size)]; val c = pool[r.nextInt(pool.size)]
                val ab = VaultMerge.merge(a, b)
                assertEquals("order", ab, VaultMerge.merge(b, a)); assertEquals("grouping", VaultMerge.merge(ab, c), VaultMerge.merge(a, VaultMerge.merge(b, c)))
                assertEquals("again", ab, VaultMerge.merge(ab, b)); assertEquals("itself", ab, VaultMerge.merge(ab, ab)); assertEquals("canonical", ab, VaultMerge.normalize(ab))
            }
        }
    }

    @Test fun aLateFormNeverRevertsAnything_random() {
        val r = Random(5); val keys = listOf("username", "password", "url", "email")
        repeat(500) {
            val opened = login("a", *keys.filter { r.nextBoolean() }.map { it to "o$it" }.toTypedArray())
            val live = opened.copy(fields = opened.fields.mapValues { if (r.nextInt(3) == 0) "live-${it.key}" else it.value }.filter { r.nextInt(6) != 0 })
            val form = opened.copy(fields = opened.fields.mapValues { if (r.nextInt(3) == 0) "form-${it.key}" else it.value })
            val saved = VaultVersions.saveForm(opened, form, live).item
            for (k in keys) assertEquals(k, if (form.fields[k] == opened.fields[k]) live.fields[k] else form.fields[k], saved.fields[k])
        }
    }

    @Test fun `older values of a long note have a size limit, and the newest always stays`() {
        fun grow(size: Int, edits: Int): VaultItem {
            var item = VaultItem(id = "n", type = ItemType.NOTE, title = "n", notes = "0".repeat(size), created = 1, updated = 1)
            for (i in 1..edits) item = VaultVersions.edit(item, null, item.copy(notes = "$i " + "x".repeat(size)), "me", 1000L * i, keep = setOf(VaultVersions.NOTES))
            return item
        }
        val kept = VaultVersions.others(grow(8_000, 30))
        assertTrue(kept.sumOf { it.value.length } <= VaultVersions.MAX_OTHERS_CHARS); assertTrue(kept.size in 2..VaultVersions.MAX_OTHERS)
        assertTrue(kept.last().value.startsWith("29 "))
        assertEquals("a single value above the limit is still kept", 1, VaultVersions.others(grow(100_000, 3)).size)
        assertEquals("short values are only limited by count", VaultVersions.MAX_OTHERS, VaultVersions.others(grow(20, 30)).size)
    }
}
