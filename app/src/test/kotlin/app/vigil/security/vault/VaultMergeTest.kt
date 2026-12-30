package app.vigil.security.vault

import app.vigil.security.vault.VaultMerge.State
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.Random

/** The rules that decide what a vault looks like after two phones' copies meet. Every phone must reach the same answer. */
class VaultMergeTest {
    private val day = 86_400_000L
    private val t0 = 1_800_000_000_000L

    private fun login(id: String, updated: Long, title: String = "Site $id", password: String = "pw-$id", favorite: Boolean = false, fields: Map<String, String>? = null) =
        VaultItem(id = id, type = ItemType.LOGIN, title = title, fields = fields ?: mapOf("username" to "sam", "password" to password), favorite = favorite, created = t0, updated = updated)

    private fun passkey(id: String, updated: Long, signCount: String = "0", lastUsed: String = "", title: String = "example.com") =
        VaultItem(id = id, type = ItemType.PASSKEY, title = title, created = t0, updated = updated,
            fields = mapOf("rpId" to "example.com", "userName" to "sam", "credentialId" to "cred-$id", "privateKey" to "key-$id", "algorithm" to "-7", "signCount" to signCount, "lastUsed" to lastUsed))

    private fun state(vararg entries: Any): State = State(entries.filterIsInstance<VaultItem>(), entries.filterIsInstance<VaultTombstone>())
    private fun State.item(id: String) = items.firstOrNull { it.id == id }
    private fun State.tomb(id: String) = tombstones.firstOrNull { it.id == id }
    private fun bothWays(a: State, b: State): State { val ab = VaultMerge.merge(a, b); assertEquals("merge must not depend on the order", ab, VaultMerge.merge(b, a)); return ab }

    // ---- Edits -----------------------------------------------------------------------------------------------------------

    @Test fun newerEditFromTheOtherPhoneWins() {
        val m = bothWays(state(login("a", t0 + 1, password = "old")), state(login("a", t0 + 2, password = "new")))
        assertEquals("new", m.item("a")!!.fields["password"]); assertEquals(1, m.items.size)
    }

    @Test fun aCopyThatIsMerelyBehindChangesNothing() {
        val stale = login("a", t0 + 2, password = "stale")
        val r = VaultMerge.mergeInto(state(VaultVersions.edit(stale, null, stale.copy(fields = stale.fields + ("password" to "mine")), "A", t0 + 9)), state(stale))
        assertEquals("mine", r.state.item("a")!!.fields["password"]); assertFalse(r.changed); assertEquals(VaultMerge.Stats(), r.stats)
    }

    @Test fun itemOnlyOnThisPhoneStays() {
        val r = VaultMerge.mergeInto(state(login("a", t0)), state())
        assertEquals(1, r.state.items.size); assertFalse(r.changed)
    }

    @Test fun itemOnlyOnTheOtherPhoneIsAdded() {
        val r = VaultMerge.mergeInto(state(login("a", t0)), state(login("b", t0)))
        assertEquals(listOf("a", "b"), r.state.items.map { it.id }); assertTrue(r.changed); assertEquals(VaultMerge.Stats(added = 1), r.stats)
    }

    @Test fun twoEmptyVaultsStayEmpty() { assertEquals(State(), bothWays(State(), State())) }

    @Test fun identicalCopiesChangeNothing() {
        val a = state(login("a", t0), login("b", t0 + 5))
        val r = VaultMerge.mergeInto(a, a)
        assertFalse(r.changed); assertEquals(VaultMerge.Stats(), r.stats); assertEquals(a, r.state)
    }

    @Test fun sameMillisecondDifferentContentHasOneWinnerEverywhere() {
        val x = login("a", t0 + 5, password = "alpha"); val y = login("a", t0 + 5, password = "omega")
        val m = bothWays(state(x), state(y))
        assertEquals(1, m.items.size)
        assertEquals(m, bothWays(state(y), state(x)))
        assertEquals("the winner of a tie is decided by content, not by who merges", m.item("a"), VaultMerge.merge(state(y, x), State()).item("a"))
    }

    @Test fun orderOfFieldsInsideAnItemDoesNotMatter() {
        val x = login("a", t0, fields = linkedMapOf("username" to "sam", "password" to "p", "url" to "https://x.example"))
        val y = login("a", t0, fields = linkedMapOf("url" to "https://x.example", "password" to "p", "username" to "sam"))
        assertEquals(VaultMerge.contentKey(x), VaultMerge.contentKey(y))
        assertFalse(VaultMerge.mergeInto(state(x), state(y)).changed)
    }

    @Test fun togglingAFavoriteIsAnEditLikeAnyOther() {
        val m = bothWays(state(login("a", t0 + 1)), state(login("a", t0 + 2, favorite = true)))
        assertTrue(m.item("a")!!.favorite)
    }

    @Test fun editsToDifferentItemsBothSurvive() {
        val a = state(login("a", t0 + 5, password = "a2"), login("b", t0 + 1, password = "b1"))
        val b = state(login("a", t0 + 1, password = "a1"), login("b", t0 + 5, password = "b2"))
        val m = bothWays(a, b)
        assertEquals("a2", m.item("a")!!.fields["password"]); assertEquals("b2", m.item("b")!!.fields["password"])
    }

    @Test fun attachmentListTravelsWithTheWinningCopy() {
        val withFile = login("a", t0 + 2).copy(attachments = listOf("uuid_scan.pdf"))
        assertEquals(listOf("uuid_scan.pdf"), bothWays(state(login("a", t0 + 1)), state(withFile)).item("a")!!.attachments)
    }

    // ---- Deletions --------------------------------------------------------------------------------------------------------

    @Test fun deletionBeatsAnOlderEdit() {
        val m = bothWays(state(login("a", t0 + 1)), state(VaultTombstone("a", t0 + 2)))
        assertNull(m.item("a")); assertEquals(t0 + 2, m.tomb("a")!!.deletedAt)
    }

    @Test fun deletionLosesToANewerEdit() {
        val m = bothWays(state(login("a", t0 + 3, password = "kept")), state(VaultTombstone("a", t0 + 2)))
        assertEquals("kept", m.item("a")!!.fields["password"])
    }

    @Test fun deletionAndEditInTheSameMillisecondDeletes() {
        val m = bothWays(state(login("a", t0 + 2)), state(VaultTombstone("a", t0 + 2)))
        assertNull(m.item("a")); assertEquals(1, m.tombstones.size)
    }

    @Test fun ofTwoDeletionsTheNewerIsKept() {
        assertEquals(t0 + 9, bothWays(state(VaultTombstone("a", t0 + 2)), state(VaultTombstone("a", t0 + 9))).tomb("a")!!.deletedAt)
    }

    @Test fun deletionFromTheOtherPhoneRemovesTheItemHere() {
        val r = VaultMerge.mergeInto(state(login("a", t0 + 1), login("b", t0 + 1)), state(VaultTombstone("a", t0 + 5)))
        assertEquals(listOf("b"), r.state.items.map { it.id }); assertEquals(VaultMerge.Stats(removed = 1), r.stats); assertTrue(r.changed)
    }

    @Test fun deletionOfAnItemThisPhoneNeverHadIsStillRemembered() {
        val r = VaultMerge.mergeInto(state(login("b", t0)), state(VaultTombstone("a", t0 + 5)))
        assertEquals("a third phone may still hold the item", 1, r.state.tombstones.size); assertEquals(0, r.stats.removed)
    }

    @Test fun deletingOneItemLeavesTheOthersAlone() {
        val m = bothWays(state(login("a", t0), login("b", t0), login("c", t0)), state(VaultTombstone("b", t0 + 1)))
        assertEquals(listOf("a", "c"), m.items.map { it.id })
    }

    @Test fun deletionOnThisPhoneSurvivesAnOlderCopyOnTheServer() {
        val r = VaultMerge.mergeInto(state(VaultTombstone("a", t0 + 5)), state(login("a", t0 + 1)))
        assertNull(r.state.item("a")); assertFalse("this phone already had it deleted", r.changed)
    }

    // ---- Attempts to bring a deleted item back ------------------------------------------------------------------------------

    @Test fun aPhoneThatWasAwayDoesNotBringADeletedItemBack() {
        val group = state(VaultTombstone("a", t0 + 10 * day), login("b", t0))
        val stalePhone = state(login("a", t0 + day), login("b", t0))
        val m = bothWays(group, stalePhone)
        assertNull(m.item("a")); assertEquals(listOf("b"), m.items.map { it.id })
    }

    @Test fun mergingTheStaleCopyAgainAndAgainStillDoesNotBringItBack() {
        val stale = state(login("a", t0 + 1))
        var s = state(VaultTombstone("a", t0 + 2))
        repeat(5) { s = VaultMerge.merge(VaultMerge.merge(s, stale), stale) }
        assertNull(s.item("a")); assertEquals(1, s.tombstones.size)
    }

    @Test fun anEditMadeAfterTheDeletionBringsTheItemBackOnEveryPhone() {
        val deleted = state(VaultTombstone("a", t0 + 2)); val edited = state(login("a", t0 + 3, password = "back")); val old = state(login("a", t0 + 1))
        val one = VaultMerge.merge(VaultMerge.merge(deleted, edited), old)
        val two = VaultMerge.merge(deleted, VaultMerge.merge(old, edited))
        val three = VaultMerge.merge(VaultMerge.merge(old, deleted), edited)
        assertEquals(one, two); assertEquals(two, three); assertEquals("back", one.item("a")!!.fields["password"])
    }

    @Test fun theOneWayADeletedItemReturns_tombstoneExpiredBeforeAStalePhoneCameBack() {
        val now = t0 + 800 * day
        val group = VaultMerge.prune(state(VaultTombstone("a", t0 + 2)), now)
        assertTrue("after a year the tombstone is gone", group.tombstones.isEmpty())
        val m = VaultMerge.merge(group, state(login("a", t0 + 1)))
        assertEquals("documented edge: a phone away for longer than tombstones are kept brings the item back", 1, m.items.size)
    }

    @Test fun aTombstoneStillKeptBlocksTheSamePhone() {
        val now = t0 + 300 * day
        val group = VaultMerge.prune(state(VaultTombstone("a", t0 + 2)), now)
        assertNull(VaultMerge.merge(group, state(login("a", t0 + 1))).item("a"))
    }

    // ---- Clocks -----------------------------------------------------------------------------------------------------------

    @Test fun anEditOnAPhoneWithASlowClockIsStampedAfterTheCopyItReplaces() {
        val seen = login("a", t0 + 3_600_000)          // written by a phone whose clock is an hour ahead
        val slowNow = t0                                  // this phone's clock
        assertEquals(seen.updated + 1, VaultMerge.stampUpdate(seen, null, slowNow))
    }

    @Test fun anEditOnAPhoneWithAGoodClockUsesTheTime() { assertEquals(t0 + 50, VaultMerge.stampUpdate(login("a", t0), null, t0 + 50)) }

    @Test fun aNewItemIsStampedWithTheTime() { assertEquals(t0, VaultMerge.stampUpdate(null, null, t0)) }

    @Test fun puttingBackADeletedItemIsStampedAfterItsDeletion() {
        assertEquals(t0 + 501, VaultMerge.stampUpdate(null, VaultTombstone("a", t0 + 500), t0))
    }

    @Test fun anEditOnASlowClockStillWinsOverTheCopyItWasMadeFrom() {
        val seen = login("a", t0 + 3_600_000, password = "before")
        val mine = seen.copy(fields = seen.fields + ("password" to "after"), updated = VaultMerge.stampUpdate(seen, null, t0))
        assertEquals("after", bothWays(state(seen), state(mine)).item("a")!!.fields["password"])
    }

    @Test fun aDeletionOnASlowClockStillRemovesTheCopyItSaw() {
        val seen = login("a", t0 + 3_600_000)
        val tomb = VaultMerge.tombstoneFor(seen, t0)
        assertEquals(seen.updated + 1, tomb.deletedAt)
        assertNull(bothWays(state(seen), state(tomb)).item("a"))
    }

    @Test fun aDeletionOnAGoodClockUsesTheTime() { assertEquals(t0 + 99, VaultMerge.tombstoneFor(login("a", t0), t0 + 99).deletedAt) }

    @Test fun stampsDoNotOverflowAtTheEndOfTime() {
        val last = login("a", Long.MAX_VALUE)
        assertEquals(Long.MAX_VALUE, VaultMerge.stampUpdate(last, null, t0))
        assertEquals(Long.MAX_VALUE, VaultMerge.tombstoneFor(last, t0).deletedAt)
    }

    @Test fun datesFarInTheFutureAreCounted() {
        val s = state(login("a", t0), login("b", t0 + 2 * day), VaultTombstone("c", t0 + 30 * day), VaultTombstone("d", t0 - day))
        assertEquals(2, VaultMerge.futureDated(s, t0)); assertEquals(0, VaultMerge.futureDated(s, t0 + 40 * day))
    }

    @Test fun aFewHoursOfClockDifferenceIsNotReportedAsAFutureDate() { assertEquals(0, VaultMerge.futureDated(state(login("a", t0 + 6 * 3_600_000)), t0)) }

    @Test fun concurrentEditsAreOrderedByClock_theRemainingLimit() {
        // Neither phone saw the other's change. The phone with the faster clock wins even though it edited first in real time.
        val fastClockFirst = login("a", t0 + 600_000, password = "first-in-real-time")
        val slowClockSecond = login("a", t0 + 1_000, password = "second-in-real-time")
        assertEquals("first-in-real-time", bothWays(state(fastClockFirst), state(slowClockSecond)).item("a")!!.fields["password"])
    }

    // ---- Keeping the tombstones bounded ---------------------------------------------------------------------------------------

    @Test fun tombstonesOlderThanAYearAreDropped() {
        val now = t0 + 400 * day
        val p = VaultMerge.prune(state(VaultTombstone("old", t0), VaultTombstone("new", now - day)), now)
        assertEquals(listOf("new"), p.tombstones.map { it.id })
    }

    @Test fun tombstonesYoungerThanAYearAreKept() {
        val s = state(VaultTombstone("a", t0), VaultTombstone("b", t0 + day))
        assertSame("nothing to drop: the same object comes back", s, VaultMerge.prune(s, t0 + 364 * day))
    }

    @Test fun onlySoManyTombstonesAreKept_theNewest() {
        val many = State(tombstones = (1..VaultMerge.MAX_TOMBSTONES + 500).map { VaultTombstone("id-%05d".format(it), t0 + it) })
        val p = VaultMerge.prune(many, t0 + 30_000)
        assertEquals(VaultMerge.MAX_TOMBSTONES, p.tombstones.size)
        assertEquals("the 500 oldest went", t0 + 501, p.tombstones.minOf { it.deletedAt })
        assertEquals(p.tombstones.map { it.id }.sorted(), p.tombstones.map { it.id })
    }

    @Test fun pruningNeverTouchesItems() {
        val s = state(login("a", 1), login("b", t0), VaultTombstone("c", 1))
        assertEquals(s.items, VaultMerge.prune(s, t0 + 1000 * day).items)
    }

    @Test fun pruningTwiceIsTheSameAsOnce() {
        val s = State(tombstones = (1..2100).map { VaultTombstone("id-$it", t0 + it * day / 4) })
        val once = VaultMerge.prune(s, t0 + 500 * day)
        assertEquals(once, VaultMerge.prune(once, t0 + 500 * day))
    }

    @Test fun aTombstoneDatedInTheFutureIsBoundedByCountNotAge() {
        val s = state(VaultTombstone("future", t0 + 5000 * day))
        assertEquals(1, VaultMerge.prune(s, t0).tombstones.size)
        assertEquals(0, VaultMerge.prune(s, t0, maxCount = 0).tombstones.size)
    }

    @Test fun pruningWithACustomBound() {
        val s = state(VaultTombstone("a", t0), VaultTombstone("b", t0 + 1), VaultTombstone("c", t0 + 2))
        assertEquals(listOf("b", "c"), VaultMerge.prune(s, t0 + 3, maxCount = 2).tombstones.map { it.id })
        assertEquals(listOf("c"), VaultMerge.prune(s, t0 + 3, maxAgeMs = 1).tombstones.map { it.id })
    }

    @Test fun applyMergesThenPrunesAndSaysWhetherThisPhoneChanged() {
        val now = t0 + 400 * day
        val r = VaultMerge.apply(state(login("a", now - 5), VaultTombstone("gone", t0)), state(login("b", now - 5), VaultTombstone("gone2", t0)), now)
        assertEquals(listOf("a", "b"), r.state.items.map { it.id }); assertTrue(r.state.tombstones.isEmpty()); assertTrue(r.changed)
        val again = VaultMerge.apply(r.state, r.state, now)
        assertFalse(again.changed)
        assertFalse("no copy from the server and nothing expired: nothing to save", VaultMerge.apply(state(login("a", now)), null, now).changed)
    }

    // ---- Passkeys ---------------------------------------------------------------------------------------------------------------

    @Test fun passkeyCounterIsTheHighest_whenTheOtherCopyWins() {
        val m = bothWays(state(passkey("p", t0 + 1, signCount = "9")), state(passkey("p", t0 + 2, signCount = "4")))
        assertEquals("9", m.item("p")!!.fields["signCount"]); assertEquals(t0 + 2, m.item("p")!!.updated)
    }

    @Test fun passkeyCounterIsTheHighest_whenThisCopyWins() {
        val r = VaultMerge.mergeInto(state(passkey("p", t0 + 5, signCount = "3")), state(passkey("p", t0 + 1, signCount = "12")))
        assertEquals("12", r.state.item("p")!!.fields["signCount"]); assertEquals(1, r.stats.updated); assertTrue(r.changed)
    }

    @Test fun passkeyLastUsedIsTheLatest_andEmptyMeansNever() {
        val m = bothWays(state(passkey("p", t0 + 1, lastUsed = "")), state(passkey("p", t0 + 1, lastUsed = (t0 + 77).toString())))
        assertEquals((t0 + 77).toString(), m.item("p")!!.fields["lastUsed"])
        assertEquals("", bothWays(state(passkey("q", t0)), state(passkey("q", t0))).item("q")!!.fields["lastUsed"])
    }

    @Test fun passkeyUsedOnTwoPhonesAtOnceKeepsBothCounts() {
        val a = passkey("p", t0 + 10, signCount = "5", lastUsed = (t0 + 10).toString())
        val b = passkey("p", t0 + 11, signCount = "4", lastUsed = (t0 + 11).toString())
        val m = bothWays(state(a), state(b)).item("p")!!
        assertEquals("5", m.fields["signCount"]); assertEquals((t0 + 11).toString(), m.fields["lastUsed"])
    }

    @Test fun countersDoNotDecideWhichCopyWins() {
        val a = passkey("p", t0, signCount = "50", title = "Alpha"); val b = passkey("p", t0, signCount = "1", title = "Beta")
        val m = bothWays(state(a), state(b)).item("p")!!
        val byContent = m
        assertEquals("the counter is merged separately", "50", m.fields["signCount"])
        // Swap the counters: the same copy must still win.
        val m2 = bothWays(state(a.copy(fields = a.fields + ("signCount" to "1"))), state(b.copy(fields = b.fields + ("signCount" to "50")))).item("p")!!
        assertEquals(byContent.title, m2.title); assertEquals("50", m2.fields["signCount"])
    }

    @Test fun aDeletedPasskeyRemembersItsCounter() {
        val tomb = VaultMerge.tombstoneFor(passkey("p", t0, signCount = "41", lastUsed = (t0 - 5).toString()), t0 + 1)
        assertEquals(41, tomb.signCount); assertEquals(t0 - 5, tomb.lastUsed)
        val back = passkey("p", t0 + 100, signCount = "2")
        assertEquals("the counter cannot go backwards when the passkey returns", "41", bothWays(state(tomb), state(back)).item("p")!!.fields["signCount"])
    }

    @Test fun passkeyCounterSurvivesAnyMergeOrderAcrossADeletion() {
        val old = state(passkey("p", t0 + 1, signCount = "5")); val del = state(VaultTombstone("p", t0 + 2)); val back = state(passkey("p", t0 + 3, signCount = "3"))
        val one = VaultMerge.merge(VaultMerge.merge(old, del), back); val two = VaultMerge.merge(old, VaultMerge.merge(del, back))
        assertEquals(one, two); assertEquals("5", one.item("p")!!.fields["signCount"])
    }

    @Test fun countersAreWrittenInOneSpelling() {
        val n = VaultMerge.normalize(state(passkey("p", t0, signCount = "007", lastUsed = "0")))
        assertEquals("7", n.item("p")!!.fields["signCount"]); assertEquals("", n.item("p")!!.fields["lastUsed"])
    }

    @Test fun anUnreadableCounterCountsAsZero() {
        assertEquals(0, VaultMerge.counter(passkey("p", t0, signCount = "many"), "signCount"))
        assertEquals(0, VaultMerge.counter(passkey("p", t0, signCount = "-4"), "signCount"))
        assertEquals("6", bothWays(state(passkey("p", t0, signCount = "junk")), state(passkey("p", t0, signCount = "6"))).item("p")!!.fields["signCount"])
    }

    @Test fun aLoginWithAFieldNamedSignCountIsNotTreatedAsAPasskey() {
        val a = login("a", t0 + 2, fields = mapOf("signCount" to "1")); val b = login("a", t0 + 1, fields = mapOf("signCount" to "99"))
        assertEquals("1", bothWays(state(a), state(b)).item("a")!!.fields["signCount"])
    }

    @Test fun passkeySecretsTravelUnchanged() {
        val p = passkey("p", t0 + 2, signCount = "1")
        val m = bothWays(state(p), state(passkey("p", t0 + 1, signCount = "8"))).item("p")!!
        assertEquals(p.fields["privateKey"], m.fields["privateKey"]); assertEquals(p.fields["credentialId"], m.fields["credentialId"])
    }

    // ---- Idempotence, commutativity, associativity -----------------------------------------------------------------------------

    private val ids = listOf("a", "b", "c", "d", "e", "f", "g", "p1", "p2")   // p* are passkeys: an id never changes its type
    private fun randomItem(r: Random): VaultItem {
        val id = ids[r.nextInt(ids.size)]; val updated = t0 + r.nextInt(6)
        return if (id.startsWith("p")) passkey(id, updated, signCount = listOf("0", "3", "7", "12", "007")[r.nextInt(5)], lastUsed = listOf("", "0", (t0 + r.nextInt(4)).toString())[r.nextInt(3)], title = "rp${r.nextInt(2)}")
        else login(id, updated, title = "T${r.nextInt(3)}", password = "pw${r.nextInt(3)}", favorite = r.nextBoolean())
    }
    private fun randomState(r: Random): State {
        val items = (0 until r.nextInt(7)).map { randomItem(r) }
        val tombs = (0 until r.nextInt(4)).map { val id = ids[r.nextInt(ids.size)]; VaultTombstone(id, t0 + r.nextInt(6), if (id.startsWith("p")) r.nextInt(15).toLong() else 0, if (id.startsWith("p")) (r.nextInt(3) * (t0 + 2)) else 0) }
        return State(items, tombs)
    }

    @Test fun mergingACopyWithItselfChangesNothing_random() {
        val r = Random(20261222)
        repeat(500) { val s = randomState(r); val n = VaultMerge.normalize(s); assertEquals(n, VaultMerge.merge(s, s)); assertEquals(n, VaultMerge.merge(n, n)); assertEquals(n, VaultMerge.normalize(n)) }
    }

    @Test fun mergingIsCommutative_random() {
        val r = Random(7)
        repeat(1000) { val a = randomState(r); val b = randomState(r); assertEquals(VaultMerge.merge(a, b), VaultMerge.merge(b, a)) }
    }

    @Test fun mergingIsAssociative_random() {
        val r = Random(11)
        repeat(1000) {
            val a = randomState(r); val b = randomState(r); val c = randomState(r)
            assertEquals(VaultMerge.merge(VaultMerge.merge(a, b), c), VaultMerge.merge(a, VaultMerge.merge(b, c)))
        }
    }

    @Test fun mergingAgainAddsNothing_random() {
        val r = Random(13)
        repeat(500) { val a = randomState(r); val b = randomState(r); val ab = VaultMerge.merge(a, b); assertEquals(ab, VaultMerge.merge(ab, b)); assertEquals(ab, VaultMerge.merge(a, ab)) }
    }

    @Test fun phonesThatSyncInAnyOrderEndUpIdentical_randomSequences() {
        val r = Random(424242)
        repeat(200) {
            val phones = Array(4) { randomState(r) }
            val everything = phones.fold(State()) { acc, s -> VaultMerge.merge(acc, s) }
            // Random pairwise syncs through a shared copy, then one full round so everyone has seen everything.
            var server = State()
            repeat(12) { val i = r.nextInt(phones.size); server = VaultMerge.merge(server, phones[i]); phones[i] = VaultMerge.merge(phones[i], server) }
            val order = phones.indices.shuffled(r)
            for (i in order) { server = VaultMerge.merge(server, phones[i]); phones[i] = server }
            for (i in order) phones[i] = VaultMerge.merge(phones[i], server)
            for (p in phones) assertEquals(everything, p)
        }
    }

    @Test fun mergeIntoGivesTheSameVaultAsMerge_random() {
        val r = Random(99)
        repeat(300) {
            val local = randomState(r); val remote = randomState(r)
            val res = VaultMerge.mergeInto(local, remote)
            assertEquals(VaultMerge.merge(local, remote), res.state)
            assertEquals(res.changed, res.state != VaultMerge.normalize(local))
            val before = VaultMerge.normalize(local).items.map { it.id }.toSet(); val after = res.state.items.map { it.id }.toSet()
            assertEquals((after - before).size, res.stats.added); assertEquals((before - after).size, res.stats.removed)
        }
    }

    // ---- Tidying ------------------------------------------------------------------------------------------------------------------

    @Test fun duplicatesInsideOneCopyAreResolvedByTheSameRules() {
        val n = VaultMerge.normalize(state(login("a", t0 + 1, password = "old"), login("a", t0 + 2, password = "new"), VaultTombstone("b", t0), VaultTombstone("b", t0 + 4), login("b", t0 + 1)))
        assertEquals("new", n.item("a")!!.fields["password"]); assertNull(n.item("b")); assertEquals(t0 + 4, n.tomb("b")!!.deletedAt); assertEquals(1, n.items.size)
    }

    @Test fun entriesWithoutAnIdAreIgnored() {
        assertEquals(State(), VaultMerge.normalize(state(login("", t0), VaultTombstone("", t0))))
    }

    @Test fun decoyItemsFromTheServerAreIgnored() {
        val decoy = login("bait", t0).copy(decoy = true)
        val r = VaultMerge.mergeInto(state(login("a", t0)), state(decoy, login("b", t0)))
        assertEquals(listOf("a", "b"), r.state.items.map { it.id })
    }

    @Test fun sameIgnoresOrder() {
        val a = state(login("a", t0), login("b", t0), VaultTombstone("x", t0)); val b = State(a.items.reversed(), a.tombstones)
        assertTrue(VaultMerge.same(a, b)); assertFalse(VaultMerge.same(a, state(login("a", t0))))
    }

    @Test fun resultIsSortedSoTwoPhonesProduceTheSameBytes() {
        val m = VaultMerge.merge(state(login("z", t0), login("m", t0)), state(login("a", t0), VaultTombstone("y", t0), VaultTombstone("b", t0)))
        assertEquals(listOf("a", "m", "z"), m.items.map { it.id }); assertEquals(listOf("b", "y"), m.tombstones.map { it.id })
    }

    @Test fun statsCountWhatChangedForThisPhone() {
        val local = state(login("keep", t0), login("edit", t0 + 1), login("gone", t0 + 1))
        val edited = local.items[1].let { VaultVersions.edit(it, null, it.copy(fields = it.fields + ("password" to "new")), "B", t0 + 2) }
        val remote = state(edited, VaultTombstone("gone", t0 + 2), login("new1", t0), login("new2", t0))
        assertEquals(VaultMerge.Stats(added = 2, updated = 1, removed = 1), VaultMerge.mergeInto(local, remote).stats)
    }

    @Test fun contentKeyTellsDifferentItemsApart() {
        assertNotEquals(VaultMerge.contentKey(login("a", t0, title = "ab", password = "c")), VaultMerge.contentKey(login("a", t0, title = "a", password = "bc")))
        assertEquals("the time of the edit is not part of the content", VaultMerge.contentKey(login("a", t0)), VaultMerge.contentKey(login("a", t0 + 9)))
        assertNotEquals(VaultMerge.fullKey(login("a", t0)), VaultMerge.fullKey(login("a", t0 + 9)))
    }

    // ---- The list of phones ---------------------------------------------------------------------------------------------------------

    @Test fun theNewestEntryOfEachPhoneIsKept() {
        val m = VaultMerge.mergeDevices(listOf(VaultSyncDevice("1", "Old name", t0)), listOf(VaultSyncDevice("1", "New name", t0 + 5), VaultSyncDevice("2", "Tablet", t0)))
        assertEquals(listOf("New name", "Tablet"), m.map { it.name })
        assertEquals(m, VaultMerge.mergeDevices(listOf(VaultSyncDevice("1", "New name", t0 + 5), VaultSyncDevice("2", "Tablet", t0)), listOf(VaultSyncDevice("1", "Old name", t0))))
    }

    @Test fun aPhoneThatLeftStaysMarkedOnATie() {
        val a = listOf(VaultSyncDevice("1", "Phone", t0, left = true)); val b = listOf(VaultSyncDevice("1", "Phone", t0))
        assertTrue(VaultMerge.mergeDevices(a, b).single().left); assertTrue(VaultMerge.mergeDevices(b, a).single().left)
    }

    @Test fun phonesNotSeenForAYearAndPhonesThatLeftAreForgotten() {
        val now = t0 + 400 * day
        val kept = VaultMerge.pruneDevices(listOf(VaultSyncDevice("old", "Old", t0), VaultSyncDevice("left", "Left", now - 100 * day, left = true),
            VaultSyncDevice("leftRecently", "L", now - 10 * day, left = true), VaultSyncDevice("active", "A", now - day)), now)
        assertEquals(listOf("active", "leftRecently"), kept.map { it.id })
    }

    @Test fun theListOfPhonesIsCapped() {
        val many = (1..40).map { VaultSyncDevice("d%02d".format(it), "Phone $it", t0 + it) }
        val kept = VaultMerge.pruneDevices(many, t0 + 100)
        assertEquals(VaultMerge.MAX_DEVICES, kept.size); assertTrue(kept.none { it.id == "d01" }); assertTrue(kept.any { it.id == "d40" })
    }
}
