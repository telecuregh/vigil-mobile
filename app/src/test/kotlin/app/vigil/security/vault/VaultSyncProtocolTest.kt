package app.vigil.security.vault

import kotlinx.serialization.json.addJsonObject
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import kotlinx.serialization.json.putJsonArray
import kotlinx.serialization.json.putJsonObject
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * The whole sync conversation against a pretend server that follows the real server's rules (and, where a test asks
 * for it, breaks them the way a hostile or restored server would).
 */
class VaultSyncProtocolTest {
    private val day = 86_400_000L
    private var time = 1_800_000_000_000L
    private val slept = ArrayList<Long>()
    private val clock = VaultSyncProtocol.Clock({ time }, { slept += it })
    private val server = PretendServer()

    // ---- A pretend server ----------------------------------------------------------------------------------------------------

    private inner class PretendServer : VaultSyncTransport {
        inner class Group(var secretHash: String) { var revision = 0L; var doc: ByteArray? = null; val files = LinkedHashMap<String, Pair<ByteArray, Long>>() }
        val groups = HashMap<String, Group>()
        val tickets = HashMap<String, ByteArray?>()
        val archive = ArrayList<Pair<Long, ByteArray>>()   // every document ever accepted, for replay tests
        var online = true
        var maxAttachmentBytes = 50_000L
        var maxGroupBytes = 200_000L
        var gets = 0; var puts = 0; var lists = 0
        var beforePut: (() -> Unit)? = null
        var loseNextRotateReply = false
        var answerGetWith: (() -> VaultSyncReply)? = null
        val today get() = time / day

        private fun err(status: Int, code: String) = VaultSyncReply(status, buildJsonObject { put("error", "x"); put("code", code) }.toString().toByteArray(), serverTime = time)
        private fun hash(b: ByteArray) = VaultSyncCrypto.sha256Hex(b)
        private fun group(keys: VaultSyncKeys): Any {
            if (!online) return VaultSyncReply(0)
            val g = groups[hash(keys.groupId)] ?: return err(404, "gone")
            if (g.secretHash != hash(keys.accessSecret)) return err(403, "secret")
            return g
        }
        private inline fun withGroup(keys: VaultSyncKeys, block: (Group) -> VaultSyncReply): VaultSyncReply = when (val g = group(keys)) { is VaultSyncReply -> g; else -> block(g as Group) }
        private fun ok(status: Int = 200, revision: Long = -1, body: ByteArray = VaultSyncReply.NO_BYTES) = VaultSyncReply(status, body, revision, time)

        override fun createGroup(keys: VaultSyncKeys): VaultSyncReply {
            if (!online) return VaultSyncReply(0)
            if (groups.containsKey(hash(keys.groupId))) return err(409, "exists")
            groups[hash(keys.groupId)] = Group(hash(keys.accessSecret))
            return ok(201, 0, buildJsonObject { put("revision", 0); put("idleDays", 400) }.toString().toByteArray())
        }
        override fun status(keys: VaultSyncKeys) = withGroup(keys) { g -> ok(200, g.revision, buildJsonObject { put("revision", g.revision); put("idleDays", 400) }.toString().toByteArray()) }
        override fun deleteGroup(keys: VaultSyncKeys) = withGroup(keys) { groups.remove(hash(keys.groupId)); ok(200, body = "{\"deleted\":true}".toByteArray()) }
        override fun getDoc(keys: VaultSyncKeys, etag: String?): VaultSyncReply {
            gets++
            answerGetWith?.let { return it() }
            return withGroup(keys) { g ->
                val doc = g.doc ?: return@withGroup ok(204, g.revision)
                if (etag == VaultSyncProtocol.etag(g.revision, hash(doc))) ok(304, g.revision) else ok(200, g.revision, doc)
            }
        }
        override fun putDoc(keys: VaultSyncKeys, baseRevision: Long, newRevision: Long, blob: ByteArray): VaultSyncReply {
            beforePut?.let { beforePut = null; it() }
            puts++
            return withGroup(keys) { g ->
                if (g.revision != baseRevision) return@withGroup VaultSyncReply(412, buildJsonObject { put("code", "revision"); put("revision", g.revision) }.toString().toByteArray(), g.revision, time)
                if (newRevision <= g.revision) return@withGroup err(400, "bad_revision")
                if (blob.size > maxGroupBytes) return@withGroup err(413, "doc_too_large")
                g.revision = newRevision; g.doc = blob; archive += newRevision to blob
                ok(200, newRevision)
            }
        }
        override fun rotate(keys: VaultSyncKeys, newAccessSecret: ByteArray, baseRevision: Long, newRevision: Long, blob: ByteArray) = withGroup(keys) { g ->
            if (g.revision != baseRevision) return@withGroup err(412, "revision")
            g.secretHash = hash(newAccessSecret); g.revision = newRevision; g.doc = blob; g.files.clear(); archive += newRevision to blob
            if (loseNextRotateReply) { loseNextRotateReply = false; VaultSyncReply(0) } else ok(200, newRevision)
        }
        override fun listAttachments(keys: VaultSyncKeys) = withGroup(keys) { g ->
            lists++
            ok(200, g.revision, buildJsonObject {
                putJsonArray("items") { for ((id, f) in g.files) addJsonObject { put("id", id); put("bytes", f.first.size); put("day", f.second) } }
                put("today", today); put("idleDays", 400); putJsonObject("limits") { put("attachmentBytes", maxAttachmentBytes) }
            }.toString().toByteArray())
        }
        override fun putAttachment(keys: VaultSyncKeys, slot: String, blob: ByteArray) = withGroup(keys) { g ->
            if (blob.size > maxAttachmentBytes) return@withGroup err(413, "attachment_too_large")
            if (g.files.values.sumOf { it.first.size } + blob.size > maxGroupBytes) return@withGroup err(413, "quota_bytes")
            if (slot in g.files) return@withGroup ok(200)
            g.files[slot] = blob to today; ok(201)
        }
        override fun getAttachment(keys: VaultSyncKeys, slot: String) = withGroup(keys) { g -> g.files[slot]?.let { ok(200, body = it.first) } ?: err(404, "no_attachment") }
        override fun deleteAttachment(keys: VaultSyncKeys, slot: String) = withGroup(keys) { g -> g.files.remove(slot); ok(200) }
        override fun postTicket(keys: VaultSyncKeys, ticketId: String, body: ByteArray) = withGroup(keys) {
            if (tickets.containsKey(ticketId)) return@withGroup err(409, "ticket_exists")
            tickets[ticketId] = body; ok(201)
        }
        val receipts = HashMap<String, ByteArray>()
        override fun postReceipt(ticketId: String, receipt: ByteArray): VaultSyncReply {
            if (!online) return VaultSyncReply(0)
            if (!tickets.containsKey(ticketId) || tickets[ticketId] != null) return err(404, "waiting")
            val have = receipts[ticketId]
            if (have != null && !have.contentEquals(receipt)) return err(409, "receipt_exists")
            receipts[ticketId] = receipt; return ok(201)
        }
        override fun getReceipt(ticketId: String): VaultSyncReply = if (!online) VaultSyncReply(0) else receipts[ticketId]?.let { ok(200, body = it) } ?: err(404, "waiting")
        override fun takeTicket(ticketId: String): VaultSyncReply {
            if (!online) return VaultSyncReply(0)
            if (!tickets.containsKey(ticketId)) return err(404, "waiting")
            val body = tickets[ticketId] ?: return err(410, "used")
            tickets[ticketId] = null
            return ok(200, body = body)
        }
    }

    // ---- A pretend phone: the same rules VaultStore applies, in memory ----------------------------------------------------------

    private inner class Phone(val name: String) : VaultSyncLocal {
        var items = listOf<VaultItem>()
        var tombstones = listOf<VaultTombstone>()
        var keys: VaultSyncKeys? = null
        var pending: VaultSyncKeys? = null
        var state: VaultSyncState? = null
        var stopped = VaultSyncStopped.NONE
        var locked = false
        var failSaves = false
        val files = HashMap<String, ByteArray>()
        var clockOffset = 0L
        private val now get() = time + clockOffset

        var editor = "e$name"
        private fun take(next: VaultMerge.State) { items = next.items; tombstones = next.tombstones }
        fun save(item: VaultItem, keep: Set<String> = emptySet()) = take(VaultMerge.save(VaultMerge.State(items, tombstones), item, editor, now, keep))
        fun others(id: String) = VaultVersions.others(items.first { it.id == id }).map { it.field to it.value }
        fun add(id: String, password: String = "pw-$id", attachments: List<String> = emptyList()) =
            save(VaultItem(id = id, type = ItemType.LOGIN, title = "Site $id", fields = mapOf("password" to password), attachments = attachments, created = now, updated = now))
        fun edit(id: String, password: String) = save(items.first { it.id == id }.let { it.copy(fields = it.fields + ("password" to password)) })
        fun delete(id: String) {
            val victim = items.firstOrNull { it.id == id } ?: return
            take(VaultMerge.delete(VaultMerge.State(items, tombstones), id, now, remember = state != null || stopped != VaultSyncStopped.NONE))
            files.keys.removeAll(VaultVersions.attachments(victim))
        }
        fun password(id: String) = items.firstOrNull { it.id == id }?.fields?.get("password")
        fun ids() = items.filter { !it.decoy }.map { it.id }.sorted()
        fun sync() = VaultSyncProtocol.sync(this, server, clock)

        override fun snapshot(): VaultSyncSnapshot? {
            if (locked) return null
            return VaultSyncSnapshot((keys ?: return null).copy(), state ?: return null, VaultMerge.State(items.filter { !it.decoy }, tombstones))
        }
        override fun merge(remote: VaultMerge.State?, now: Long): VaultMerge.Result? {
            if (locked || failSaves || state == null) return null
            val result = VaultMerge.apply(VaultMerge.State(items.filter { !it.decoy }, tombstones), remote, now)
            if (result.changed) {
                val kept = result.state.items.flatMap { VaultVersions.attachments(it) }.toSet()
                files.keys.retainAll(kept)
                items = result.state.items + items.filter { it.decoy }; tombstones = result.state.tombstones
            }
            return result
        }
        override fun update(change: (VaultSyncState) -> VaultSyncState): Boolean { if (locked) return false; state = change(state ?: return false); return true }
        override fun start(keys: VaultSyncKeys, state: VaultSyncState): Boolean { if (locked || failSaves) return false; this.keys = keys.copy(); this.state = state; editor += "+"; stopped = VaultSyncStopped.NONE; return true }
        override fun stop(reason: VaultSyncStopped): Boolean { keys?.wipe(); keys = null; pending = null; state = null; stopped = reason; return true }
        override fun setPendingKeys(keys: VaultSyncKeys?): Boolean { if (locked) return false; pending = keys?.copy(); state = state?.copy(pendingKeys = if (keys == null) "" else "sealed"); return true }
        override fun promotePendingKeys(change: (VaultSyncState) -> VaultSyncState): VaultSyncKeys? {
            val p = pending ?: return null
            keys = p; pending = null; state = change(state!!).copy(pendingKeys = "")
            return p.copy()
        }
        override fun attachmentSize(id: String): Long = files[id]?.size?.toLong() ?: -1
        override fun readAttachment(id: String): ByteArray? = files[id]?.copyOf()
        override fun writeAttachment(id: String, plain: ByteArray): Boolean { files[id] = plain.copyOf(); return true }
    }

    private fun turnOn(phone: Phone) = VaultSyncProtocol.enable(phone, server, clock, "dev-${phone.name}", phone.name, "https://vigil.example")

    /** The real pairing: the new phone shows its code, the old phone answers it, the new phone types the 6 digits. */
    private fun addPhone(from: Phone, to: Phone): VaultSyncOutcome {
        val joiner = VaultSyncPairing.newJoiner()
        val scanned = VaultSyncPairing.parse(joiner.qrText).publicKey!!
        val offer = VaultSyncProtocol.offer(from, server, scanned)
        assertEquals(VaultSyncOutcome.OK, offer.outcome)
        val ticket = VaultSyncProtocol.takeTicket(server, joiner)
        assertEquals(VaultSyncProtocol.Ticket.READY, ticket.ticket)
        assertEquals("no digits before the new phone has answered", VaultSyncProtocol.Receipt.WAITING, VaultSyncProtocol.checkReceipt(server, offer.offer!!).receipt)
        assertEquals(VaultSyncOutcome.OK, VaultSyncProtocol.leaveReceipt(server, joiner, ticket.opened!!))
        assertEquals(VaultSyncProtocol.Receipt.CONFIRMED, VaultSyncProtocol.checkReceipt(server, offer.offer!!).receipt)
        assertTrue(VaultSyncPairing.confirmMatches(ticket.opened!!.confirmCode, offer.offer!!.confirmCode))
        joiner.wipe()
        return VaultSyncProtocol.join(to, server, clock, ticket.opened!!.keys, "dev-${to.name}", to.name, "https://vigil.example", ticket.opened!!.revision)
    }

    private fun serverDoc(phone: Phone): VaultSyncDoc {
        val g = server.groups[VaultSyncCrypto.sha256Hex(phone.keys!!.groupId)]!!
        return VaultSyncCodec.decode(VaultSyncCrypto.openDoc(phone.keys!!, g.revision, g.doc!!))
    }
    private fun group(phone: Phone) = server.groups[VaultSyncCrypto.sha256Hex(phone.keys!!.groupId)]!!

    // ---- Turning on, joining, converging --------------------------------------------------------------------------------------

    @Test fun turningOnUploadsTheVaultEncrypted() {
        val a = Phone("A"); a.add("bank", password = "s3cret-Bank-Pw"); a.add("mail")
        assertEquals(VaultSyncOutcome.OK, turnOn(a))
        assertEquals(1, group(a).revision); assertEquals(1, a.state!!.lastRevision)
        assertEquals(listOf("bank", "mail"), serverDoc(a).items.map { it.id })
        val stored = String(group(a).doc!!, Charsets.ISO_8859_1)
        assertFalse(stored.contains("s3cret-Bank-Pw")); assertFalse(stored.contains("Site bank"))
        assertEquals(VaultSyncOutcome.OK.name, a.state!!.lastOutcome); assertEquals(time, a.state!!.lastSyncAt)
        assertEquals(listOf("A"), a.state!!.devices.map { it.name })
    }

    @Test fun aSecondPhoneJoinsAndGetsEverything() {
        val a = Phone("A"); a.add("bank"); a.add("mail"); turnOn(a)
        val b = Phone("B"); b.add("own")
        assertEquals(VaultSyncOutcome.OK, addPhone(a, b))
        assertEquals(listOf("bank", "mail", "own"), b.ids())
        assertEquals(2, b.state!!.lastAdded)
        assertEquals(VaultSyncOutcome.OK, a.sync())
        assertEquals("what B already had reaches A", listOf("bank", "mail", "own"), a.ids())
        assertEquals(listOf("A", "B"), a.state!!.devices.map { it.name }.sorted())
        assertTrue(a.keys!!.sameAs(b.keys!!))
    }

    @Test fun editsOnBothPhonesReachBoth() {
        val a = Phone("A"); a.add("x"); a.add("y"); turnOn(a); val b = Phone("B"); addPhone(a, b)
        time += 1000; a.edit("x", "from-A"); time += 1000; b.edit("y", "from-B")
        a.sync(); b.sync(); a.sync()
        assertEquals("from-A", b.password("x")); assertEquals("from-B", a.password("y"))
        assertEquals(a.items.sortedBy { it.id }, b.items.sortedBy { it.id })
    }

    @Test fun aDeletionReachesTheOtherPhone() {
        val a = Phone("A"); a.add("x"); a.add("y"); a.files["f_scan.pdf"] = ByteArray(10); turnOn(a); val b = Phone("B"); addPhone(a, b)
        time += 1000; a.delete("x"); a.sync(); b.sync()
        assertEquals(listOf("y"), b.ids()); assertEquals(1, b.state!!.lastRemoved)
        assertEquals(1, serverDoc(a).tombstones.size)
    }

    @Test fun aThirdPhoneThatWasAwayDoesNotBringTheDeletedItemBack() {
        val a = Phone("A"); a.add("x"); turnOn(a); val b = Phone("B"); addPhone(a, b); val c = Phone("C"); addPhone(a, c)
        time += day; a.delete("x"); a.sync(); b.sync()
        time += 30 * day; assertEquals(listOf("x"), c.ids())
        c.sync(); a.sync(); b.sync()
        assertTrue(a.ids().isEmpty() && b.ids().isEmpty() && c.ids().isEmpty())
    }

    @Test fun theNewerOfTwoEditsToTheSameItemWinsOnBothPhones() {
        val a = Phone("A"); a.add("x"); turnOn(a); val b = Phone("B"); addPhone(a, b)
        time += 1000; a.edit("x", "first"); time += 1000; b.edit("x", "second")
        b.sync(); a.sync(); b.sync()
        assertEquals("second", a.password("x")); assertEquals("second", b.password("x"))
    }

    @Test fun anEditOnAPhoneWhoseClockIsBehindStillReplacesWhatItSaw() {
        val a = Phone("A"); a.add("x"); turnOn(a); val b = Phone("B"); b.clockOffset = -3 * 3_600_000L; addPhone(a, b)
        time += 60_000; a.edit("x", "from-A"); a.sync(); b.sync()
        b.edit("x", "from-B-three-hours-behind"); b.sync(); a.sync()
        assertEquals("from-B-three-hours-behind", a.password("x"))
    }

    // ---- Doing no more than needed ---------------------------------------------------------------------------------------------

    @Test fun nothingChangedMeansNoUploadAndNoDownload() {
        val a = Phone("A"); a.add("x"); turnOn(a)
        val puts = server.puts
        time += 60_000
        assertEquals(VaultSyncOutcome.OK, a.sync())
        assertEquals(puts, server.puts); assertEquals(1, a.state!!.lastRevision)
        assertEquals("the server answered 304: only the revision check travelled", time, a.state!!.lastSyncAt)
    }

    @Test fun aPhoneRefreshesItsEntryInTheListOfPhonesOnceADay() {
        val a = Phone("A"); a.add("x"); turnOn(a)
        val puts = server.puts
        time += 23 * 3_600_000L; a.sync(); assertEquals(puts, server.puts)
        time += 2 * 3_600_000L; a.sync(); assertEquals(puts + 1, server.puts)
        assertEquals(time, serverDoc(a).devices.single().seen)
    }

    @Test fun aLocalChangeIsUploadedAtTheNextSync() {
        val a = Phone("A"); a.add("x"); turnOn(a)
        time += 5000; a.add("y"); a.sync()
        assertEquals(listOf("x", "y"), serverDoc(a).items.map { it.id }); assertEquals(2, group(a).revision)
    }

    @Test fun expiredTombstonesDoNotMakeTwoPhonesUploadForever() {
        val a = Phone("A"); a.add("x"); turnOn(a); val b = Phone("B"); b.clockOffset = -2 * 3_600_000L; addPhone(a, b); a.sync()
        a.delete("x"); a.sync(); b.sync()
        time += VaultMerge.TOMBSTONE_MAX_AGE_MS + 3_600_000L   // expired by A's clock, not yet by B's
        a.add("y"); a.sync(); b.sync(); a.sync()
        val settled = server.puts
        repeat(3) { time += 60_000; a.sync(); b.sync() }
        assertEquals("no phone keeps re-uploading over a tombstone the other already dropped", settled, server.puts)
    }

    // ---- When two phones write at once -------------------------------------------------------------------------------------------

    @Test fun whenAnotherPhoneWritesFirstThisOneMergesAndTriesAgain() {
        val a = Phone("A"); a.add("x"); turnOn(a); val b = Phone("B"); addPhone(a, b); a.sync()
        time += 1000; a.add("from-a"); b.add("from-b")
        server.beforePut = { assertEquals(VaultSyncOutcome.OK, b.sync()) }   // B slips in between A's download and upload
        assertEquals(VaultSyncOutcome.OK, a.sync())
        assertEquals(listOf("from-a", "from-b", "x"), a.ids())
        assertEquals(1, slept.size); assertTrue(slept[0] in 400..600)
        b.sync(); assertEquals(a.ids(), b.ids())
    }

    @Test fun afterFourCollisionsThePhoneGivesUpForNowAndLosesNothing() {
        val a = Phone("A"); a.add("x"); turnOn(a); val b = Phone("B"); addPhone(a, b); a.sync()
        a.add("mine")
        var n = 0
        fun collide() { n++; b.add("b$n"); b.sync(); server.beforePut = ::collide }
        server.beforePut = ::collide
        assertEquals(VaultSyncOutcome.BUSY, a.sync())
        server.beforePut = null
        assertEquals(VaultSyncProtocol.MAX_ATTEMPTS, slept.size)
        assertTrue("back-off grows", slept[1] > slept[0] && slept[2] > slept[1])
        assertTrue(a.ids().contains("mine")); assertEquals(VaultSyncOutcome.BUSY.name, a.state!!.lastOutcome)
        assertEquals(VaultSyncOutcome.OK, a.sync()); b.sync()
        assertTrue(b.ids().contains("mine"))
    }

    @Test fun aChangeMadeWhileASyncIsRunningIsNotLost() {
        val a = Phone("A"); a.add("x"); turnOn(a)
        time += 1000; a.add("y")
        server.beforePut = { a.add("typed-during-upload") }
        assertEquals(VaultSyncOutcome.OK, a.sync())
        assertTrue(a.ids().contains("typed-during-upload"))
        assertFalse("it was not part of that upload", serverDoc(a).items.any { it.id == "typed-during-upload" })
        a.sync()
        assertTrue("the next sync sends it", serverDoc(a).items.any { it.id == "typed-during-upload" })
    }

    @Test fun backOffTimesAreBounded() {
        assertEquals(400, VaultSyncProtocol.conflictBackoffMs(0, 0.0)); assertEquals(600, VaultSyncProtocol.conflictBackoffMs(0, 1.0))
        assertEquals(1200, VaultSyncProtocol.conflictBackoffMs(1, 0.0)); assertEquals(3600, VaultSyncProtocol.conflictBackoffMs(2, 0.0))
        assertTrue(VaultSyncProtocol.conflictBackoffMs(99, 1.0) < 10 * 60_000)
    }

    // ---- Offline and errors ----------------------------------------------------------------------------------------------------------

    @Test fun offlineChangesWaitAndGoOutLater() {
        val a = Phone("A"); a.add("x"); turnOn(a)
        server.online = false
        a.add("made-offline"); a.delete("x")
        assertEquals(VaultSyncOutcome.OFFLINE, a.sync())
        assertEquals(listOf("made-offline"), a.ids()); assertEquals(VaultSyncOutcome.OFFLINE.name, a.state!!.lastOutcome)
        assertEquals("the last successful sync is still shown", 1_800_000_000_000L, a.state!!.lastSyncAt)
        server.online = true; time += 1000
        assertEquals(VaultSyncOutcome.OK, a.sync())
        assertEquals(listOf("made-offline"), serverDoc(a).items.map { it.id })
    }

    @Test fun serverAnswersAreTurnedIntoPlainOutcomes() {
        fun reply(status: Int, code: String = "") = VaultSyncReply(status, if (code.isEmpty()) VaultSyncReply.NO_BYTES else "{\"code\":\"$code\",\"error\":\"e\"}".toByteArray())
        assertEquals(VaultSyncOutcome.OFFLINE, VaultSyncProtocol.failure(reply(0)))
        assertEquals(VaultSyncOutcome.NOT_SIGNED_IN, VaultSyncProtocol.failure(reply(401)))
        assertEquals(VaultSyncOutcome.PLAN_REQUIRED, VaultSyncProtocol.failure(reply(402)))
        assertEquals(VaultSyncOutcome.CODE_CHANGED, VaultSyncProtocol.failure(reply(403, "secret")))
        assertEquals("a suspended phone or an expired license is not a changed sync code", VaultSyncOutcome.NOT_SIGNED_IN, VaultSyncProtocol.failure(reply(403)))
        assertEquals(VaultSyncOutcome.GONE, VaultSyncProtocol.failure(reply(404, "gone")))
        assertEquals("a server without this feature is not 'your copy was deleted'", VaultSyncOutcome.SERVER_ERROR, VaultSyncProtocol.failure(reply(404)))
        assertEquals(VaultSyncOutcome.TOO_MANY_REQUESTS, VaultSyncProtocol.failure(reply(429)))
        assertEquals(VaultSyncOutcome.QUOTA, VaultSyncProtocol.failure(reply(507)))
        assertEquals(VaultSyncOutcome.SERVER_ERROR, VaultSyncProtocol.failure(reply(502)))
        assertNull(VaultSyncProtocol.failure(reply(200))); assertNull(VaultSyncProtocol.failure(reply(412)))
    }

    @Test fun aPlanThatEndedPausesSyncWithoutForgettingAnything() {
        val a = Phone("A"); a.add("x"); turnOn(a)
        server.answerGetWith = { VaultSyncReply(402, "{\"error\":\"This is part of ShieldLark Privacy and the plans above it.\"}".toByteArray()) }
        assertEquals(VaultSyncOutcome.PLAN_REQUIRED, a.sync())
        assertNotNull(a.keys); assertEquals(VaultSyncStopped.NONE, a.stopped)
        server.answerGetWith = null
        assertEquals(VaultSyncOutcome.OK, a.sync())
    }

    @Test fun aLockedVaultDoesNotSync() {
        val a = Phone("A"); a.add("x"); turnOn(a)
        a.locked = true; val gets = server.gets
        assertEquals(VaultSyncOutcome.NOT_READY, a.sync()); assertEquals(gets, server.gets)
        assertEquals(VaultSyncOutcome.NOT_READY, VaultSyncProtocol.sync(Phone("never turned on"), server, clock))
    }

    @Test fun aPhoneThatCannotSaveReportsItAndUploadsNothing() {
        val a = Phone("A"); a.add("x"); turnOn(a); val b = Phone("B"); addPhone(a, b); time += 1000; b.add("y"); b.sync()
        a.failSaves = true; val puts = server.puts
        assertEquals(VaultSyncOutcome.LOCAL_ERROR, a.sync()); assertEquals(puts, server.puts)
        a.failSaves = false
        assertEquals(VaultSyncOutcome.OK, a.sync()); assertEquals(listOf("x", "y"), a.ids())
    }

    @Test fun aCopyWrittenByANewerVigilIsLeftAlone() {
        val a = Phone("A"); a.add("x"); turnOn(a)
        val g = group(a)
        g.revision = 2; g.doc = VaultSyncCrypto.sealDoc(a.keys!!, 2, "{\"format\":3,\"items\":[],\"somethingNew\":true}".toByteArray())
        val puts = server.puts
        assertEquals(VaultSyncOutcome.NEEDS_UPDATE, a.sync())
        assertEquals("it must not overwrite what it cannot read", puts, server.puts); assertEquals(listOf("x"), a.ids())
        g.revision = 3; g.doc = VaultSyncCrypto.sealDoc(a.keys!!, 3, "{\"format\":1,\"items\":[{\"id\":\"n\",\"type\":\"HOLOGRAM\",\"title\":\"t\"}]}".toByteArray())
        assertEquals("an item type this version does not know", VaultSyncOutcome.NEEDS_UPDATE, a.sync())
    }

    // ---- A server that misbehaves ----------------------------------------------------------------------------------------------------

    @Test fun anOlderCopyReplayedUnderItsOwnNumberIsNotMerged() {
        val a = Phone("A"); a.add("x"); turnOn(a)                         // revision 1 holds x
        time += 1000; a.delete("x"); a.add("y"); a.sync()                 // revision 2: x deleted
        assertEquals(2, a.state!!.lastRevision)
        val old = server.archive.first { it.first == 1L }
        group(a).revision = 1; group(a).doc = old.second                    // the server goes back to revision 1 (a restore, or an attack)
        assertEquals(VaultSyncOutcome.OK, a.sync())
        assertEquals("x stays deleted", listOf("y"), a.ids())
        assertEquals(VaultSyncNote.SERVER_WAS_OLDER.name, a.state!!.lastNote)
        assertEquals("this phone wrote a number above everything it has seen", 3, group(a).revision)
        assertEquals(listOf("y"), serverDoc(a).items.map { it.id })
    }

    @Test fun anOlderCopyCannotBringBackAnItemWhoseTombstoneHasExpired() {
        val a = Phone("A"); a.add("x"); turnOn(a)
        time += 1000; a.delete("x"); a.sync()
        time += VaultMerge.TOMBSTONE_MAX_AGE_MS + day; a.add("z"); a.sync()
        assertTrue("the tombstone has expired", a.tombstones.isEmpty())
        val old = server.archive.first { it.first == 1L }
        group(a).revision = 1; group(a).doc = old.second
        a.sync()
        assertEquals("the replayed copy is older than what this phone saw, so it is ignored", listOf("z"), a.ids())
    }

    @Test fun anOldCopyRelabeledAsNewerIsRejectedAndReplaced() {
        val a = Phone("A"); a.add("x"); turnOn(a)
        time += 1000; a.delete("x"); a.add("y"); a.sync()
        val old = server.archive.first { it.first == 1L }.second
        val relabeled = old.copyOf(); java.nio.ByteBuffer.wrap(relabeled, 5, 8).putLong(9)
        group(a).revision = 9; group(a).doc = relabeled
        assertEquals(VaultSyncOutcome.OK, a.sync())
        assertEquals(listOf("y"), a.ids()); assertEquals(VaultSyncNote.SERVER_COPY_DAMAGED.name, a.state!!.lastNote)
        assertEquals(10, group(a).revision); assertEquals(listOf("y"), serverDoc(a).items.map { it.id })
    }

    @Test fun anotherGroupsCopyIsRejected() {
        val a = Phone("A"); a.add("x"); turnOn(a)
        val other = Phone("Other"); other.add("stranger"); turnOn(other)
        group(a).revision = 5; group(a).doc = VaultSyncCrypto.sealDoc(other.keys!!, 5, VaultSyncCodec.encode(VaultSyncDoc(items = other.items)))
        a.sync()
        assertEquals(listOf("x"), a.ids()); assertEquals(VaultSyncNote.SERVER_COPY_DAMAGED.name, a.state!!.lastNote)
    }

    @Test fun garbageFromTheServerIsRejected() {
        val a = Phone("A"); a.add("x"); turnOn(a)
        group(a).revision = 2; group(a).doc = ByteArray(5000) { 7 }
        assertEquals(VaultSyncOutcome.OK, a.sync()); assertEquals(listOf("x"), a.ids()); assertEquals(3, group(a).revision)
    }

    @Test fun aDifferentCopyUnderANumberAlreadySeenIsMergedAndTheSplitEnded() {
        val a = Phone("A"); a.add("x"); turnOn(a); val b = Phone("B"); addPhone(a, b); a.sync()
        val seen = a.state!!.lastRevision
        // The server keeps a second branch under the same number: B's items plus one more, sealed correctly by B.
        b.add("only-on-the-branch")
        val branch = VaultSyncDoc(items = b.items, devices = b.state!!.devices)
        group(a).revision = seen; group(a).doc = VaultSyncCrypto.sealDoc(b.keys!!, seen, VaultSyncCodec.encode(branch))
        assertEquals(VaultSyncOutcome.OK, a.sync())
        assertTrue(a.ids().contains("only-on-the-branch")); assertEquals(VaultSyncNote.SERVER_COPY_DIFFERED.name, a.state!!.lastNote)
        assertEquals(seen + 1, group(a).revision)
    }

    @Test fun aNewPhoneRefusesACopyOlderThanTheOneThePhoneThatAddedItHas() {
        val a = Phone("A"); a.add("x"); turnOn(a)
        time += 1000; a.delete("x"); a.add("y"); a.sync()
        val good = group(a).doc!!; val old = server.archive.first { it.first == 1L }
        group(a).revision = 1; group(a).doc = old.second                    // a hostile server shows the newcomer the past
        val b = Phone("B"); b.add("own")
        assertEquals(VaultSyncOutcome.OLD_COPY, addPhone(a, b))
        assertNull("refused before anything was set up", b.state); assertEquals(listOf("own"), b.ids())
        // The server claims the right number at first and shows the old copy afterwards.
        val c = Phone("C"); c.add("own")
        val lying = object : VaultSyncTransport by server { override fun status(keys: VaultSyncKeys) = VaultSyncReply(200, "{\"revision\":2,\"idleDays\":400}".toByteArray(), 2) }
        assertEquals(VaultSyncOutcome.OLD_COPY, VaultSyncProtocol.join(c, lying, clock, a.keys!!.copy(), "dev-C", "C", "s", atLeast = 2))
        assertEquals(listOf("own"), c.ids()); assertEquals("and C did not overwrite it with its own few items", 1, group(a).revision)
        // With the real copy back, C goes on by itself.
        group(a).revision = 2; group(a).doc = good
        assertEquals(VaultSyncOutcome.OK, c.sync()); assertEquals(listOf("own", "y"), c.ids())
    }

    @Test fun decoysOnTheServerAreIgnored() {
        val a = Phone("A"); a.add("x"); turnOn(a)
        val bait = VaultItem(id = "bait", type = ItemType.LOGIN, title = "Bait", decoy = true, created = time, updated = time)
        group(a).revision = 2; group(a).doc = VaultSyncCrypto.sealDoc(a.keys!!, 2, VaultSyncCodec.encode(VaultSyncDoc(items = a.items + bait)))
        a.sync(); assertEquals(listOf("x"), a.ids()); assertTrue(a.items.none { it.decoy })
    }

    @Test fun thisPhonesOwnDecoysStayOnThisPhone() {
        val a = Phone("A"); a.add("x")
        a.items = a.items + VaultItem(id = "bait", type = ItemType.LOGIN, title = "Bait", decoy = true, created = time, updated = time)
        turnOn(a); val b = Phone("B"); addPhone(a, b); time += 1000; b.add("y"); b.sync(); a.sync()
        assertTrue(serverDoc(a).items.none { it.id == "bait" }); assertTrue(b.items.none { it.id == "bait" })
        assertTrue("merging keeps the decoy on the phone that planted it", a.items.any { it.id == "bait" && it.decoy })
    }

    // ---- Stop, change the code, delete -------------------------------------------------------------------------------------------------

    @Test fun stoppingOnThisPhoneKeepsItemsAndTellsTheOthers() {
        val a = Phone("A"); a.add("x"); turnOn(a); val b = Phone("B"); addPhone(a, b); a.sync()
        time += 1000
        assertTrue(VaultSyncProtocol.leave(b, server, clock))
        assertNull(b.keys); assertNull(b.state); assertEquals(listOf("x"), b.ids()); assertEquals(VaultSyncStopped.NONE, b.stopped)
        a.sync()
        assertTrue(a.state!!.devices.first { it.name == "B" }.left)
        assertNotNull("the copy on the server and the other phone go on", server.groups.values.single().doc)
    }

    @Test fun stoppingWorksOffline() {
        val a = Phone("A"); a.add("x"); turnOn(a)
        server.online = false
        assertTrue(VaultSyncProtocol.leave(a, server, clock)); assertNull(a.keys); assertEquals(listOf("x"), a.ids())
    }

    @Test fun changingTheSyncCodeShutsOutTheOtherPhone() {
        val a = Phone("A"); a.add("x"); a.add("withfile", attachments = listOf("f1_scan.pdf")); a.files["f1_scan.pdf"] = ByteArray(3000) { 1 }
        turnOn(a); val b = Phone("B"); addPhone(a, b); a.sync()
        val oldKeys = b.keys!!.copy(); val oldSlot = VaultSyncCrypto.attachmentSlot(oldKeys, "f1_scan.pdf")
        assertTrue(oldSlot in group(a).files)
        time += 1000; b.add("b-wrote-this-before"); b.sync()
        assertEquals(VaultSyncOutcome.OK, VaultSyncProtocol.rotate(a, server, clock))
        assertTrue("what B wrote before is kept", a.ids().contains("b-wrote-this-before"))
        assertFalse(a.keys!!.sameAs(oldKeys)); assertArrayEquals("same group", oldKeys.groupId, a.keys!!.groupId)
        assertFalse(a.keys!!.syncKey.contentEquals(oldKeys.syncKey)); assertFalse(a.keys!!.accessSecret.contentEquals(oldKeys.accessSecret))
        assertEquals("", a.state!!.pendingKeys); assertEquals(listOf("A"), a.state!!.devices.map { it.name })
        // The old key opens nothing that is on the server now.
        try { VaultSyncCrypto.openDoc(oldKeys, group(a).revision, group(a).doc!!); org.junit.Assert.fail() } catch (e: VaultSyncCrypto.BadBlob) { }
        assertFalse("the file under the old key is gone", oldSlot in group(a).files)
        assertTrue("and is there again under the new key", VaultSyncCrypto.attachmentSlot(a.keys!!, "f1_scan.pdf") in group(a).files)
        // B is refused, keeps its items, and is told why.
        time += 1000; b.add("after")
        assertEquals(VaultSyncOutcome.CODE_CHANGED, b.sync())
        assertNull(b.keys); assertEquals(VaultSyncStopped.CODE_CHANGED, b.stopped); assertTrue(b.ids().containsAll(listOf("x", "after")))
        // Added again, it brings what it wrote meanwhile.
        assertEquals(VaultSyncOutcome.OK, addPhone(a, b)); a.sync()
        assertTrue(a.ids().contains("after"))
    }

    @Test fun aSyncCodeChangeWhoseAnswerWasLostIsFinishedByTheNextSync() {
        val a = Phone("A"); a.add("x"); turnOn(a)
        val oldKeys = a.keys!!.copy()
        server.loseNextRotateReply = true
        assertEquals(VaultSyncOutcome.OFFLINE, VaultSyncProtocol.rotate(a, server, clock))
        assertTrue("still on the old keys, new ones on file", a.keys!!.sameAs(oldKeys)); assertNotNull(a.pending)
        time += 1000; a.add("y")
        assertEquals(VaultSyncOutcome.OK, a.sync())
        assertFalse(a.keys!!.sameAs(oldKeys)); assertNull(a.pending); assertEquals("", a.state!!.pendingKeys)
        assertEquals(listOf("x", "y"), serverDoc(a).items.map { it.id })
    }

    @Test fun aSyncCodeChangeThatNeverReachedTheServerIsForgotten() {
        val a = Phone("A"); a.add("x"); turnOn(a)
        val oldKeys = a.keys!!.copy()
        a.setPendingKeys(VaultSyncCrypto.newKeys())                        // the app died right after saving the new keys
        assertEquals(VaultSyncOutcome.OK, a.sync())
        assertTrue(a.keys!!.sameAs(oldKeys)); assertEquals("", a.state!!.pendingKeys)
    }

    @Test fun deletingTheServerCopyIsCheckedByAskingAgain() {
        val a = Phone("A"); a.add("x"); a.add("f", attachments = listOf("f1_a.txt")); a.files["f1_a.txt"] = ByteArray(100); turnOn(a)
        val b = Phone("B"); addPhone(a, b)
        val r = VaultSyncProtocol.deleteServerCopy(a, server)
        assertEquals(VaultSyncProtocol.Deleted.VERIFIED, r.result)
        assertTrue(server.groups.isEmpty()); assertNull(a.keys); assertEquals(listOf("f", "x"), a.ids())
        // The other phone finds out at its next sync, keeps its items, and says why sync stopped.
        assertEquals(VaultSyncOutcome.GONE, b.sync())
        assertNull(b.keys); assertEquals(VaultSyncStopped.SERVER_COPY_GONE, b.stopped); assertEquals(listOf("f", "x"), b.ids())
        assertTrue("it does not put the copy back", server.groups.isEmpty())
    }

    @Test fun aDeleteThatTheServerOnlyPretendsToDoIsNotReportedAsDone() {
        val a = Phone("A"); a.add("x"); turnOn(a)
        val lying = object : VaultSyncTransport by server { override fun deleteGroup(keys: VaultSyncKeys) = VaultSyncReply(200, "{\"deleted\":true}".toByteArray()) }
        val r = VaultSyncProtocol.deleteServerCopy(a, lying)
        assertEquals(VaultSyncProtocol.Deleted.FAILED, r.result); assertNotNull("sync stays on: the copy is still there", a.keys)
    }

    @Test fun aDeleteWhoseCheckCannotBeMadeSaysSo() {
        val a = Phone("A"); a.add("x"); turnOn(a)
        val flaky = object : VaultSyncTransport by server { override fun status(keys: VaultSyncKeys) = VaultSyncReply(0) }
        assertEquals(VaultSyncProtocol.Deleted.NOT_CONFIRMED, VaultSyncProtocol.deleteServerCopy(a, flaky).result)
        server.online = false
        val c = Phone("C"); c.add("x"); server.online = true; turnOn(c); server.online = false
        assertEquals(VaultSyncProtocol.Deleted.FAILED, VaultSyncProtocol.deleteServerCopy(c, server).result); assertNotNull(c.keys)
    }

    @Test fun turningOnFailsCleanlyWhenOfflineOrWithoutAPlan() {
        val a = Phone("A"); a.add("x")
        server.online = false
        assertEquals(VaultSyncOutcome.OFFLINE, turnOn(a)); assertNull(a.keys)
        server.online = true
        a.failSaves = true
        assertEquals(VaultSyncOutcome.LOCAL_ERROR, turnOn(a)); assertNull(a.keys)
        assertTrue("no orphan group is left on the server", server.groups.isEmpty())
    }

    // ---- Pairing over the server ---------------------------------------------------------------------------------------------------------

    @Test fun aTicketIsHandedOutOnce() {
        val a = Phone("A"); a.add("x"); turnOn(a)
        val joiner = VaultSyncPairing.newJoiner()
        assertEquals(VaultSyncProtocol.Ticket.WAITING, VaultSyncProtocol.takeTicket(server, joiner).ticket)
        assertEquals(VaultSyncOutcome.OK, VaultSyncProtocol.offer(a, server, joiner.publicKey).outcome)
        assertEquals(VaultSyncProtocol.Ticket.READY, VaultSyncProtocol.takeTicket(server, joiner).ticket)
        assertEquals(VaultSyncProtocol.Ticket.USED_OR_EXPIRED, VaultSyncProtocol.takeTicket(server, joiner).ticket)
    }

    @Test fun aCodeThatWasAlreadyAnsweredCannotBeAnsweredAgain() {
        val a = Phone("A"); a.add("x"); turnOn(a)
        val joiner = VaultSyncPairing.newJoiner()
        VaultSyncProtocol.offer(a, server, joiner.publicKey)
        assertEquals(VaultSyncProtocol.OfferProblem.CODE_ALREADY_USED, VaultSyncProtocol.offer(a, server, joiner.publicKey).problem)
        VaultSyncProtocol.takeTicket(server, joiner)
        assertEquals("not even after the ticket was collected", VaultSyncProtocol.OfferProblem.CODE_ALREADY_USED, VaultSyncProtocol.offer(a, server, joiner.publicKey).problem)
    }

    @Test fun someoneWhoPhotographedTheCodeAndAnswersFirstIsCaughtByTheSixDigits() {
        val a = Phone("A"); a.add("x"); turnOn(a)
        val attacker = Phone("Attacker"); turnOn(attacker)
        val joiner = VaultSyncPairing.newJoiner()
        // The attacker seals a ticket for their own group to the photographed public key, before the real phone scans.
        assertEquals(VaultSyncOutcome.OK, VaultSyncProtocol.offer(attacker, server, joiner.publicKey).outcome)
        // The real phone's answer is refused: the person sees "this code was already used" and no 6 digits.
        val real = VaultSyncProtocol.offer(a, server, joiner.publicKey)
        assertEquals(VaultSyncProtocol.OfferProblem.CODE_ALREADY_USED, real.problem); assertNull("no digits exist on the real phone", real.offer)
        // The new phone holds the attacker's ticket, but has no matching digits to accept it with.
        val ticket = VaultSyncProtocol.takeTicket(server, joiner)
        assertEquals(VaultSyncProtocol.Ticket.READY, ticket.ticket)
        assertFalse(ticket.opened!!.keys.sameAs(a.keys!!))
    }

    @Test fun aTicketThatIsNotForThisPhoneIsRecognized() {
        val a = Phone("A"); a.add("x"); turnOn(a)
        val joiner = VaultSyncPairing.newJoiner()
        server.tickets[joiner.ticketId] = ByteArray(VaultSyncPairing.TICKET_BYTES) { 3 }
        assertEquals(VaultSyncProtocol.Ticket.NOT_FOR_THIS_PHONE, VaultSyncProtocol.takeTicket(server, joiner).ticket)
    }

    @Test fun joiningWithKeysThatStoppedWorkingFails() {
        val a = Phone("A"); a.add("x"); turnOn(a)
        val joiner = VaultSyncPairing.newJoiner(); VaultSyncProtocol.offer(a, server, joiner.publicKey); val ticket = VaultSyncProtocol.takeTicket(server, joiner)
        VaultSyncProtocol.rotate(a, server, clock)   // the code was changed while the ticket was on its way
        val b = Phone("B")
        assertEquals(VaultSyncOutcome.CODE_CHANGED, VaultSyncProtocol.join(b, server, clock, ticket.opened!!.keys, "dev-B", "B", "s"))
        assertNull(b.keys)
    }

    @Test fun lockedPhonesCannotAddAnotherPhone() {
        val a = Phone("A"); a.add("x"); turnOn(a); a.locked = true
        assertEquals(VaultSyncOutcome.NOT_READY, VaultSyncProtocol.offer(a, server, VaultSyncPairing.newJoiner().publicKey).outcome)
        assertTrue(server.tickets.isEmpty())
    }

    @Test fun someoneWhoSeesBothScreensAndRunsTheServerGetsNoDigitsToForge() {
        val a = Phone("A"); a.add("x"); turnOn(a)
        val attacker = Phone("Attacker"); turnOn(attacker)
        val joiner = VaultSyncPairing.newJoiner()
        val offer = VaultSyncProtocol.offer(a, server, joiner.publicKey).offer!!
        // The server keeps the real ticket to itself and hands the new phone one made by the attacker.
        val forged = VaultSyncPairing.makeOffer(joiner.publicKey, attacker.keys!!)
        server.tickets[joiner.ticketId] = forged.body
        val opened = VaultSyncProtocol.takeTicket(server, joiner).opened!!
        assertTrue(opened.keys.sameAs(attacker.keys!!))
        // While the real phone waits it shows no digits, so there is nothing to match by trying a million tickets.
        assertEquals(VaultSyncProtocol.Receipt.WAITING, VaultSyncProtocol.checkReceipt(server, offer).receipt)
        // The new phone's receipt belongs to the forged ticket: the real phone says stop instead of showing its digits.
        VaultSyncProtocol.leaveReceipt(server, joiner, opened)
        assertEquals(VaultSyncProtocol.Receipt.NOT_OURS, VaultSyncProtocol.checkReceipt(server, offer).receipt)
        // Nothing the attacker holds makes the right one: not the forged session, not the ticket, not a guess.
        for (guess in listOf(forged.receipt, offer.body.copyOf(32), VaultSyncCrypto.randomBytes(32), ByteArray(0), ByteArray(32))) {
            server.receipts[joiner.ticketId] = guess
            assertEquals(VaultSyncProtocol.Receipt.NOT_OURS, VaultSyncProtocol.checkReceipt(server, offer).receipt)
        }
    }

    @Test fun waitingForTheReceiptSurvivesABadConnection() {
        val a = Phone("A"); turnOn(a)
        val joiner = VaultSyncPairing.newJoiner(); val offer = VaultSyncProtocol.offer(a, server, joiner.publicKey).offer!!
        val opened = VaultSyncProtocol.takeTicket(server, joiner).opened!!
        server.online = false
        assertEquals(VaultSyncOutcome.OFFLINE, VaultSyncProtocol.leaveReceipt(server, joiner, opened))
        val r = VaultSyncProtocol.checkReceipt(server, offer)
        assertEquals(VaultSyncProtocol.Receipt.FAILED, r.receipt); assertEquals(VaultSyncOutcome.OFFLINE, r.outcome)
        server.online = true
        VaultSyncProtocol.leaveReceipt(server, joiner, opened); assertEquals(VaultSyncOutcome.OK, VaultSyncProtocol.leaveReceipt(server, joiner, opened))
        assertEquals(VaultSyncProtocol.Receipt.CONFIRMED, VaultSyncProtocol.checkReceipt(server, offer).receipt)
    }

    // ---- Changes made apart ----------------------------------------------------------------------------------------------------

    @Test fun aPasswordChangedOnOnePhoneSurvivesAStarSetLaterOnAnother() {
        val a = Phone("A"); a.add("bank", password = "old"); turnOn(a); val b = Phone("B"); addPhone(a, b); a.sync()
        time += 1000; a.edit("bank", "NEW")
        time += 1000; b.save(b.items.single().copy(favorite = true)); b.sync()
        a.sync(); b.sync()
        for (p in listOf(a, b)) { assertEquals("NEW", p.password("bank")); assertTrue(p.items.single().favorite); assertTrue("no conflict: they changed different things", p.others("bank").isEmpty()) }
        assertEquals(a.items, b.items)
    }

    @Test fun twoPasswordsForOneItemAreBothKeptAndBothPhonesAreTold() {
        val a = Phone("A"); a.add("bank", password = "old"); turnOn(a); val b = Phone("B"); addPhone(a, b); a.sync()
        time += 1000; a.edit("bank", "from-A"); time += 1000; b.edit("bank", "from-B")
        a.sync(); b.sync(); a.sync()
        for (p in listOf(a, b)) { assertEquals("from-B", p.password("bank")); assertEquals(listOf("password" to "from-A"), p.others("bank")); assertEquals(VaultSyncNote.KEPT_BOTH.name, p.state!!.lastNote) }
        assertEquals(a.items, b.items)
        // Nothing keeps going back and forth while the two versions wait for the person.
        val puts = server.puts; repeat(3) { time += 1000; a.sync(); b.sync() }; assertEquals(puts, server.puts)
    }

    @Test fun aFileAttachedOnOnePhoneSurvivesAnEditOnAnother() {
        val a = Phone("A"); a.add("bank"); turnOn(a); val b = Phone("B"); addPhone(a, b); a.sync()
        time += 1000; a.files["u1_scan.pdf"] = ByteArray(700) { 5 }; a.save(a.items.single().copy(attachments = listOf("u1_scan.pdf")))
        time += 1000; b.edit("bank", "new"); b.sync()
        a.sync(); b.sync()
        assertTrue("the only copy of the file is still there", a.files.containsKey("u1_scan.pdf"))
        assertArrayEquals(a.files["u1_scan.pdf"], b.files["u1_scan.pdf"]); assertEquals("new", a.password("bank")); assertEquals(a.items, b.items)
    }

    @Test fun deletingAnItemAnotherPhoneJustChangedDoesNotLoseTheChange() {
        val a = Phone("A"); a.add("bank", password = "old"); turnOn(a); val b = Phone("B"); addPhone(a, b); a.sync()
        time += 1000; a.edit("bank", "NEW"); a.files["u1_scan.pdf"] = ByteArray(700); a.save(a.items.single().copy(attachments = listOf("u1_scan.pdf")))
        time += 1000; b.delete("bank"); b.sync()
        a.sync(); assertEquals("NEW", a.password("bank")); assertTrue(a.files.containsKey("u1_scan.pdf"))
        b.sync(); assertEquals("NEW", b.password("bank")); assertEquals(VaultSyncNote.DELETED_ITEM_RETURNED.name, b.state!!.lastNote)
        time += 1000; b.delete("bank"); b.sync(); a.sync()
        assertTrue("deleted again, now knowing: it goes", a.ids().isEmpty() && b.ids().isEmpty() && a.files.isEmpty())
    }

    @Test fun aFileInACopyThatIsStillKeptIsNotDeletedFromTheServer() {
        val a = Phone("A"); a.add("bank", attachments = listOf("u1_a.txt")); a.files["u1_a.txt"] = ByteArray(300); turnOn(a); val b = Phone("B"); addPhone(a, b); a.sync()
        time += 1000; a.edit("bank", "from-A"); a.sync()                                          // A's copy still mentions the file
        time += 1000; b.save(b.items.single().copy(attachments = emptyList())); b.files.clear(); b.sync()
        time += 3 * day; a.sync(); b.sync(); a.add("other"); a.sync()
        assertTrue("removed on purpose, so the item no longer shows it", a.items.first { it.id == "bank" }.attachments.isEmpty())
        assertEquals("but A's version is still behind the item, so its file stays", 1, group(a).files.size)
        time += 3 * day; a.edit("bank", "settled"); a.files.clear(); a.sync()
        assertTrue(group(a).files.isEmpty())
    }

    @Test fun deletingAWholeWrongImportDoesNotBringPartOfItBack() {
        val a = Phone("A"); a.add("keep"); server.maxGroupBytes = 50_000_000; turnOn(a); val b = Phone("B"); addPhone(a, b)
        time += 1000
        a.items = a.items + (1..5_000).map { VaultItem(id = "import-$it", type = ItemType.LOGIN, title = "T$it", created = time, updated = time) }
        a.sync(); b.sync(); assertEquals(5_001, b.items.size)
        time += 1000
        val gone = a.items.filter { it.id != "keep" }
        a.tombstones = a.tombstones + gone.map { VaultMerge.tombstoneFor(it, time) }; a.items = a.items.filter { it.id == "keep" }
        a.sync(); b.sync(); a.sync()
        assertEquals(listOf("keep"), a.ids()); assertEquals(listOf("keep"), b.ids())
    }

    @Test fun theLargestImportAndItsDeletionsFitTheSizeLimit() {
        assertTrue("more deletions are remembered than one import can add", VaultMerge.MAX_TOMBSTONES > 20_000)   // VaultImport.MAX_ROWS
        val t = (1..VaultMerge.MAX_TOMBSTONES).map { VaultTombstone(java.util.UUID.randomUUID().toString(), time, seen = mapOf("~0123456789" to 1)) }
        val bytes = VaultSyncCodec.encode(VaultSyncDoc(tombstones = t)).size
        assertTrue("$bytes bytes must leave room under 4 MB", bytes < 3 * 1024 * 1024)
    }

    @Test fun aDeletionIsRememberedWhenTheServersCopyDisappears() {
        val a = Phone("A"); a.add("x"); a.add("y"); a.add("z"); turnOn(a); val b = Phone("B"); addPhone(a, b); a.sync()
        time += 1000; a.delete("x"); server.groups.clear()                                    // gone before B heard of it
        assertEquals(VaultSyncOutcome.GONE, a.sync()); assertEquals(VaultSyncOutcome.GONE, b.sync())
        time += 1000; a.delete("y")                                                             // and one more while sync is off
        assertEquals(VaultSyncOutcome.OK, turnOn(a)); assertEquals(VaultSyncOutcome.OK, addPhone(a, b)); a.sync()
        assertEquals(listOf("z"), a.ids()); assertEquals(listOf("z"), b.ids())
    }

    @Test fun aRidiculousRevisionNumberIsNotBelievedOrRemembered() {
        val a = Phone("A"); a.add("x"); turnOn(a); val before = a.state!!.lastRevision
        for (n in listOf(VaultSyncProtocol.MAX_REVISION + 1, 999_999_999_999_998L, Long.MAX_VALUE)) for (status in listOf(200, 204)) {
            server.answerGetWith = { VaultSyncReply(status, ByteArray(100), n) }
            assertEquals(VaultSyncOutcome.SERVER_ERROR, a.sync()); assertEquals(before, a.state!!.lastRevision)
        }
        server.answerGetWith = null; time += 1000; a.add("y")
        assertEquals("the repaired server is used again at once", VaultSyncOutcome.OK, a.sync()); assertEquals(before + 1, a.state!!.lastRevision)
        // A phone that stored such a number under an earlier version recovers too.
        a.state = a.state!!.copy(lastRevision = 999_999_999_999_998L, lastBlobHash = "ab"); a.add("z")
        assertEquals(VaultSyncOutcome.OK, a.sync()); assertEquals(before + 2, a.state!!.lastRevision); assertTrue(serverDoc(a).items.any { it.id == "z" })
    }

    // ---- Attachments ---------------------------------------------------------------------------------------------------------------------------

    @Test fun anAttachmentIsUploadedOnceAndDownloadedByTheOtherPhone() {
        val a = Phone("A"); a.add("passport", attachments = listOf("u1_passport.jpg")); a.files["u1_passport.jpg"] = ByteArray(9000) { (it % 200).toByte() }
        turnOn(a)
        assertEquals(1, a.state!!.attachmentsSynced); assertEquals(1, group(a).files.size)
        val stored = group(a).files.entries.single()
        assertFalse("the server sees neither the name nor the bytes", stored.key.contains("passport"))
        assertFalse(String(stored.value.first, Charsets.ISO_8859_1).contains(String(ByteArray(20) { (it % 200).toByte() }, Charsets.ISO_8859_1)))
        val b = Phone("B"); addPhone(a, b)
        assertArrayEquals(a.files["u1_passport.jpg"], b.files["u1_passport.jpg"]); assertEquals(1, b.state!!.attachmentsSynced)
        val before = group(a).files.size; a.sync(); b.sync()
        assertEquals("not uploaded twice", before, group(a).files.size)
    }

    @Test fun aFileLargerThanTheServerAllowsStaysOnThePhoneAndIsListed() {
        val a = Phone("A"); a.add("big", attachments = listOf("u1_video.mp4", "u2_small.txt"))
        a.files["u1_video.mp4"] = ByteArray(60_000); a.files["u2_small.txt"] = ByteArray(100)
        turnOn(a)
        assertEquals(1, a.state!!.attachmentsSynced)
        assertEquals(listOf(VaultSyncSkipped("u1_video.mp4", "big", VaultSyncProtocol.REASON_TOO_LARGE)), a.state!!.attachmentsSkipped)
        assertEquals(50_000, a.state!!.maxAttachmentBytes); assertEquals(1, group(a).files.size)
        val b = Phone("B"); addPhone(a, b)
        assertEquals("the other phone has the item, the small file, and knows one file is missing", 1, b.state!!.attachmentsWaiting)
        assertTrue(b.files.containsKey("u2_small.txt")); assertFalse(b.files.containsKey("u1_video.mp4"))
    }

    @Test fun whenTheGroupsSpaceIsUsedUpTheRestIsListedAsNotSynced() {
        server.maxGroupBytes = 30_000
        val a = Phone("A"); a.add("docs", attachments = listOf("u1_a.bin", "u2_b.bin", "u3_c.bin"))
        for (n in listOf("u1_a.bin", "u2_b.bin", "u3_c.bin")) a.files[n] = ByteArray(12_000)
        turnOn(a)
        assertEquals(2, a.state!!.attachmentsSynced)
        assertEquals(listOf(VaultSyncProtocol.REASON_QUOTA), a.state!!.attachmentsSkipped.map { it.reason })
    }

    @Test fun aFileNoItemMentionsAnyMoreIsDeletedFromTheServerAfterADay() {
        val a = Phone("A"); a.add("note", attachments = listOf("u1_a.txt")); a.files["u1_a.txt"] = ByteArray(500); turnOn(a)
        a.save(a.items.first { it.id == "note" }.copy(attachments = emptyList())); a.files.clear()
        a.sync(); assertEquals("kept for now: an item that mentions it could still be on its way", 1, group(a).files.size)
        time += 2 * day + 1000; a.add("other"); a.sync()
        assertTrue(group(a).files.isEmpty()); assertEquals(0, a.state!!.attachmentsSynced)
    }

    @Test fun deletingAnItemOnOnePhoneRemovesItsFileOnTheOther() {
        val a = Phone("A"); a.add("note", attachments = listOf("u1_a.txt")); a.files["u1_a.txt"] = ByteArray(500); turnOn(a)
        val b = Phone("B"); addPhone(a, b); assertTrue(b.files.containsKey("u1_a.txt"))
        time += 1000; a.delete("note"); a.files.clear(); a.sync(); b.sync()
        assertTrue(b.files.isEmpty()); assertTrue(b.ids().isEmpty())
    }

    @Test fun aSwappedOrDamagedFileIsNotAccepted() {
        val a = Phone("A"); a.add("n", attachments = listOf("u1_a.txt", "u2_b.txt")); a.files["u1_a.txt"] = ByteArray(500) { 1 }; a.files["u2_b.txt"] = ByteArray(500) { 2 }; turnOn(a)
        val g = group(a); val slots = g.files.keys.toList()
        val first = g.files[slots[0]]!!; g.files[slots[0]] = g.files[slots[1]]!!; g.files[slots[1]] = first   // the server swaps the two files
        val b = Phone("B"); addPhone(a, b)
        assertTrue("neither is taken: each only opens in its own slot", b.files.isEmpty()); assertEquals(2, b.state!!.attachmentsWaiting)
    }

    @Test fun phonesWithoutAttachmentsDoNotAskForTheList() {
        val a = Phone("A"); a.add("x"); turnOn(a); time += 1000; a.add("y"); a.sync()
        assertEquals(0, server.lists)
    }

    @Test fun manyFilesAreMovedOverSeveralSyncs() {
        val a = Phone("A"); val names = (1..30).map { "u${it}_f.bin" }
        a.add("many", attachments = names); for (n in names) a.files[n] = ByteArray(200)
        turnOn(a)
        assertEquals(VaultSyncProtocol.MAX_TRANSFERS, a.state!!.attachmentsSynced); assertEquals(30 - VaultSyncProtocol.MAX_TRANSFERS, a.state!!.attachmentsWaiting)
        a.sync(); a.sync()
        assertEquals(30, a.state!!.attachmentsSynced); assertEquals(0, a.state!!.attachmentsWaiting)
    }

    // ---- Small pieces ----------------------------------------------------------------------------------------------------------------------------

    @Test fun theDocumentSurvivesEncodingAndUnknownFieldsFromNewerVersions() {
        val doc = VaultSyncDoc(items = listOf(VaultItem(id = "p", type = ItemType.PASSKEY, title = "example.com", fields = mapOf("rpId" to "example.com", "signCount" to "3"), created = 1, updated = 2)),
            tombstones = listOf(VaultTombstone("gone", 5, 2, 1)), devices = listOf(VaultSyncDevice("d", "Phone", 9)))
        assertEquals(doc, VaultSyncCodec.decode(VaultSyncCodec.encode(doc)))
        val newer = String(VaultSyncCodec.encode(doc)).replaceFirst("{", "{\"addedLater\":[1,2,3],")
        assertEquals(doc, VaultSyncCodec.decode(newer.toByteArray()))
    }

    @Test fun theDigestIgnoresOrderButNothingElse() {
        val x = VaultItem(id = "a", type = ItemType.LOGIN, title = "A", fields = linkedMapOf("u" to "1", "p" to "2"), created = 1, updated = 2)
        val y = VaultItem(id = "b", type = ItemType.NOTE, title = "B", created = 1, updated = 2)
        val d = listOf(VaultSyncDevice("1", "P", 5), VaultSyncDevice("2", "Q", 6))
        val one = VaultSyncCodec.digest(VaultMerge.State(listOf(x, y), listOf(VaultTombstone("t", 3))), d)
        assertEquals(one, VaultSyncCodec.digest(VaultMerge.State(listOf(y, x.copy(fields = linkedMapOf("p" to "2", "u" to "1"))), listOf(VaultTombstone("t", 3))), d.reversed()))
        assertFalse(one == VaultSyncCodec.digest(VaultMerge.State(listOf(x.copy(updated = 3), y), listOf(VaultTombstone("t", 3))), d))
        assertFalse(one == VaultSyncCodec.digest(VaultMerge.State(listOf(x, y), emptyList()), d))
        assertFalse(one == VaultSyncCodec.digest(VaultMerge.State(listOf(x, y), listOf(VaultTombstone("t", 3))), d.dropLast(1)))
    }

    @Test fun thePhoneNotesHowFarItsClockIsFromTheServers() {
        val a = Phone("A"); a.add("x"); turnOn(a)
        assertEquals(0, a.state!!.clockAheadMs)
        val honest = server
        val skewed = object : VaultSyncTransport by honest {
            override fun getDoc(keys: VaultSyncKeys, etag: String?) = honest.getDoc(keys, etag).let { VaultSyncReply(it.status, it.body, it.revision, time - 7_200_000) }
        }
        VaultSyncProtocol.sync(a, skewed, clock)
        assertEquals(7_200_000, a.state!!.clockAheadMs)
    }

    @Test fun itemsDatedFarAheadAreNoted() {
        val a = Phone("A"); a.add("x"); turnOn(a); val b = Phone("B"); b.clockOffset = 40 * day; addPhone(a, b)
        b.add("from-the-future"); b.sync(); a.sync()
        assertEquals(VaultSyncNote.CLOCK_AHEAD_ITEMS.name, a.state!!.lastNote)
        // An edit on the phone with the right clock still replaces the future-dated copy it saw.
        a.edit("from-the-future", "fixed-on-A"); a.sync(); b.sync()
        assertEquals("fixed-on-A", b.password("from-the-future"))
    }

    @Test fun `one false high number from the server is not believed, and both phones go on syncing afterwards`() {
        for (claimed in listOf(50_000_000L, 999_999_999_998L, 999_999_999_999L)) {
            val a = Phone("A$claimed"); a.add("x"); turnOn(a); val b = Phone("B$claimed"); addPhone(a, b)
            val g = group(a); val rev = g.revision; val doc = g.doc
            server.answerGetWith = { VaultSyncReply(200, ByteArray(300) { 7 }, claimed, time) }
            assertEquals(VaultSyncOutcome.SERVER_ERROR, a.sync())
            server.answerGetWith = null; g.revision = rev; g.doc = doc
            repeat(3) { a.edit("x", "a$it"); assertEquals(VaultSyncOutcome.OK, a.sync()); assertEquals(VaultSyncOutcome.OK, b.sync()) }
            assertTrue(a.state!!.lastRevision < 1_000)
        }
    }

    // ---- Files that only the server has ---------------------------------------------------------------------------------------------

    private fun twentyFilesOfWhichTheSecondPhoneHasTwelve(): Pair<Phone, Phone> {
        server.maxGroupBytes = 5_000_000
        val a = Phone("A"); val b = Phone("B")
        repeat(20) { a.files["f$it"] = ByteArray(10) { n -> n.toByte() }; a.add("i$it", attachments = listOf("f$it")) }
        assertEquals(VaultSyncOutcome.OK, turnOn(a)); repeat(4) { a.sync() }
        assertEquals(VaultSyncOutcome.OK, addPhone(a, b)); assertEquals(12, b.files.size)
        return a to b
    }

    @Test fun changingTheSyncCodeFirstBringsEveryWaitingFileHere() {
        val (_, b) = twentyFilesOfWhichTheSecondPhoneHasTwelve()
        assertEquals(VaultSyncOutcome.OK, VaultSyncProtocol.rotate(b, server, clock))
        assertEquals("nothing is lost with the old phone", 20, b.files.size)
    }

    @Test fun filesThatCannotBeFetchedStopTheChangeUntilThePersonAccepts() {
        val (_, b) = twentyFilesOfWhichTheSecondPhoneHasTwelve()
        val bad = object : VaultSyncTransport by server { override fun getAttachment(keys: VaultSyncKeys, slot: String) = VaultSyncReply(500) }
        val old = b.keys!!.copy(); var told = 0
        assertEquals(VaultSyncOutcome.FILES_WAITING, VaultSyncProtocol.rotate(b, bad, clock) { told = it })
        assertEquals(8, told); assertArrayEquals("the code is the old one", old.accessSecret, b.keys!!.accessSecret); assertEquals(20, group(b).files.size)
        assertEquals("fewer accepted than would be lost", VaultSyncOutcome.FILES_WAITING, VaultSyncProtocol.rotate(b, bad, clock, loseUpTo = 7))
        assertEquals(VaultSyncOutcome.OK, VaultSyncProtocol.rotate(b, bad, clock, loseUpTo = 8))
    }

    @Test fun deletingTheServerCopyKeepsTheFilesToo() {
        val (_, b) = twentyFilesOfWhichTheSecondPhoneHasTwelve()
        val bad = object : VaultSyncTransport by server { override fun getAttachment(keys: VaultSyncKeys, slot: String) = VaultSyncReply(500) }
        val r = VaultSyncProtocol.deleteServerCopy(b, bad)
        assertEquals(VaultSyncProtocol.Deleted.FAILED, r.result); assertEquals(8, r.filesLeft); assertEquals(1, server.groups.size)
        assertEquals(VaultSyncProtocol.Deleted.VERIFIED, VaultSyncProtocol.deleteServerCopy(b, server).result); assertEquals(20, b.files.size)
    }

    @Test fun joiningWithAFullVaultNeedsTheMasterPassword() {
        assertFalse(VaultJoinRules.mayJoin(items = 1, verified = false)); assertTrue(VaultJoinRules.mayJoin(1, verified = true)); assertTrue(VaultJoinRules.mayJoin(0, verified = false))
        // The manager asks, not only the screen, both before the code is shown and before the keys are used.
        val manager = java.io.File("src/main/kotlin/app/vigil/security/vault/VaultSyncManager.kt").readText()
        assertEquals(2, Regex("VaultJoinRules\\.mayJoin\\(").findAll(manager).count()); assertTrue("suspend fun startJoin(password: CharArray?)" in manager)
        assertTrue("private fun beginJoin(" in manager)
    }
}
