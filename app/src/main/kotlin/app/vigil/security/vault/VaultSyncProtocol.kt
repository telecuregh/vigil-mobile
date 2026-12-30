package app.vigil.security.vault

import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.longOrNull

/*
 * The sync conversation with the server, written against two small interfaces so it can be tested on a plain JVM
 * with a pretend server: what to download, when to merge, what to upload, and what to do when the server's answer is
 * not what an honest, healthy server would send.
 */

/** One answer from the server. [status] 0 means it could not be reached at all. */
class VaultSyncReply(
    val status: Int,
    val body: ByteArray = NO_BYTES,
    /** The group's revision from the X-Vault-Revision header, or -1 when the answer did not carry one. */
    val revision: Long = -1,
    /** The server's clock from the Date header (ms), or 0. Only used to warn about a wrong phone clock. */
    val serverTime: Long = 0,
) {
    private val parsed: JsonObject? by lazy {
        if (body.isEmpty() || body[0] != '{'.code.toByte()) null
        else runCatching { Json.parseToJsonElement(String(body, Charsets.UTF_8)).jsonObject }.getOrNull()
    }
    val ok get() = status in 200..299
    fun json(): JsonObject? = parsed
    fun text(key: String): String = (parsed?.get(key) as? JsonPrimitive)?.contentOrNull.orEmpty()
    fun number(key: String, fallback: Long = 0): Long = (parsed?.get(key) as? JsonPrimitive)?.longOrNull ?: fallback
    /** The server's machine-readable reason for an error, for example "gone" or "secret". */
    val code: String get() = text("code")

    companion object { val NO_BYTES = ByteArray(0) }
}

/** The calls Vigil's server offers under /api/vault-sync. The real one is [VaultSyncHttp]. */
interface VaultSyncTransport {
    fun createGroup(keys: VaultSyncKeys): VaultSyncReply
    fun status(keys: VaultSyncKeys): VaultSyncReply
    fun deleteGroup(keys: VaultSyncKeys): VaultSyncReply
    /** [etag] is the copy this phone already has; the server answers 304 when its copy is the same. */
    fun getDoc(keys: VaultSyncKeys, etag: String?): VaultSyncReply
    fun putDoc(keys: VaultSyncKeys, baseRevision: Long, newRevision: Long, blob: ByteArray): VaultSyncReply
    fun rotate(keys: VaultSyncKeys, newAccessSecret: ByteArray, baseRevision: Long, newRevision: Long, blob: ByteArray): VaultSyncReply
    fun listAttachments(keys: VaultSyncKeys): VaultSyncReply
    fun putAttachment(keys: VaultSyncKeys, slot: String, blob: ByteArray): VaultSyncReply
    fun getAttachment(keys: VaultSyncKeys, slot: String): VaultSyncReply
    fun deleteAttachment(keys: VaultSyncKeys, slot: String): VaultSyncReply
    fun postTicket(keys: VaultSyncKeys, ticketId: String, body: ByteArray): VaultSyncReply
    fun takeTicket(ticketId: String): VaultSyncReply
    /** Left by the new phone after it opened its ticket, read by the phone that made the ticket. See [VaultSyncPairing]. */
    fun postReceipt(ticketId: String, receipt: ByteArray): VaultSyncReply
    fun getReceipt(ticketId: String): VaultSyncReply
}

/** This phone's keys, bookkeeping and synced content at one moment. The caller wipes [keys]. */
class VaultSyncSnapshot(val keys: VaultSyncKeys, val state: VaultSyncState, val content: VaultMerge.State)

/** The phone's vault as sync sees it. The real one is [VaultStore]; every call is atomic and returns null or false when the vault is locked, sync is off, or saving failed. */
interface VaultSyncLocal {
    /** False once the vault is locked or sync is off. Checked between file transfers so a lock stops them. */
    fun ready(): Boolean = true
    fun snapshot(): VaultSyncSnapshot?
    /**
     * Merges [remote] (null: nothing came from the server) into the vault as it is right now, drops expired
     * tombstones, saves, and returns the result in canonical form. A change made on the phone while the download
     * was running is part of the merge, so it is never overwritten.
     */
    fun merge(remote: VaultMerge.State?, now: Long): VaultMerge.Result?
    fun update(change: (VaultSyncState) -> VaultSyncState): Boolean
    fun start(keys: VaultSyncKeys, state: VaultSyncState): Boolean
    /** Forgets the group on this phone. Items stay. [reason] is shown until sync is turned on again. */
    fun stop(reason: VaultSyncStopped): Boolean
    /** "Change the sync code": remember the new keys before asking the server, make them current afterwards. */
    fun setPendingKeys(keys: VaultSyncKeys?): Boolean
    fun promotePendingKeys(change: (VaultSyncState) -> VaultSyncState): VaultSyncKeys?
    fun attachmentSize(id: String): Long
    fun readAttachment(id: String): ByteArray?
    fun writeAttachment(id: String, plain: ByteArray): Boolean
}

object VaultSyncCodec {
    private val json = Json { ignoreUnknownKeys = true; encodeDefaults = true }

    fun encode(doc: VaultSyncDoc): ByteArray = json.encodeToString(doc).toByteArray(Charsets.UTF_8)

    /** Throws when the text is not a document this version understands (for example an item type added by a newer app). */
    fun decode(plain: ByteArray): VaultSyncDoc = json.decodeFromString(VaultSyncDoc.serializer(), String(plain, Charsets.UTF_8))

    /** A fingerprint of a document's content that does not depend on the order of items or of fields inside an item. */
    fun digest(content: VaultMerge.State, devices: List<VaultSyncDevice>): String {
        val md = java.security.MessageDigest.getInstance("SHA-256")
        fun add(s: String) { val b = s.toByteArray(Charsets.UTF_8); md.update(b.size.toString().toByteArray(Charsets.US_ASCII)); md.update(':'.code.toByte()); md.update(b) }
        add("items"); for (item in content.items.sortedBy { it.id }) add(VaultMerge.fullKey(item))
        add("tombstones"); for (t in content.tombstones.sortedBy { it.id }) add("${t.id}|${t.deletedAt}|${t.signCount}|${t.lastUsed}|${t.before}|${t.seen.entries.sortedBy { it.key }.joinToString(",") { it.key + "=" + it.value }}")
        add("devices"); for (d in devices.sortedBy { it.id }) { add(d.id); add(d.name); add("${d.seen}|${d.left}") }
        return VaultSyncCrypto.hex(md.digest())
    }
}

object VaultSyncProtocol {
    /** Tries per sync when another phone keeps writing at the same moment. */
    const val MAX_ATTEMPTS = 4
    /**
     * No honest group ever reaches this revision: phones count up by one. A server that names a higher one is broken or lying,
     * and remembering its number would leave no room to count on, so it is treated as a server error and not stored.
     */
    const val MAX_REVISION = 1_000_000_000_000L
    const val MAX_JUMP = 1_000_000L
    /** A phone refreshes its entry in the list of phones at most this often, so opening the vault does not mean an upload. */
    const val HEARTBEAT_MS = 24L * 3_600_000L
    /** An attachment on the server that no item mentions is deleted only once it is this many days old: its item may still be on its way. */
    const val ATTACHMENT_GRACE_DAYS = 1L
    /** Files moved per sync, so one pass stays short; the rest follow on the next passes. */
    const val MAX_TRANSFERS = 12
    const val REASON_TOO_LARGE = "TOO_LARGE"
    const val REASON_QUOTA = "QUOTA"

    class Clock(val now: () -> Long, val sleep: (Long) -> Unit)

    fun etag(revision: Long, blobHash: String) = "\"$revision.$blobHash\""

    /** Wait before trying again after another phone wrote first: 0.4 s, 1.2 s, 3.6 s, each stretched by up to half at random so two phones do not keep colliding. */
    fun conflictBackoffMs(attempt: Int, random: Double): Long {
        val base = 400L * Math.pow(3.0, attempt.coerceIn(0, 6).toDouble()).toLong()
        return base + (base * 0.5 * random.coerceIn(0.0, 1.0)).toLong()
    }

    /** Turns an answer that is an error for every call into its outcome; null when the caller should look at the status itself. */
    fun failure(reply: VaultSyncReply): VaultSyncOutcome? = when (reply.status) {
        0 -> VaultSyncOutcome.OFFLINE
        401 -> VaultSyncOutcome.NOT_SIGNED_IN
        402 -> VaultSyncOutcome.PLAN_REQUIRED
        403 -> if (reply.code == "secret") VaultSyncOutcome.CODE_CHANGED else VaultSyncOutcome.NOT_SIGNED_IN
        404 -> if (reply.code == "gone") VaultSyncOutcome.GONE else VaultSyncOutcome.SERVER_ERROR
        429 -> VaultSyncOutcome.TOO_MANY_REQUESTS
        507 -> VaultSyncOutcome.QUOTA
        in 500..599 -> VaultSyncOutcome.SERVER_ERROR
        else -> null
    }

    // ---- One sync -------------------------------------------------------------------------------------------------------

    /**
     * Brings this phone and the server's copy to the same state: download, merge, upload if this phone has something
     * the server lacks. [leaving] marks this phone as gone in the list of phones (used by "Stop syncing on this phone").
     */
    fun sync(local: VaultSyncLocal, transport: VaultSyncTransport, clock: Clock, leaving: Boolean = false, withAttachments: Boolean = true): VaultSyncOutcome {
        val snap = local.snapshot() ?: return VaultSyncOutcome.NOT_READY
        var keys = snap.keys
        try {
            var outcome = syncDoc(local, transport, clock, keys, leaving)
            if (outcome == VaultSyncOutcome.CODE_CHANGED) {
                // "Change the sync code" may have reached the server just before this phone could save the new keys.
                val promoted = local.promotePendingKeys { it }
                if (promoted != null) { keys.wipe(); keys = promoted; outcome = syncDoc(local, transport, clock, keys, leaving) }
            }
            when (outcome) {
                VaultSyncOutcome.GONE -> local.stop(VaultSyncStopped.SERVER_COPY_GONE)
                VaultSyncOutcome.CODE_CHANGED -> local.stop(VaultSyncStopped.CODE_CHANGED)
                VaultSyncOutcome.OK -> if (withAttachments && !leaving) syncAttachments(local, transport, clock, keys)
                else -> {}
            }
            if (outcome != VaultSyncOutcome.GONE && outcome != VaultSyncOutcome.CODE_CHANGED) {
                val at = clock.now()
                // Old keys still work, so a "Change the sync code" that was started never reached the server: forget it.
                local.update { it.copy(lastTryAt = at, lastOutcome = outcome.name, pendingKeys = if (outcome == VaultSyncOutcome.OK) "" else it.pendingKeys) }
            }
            return outcome
        } finally { keys.wipe() }
    }

    private fun syncDoc(local: VaultSyncLocal, transport: VaultSyncTransport, clock: Clock, keys: VaultSyncKeys, leaving: Boolean): VaultSyncOutcome {
        var added = 0; var updated = 0; var removed = 0
        var note = VaultSyncNote.NONE
        for (attempt in 0 until MAX_ATTEMPTS) {
            var state = local.snapshot()?.also { it.keys.wipe() }?.state ?: return VaultSyncOutcome.NOT_READY
            // Stored by a version that still believed any number: forget it, or this phone could never sync again.
            if (state.lastRevision > MAX_REVISION) state = state.copy(lastRevision = 0, lastBlobHash = "", lastDigest = "")
            val known = if (state.lastRevision > 0 && state.lastBlobHash.isNotEmpty()) etag(state.lastRevision, state.lastBlobHash) else null
            val got = transport.getDoc(keys, known)
            failure(got)?.let { return it }
            if (got.revision > MAX_REVISION) return VaultSyncOutcome.SERVER_ERROR
            // Every sync adds one. A jump like this is a false number, and believing it would soon use up all the numbers there are.
            if (state.lastRevision > 0 && got.revision - state.lastRevision > MAX_JUMP) return VaultSyncOutcome.SERVER_ERROR

            // A phone that has never finished a sync knows only what the phone that added it said: the copy is at least this new.
            // Anything older is not taken, and this phone's few items must not replace the group's copy either.
            if (state.lastSyncAt == 0L && state.lastRevision > 0 && got.status in setOf(200, 204) && got.revision in 0 until state.lastRevision) return VaultSyncOutcome.OLD_COPY

            var remote: VaultSyncDoc? = null
            var remoteHash = ""
            var mustUpload = leaving
            val remoteRevision: Long
            when (got.status) {
                304 -> remoteRevision = state.lastRevision
                204 -> {
                    if (got.revision < 0) return VaultSyncOutcome.SERVER_ERROR
                    remoteRevision = got.revision
                    if (remoteRevision < state.lastRevision) note = VaultSyncNote.SERVER_WAS_OLDER
                    mustUpload = true
                }
                200 -> {
                    if (got.revision < 1) return VaultSyncOutcome.SERVER_ERROR
                    remoteRevision = got.revision
                    if (remoteRevision < state.lastRevision) {
                        // An older copy than this phone has already seen: a restored server, or a replay. Every honest copy
                        // with a lower number is already contained in what this phone has, so it is not merged. Not
                        // merging it also means a replay cannot bring back items whose tombstones have expired.
                        note = VaultSyncNote.SERVER_WAS_OLDER
                        mustUpload = true
                    } else {
                        remoteHash = VaultSyncCrypto.sha256Hex(got.body)
                        if (remoteRevision == state.lastRevision && state.lastBlobHash.isNotEmpty() && remoteHash != state.lastBlobHash) {
                            // Same number, different copy: two phones repaired a restored server one after the other, or
                            // the server kept two branches. Merging both is safe; writing a higher number ends the split.
                            note = VaultSyncNote.SERVER_COPY_DIFFERED
                            mustUpload = true
                        }
                        val plain = try { VaultSyncCrypto.openDoc(keys, remoteRevision, got.body) } catch (e: VaultSyncCrypto.BadBlob) { null }
                        if (plain == null) {
                            // Not written by one of this person's phones for this group and revision, or damaged in storage.
                            // Nothing of it is used. This phone's own copy replaces it.
                            note = VaultSyncNote.SERVER_COPY_DAMAGED
                            mustUpload = true
                        } else {
                            val doc = try { VaultSyncCodec.decode(plain) } catch (e: Exception) { null } finally { plain.fill(0) }
                            if (doc == null || doc.format > VaultSyncDoc.FORMAT) return VaultSyncOutcome.NEEDS_UPDATE
                            remote = doc
                        }
                    }
                }
                else -> return VaultSyncOutcome.SERVER_ERROR
            }

            val now = clock.now()
            val remoteContent = remote?.let { VaultMerge.State(it.items.filter { item -> !item.decoy }, it.tombstones) }
            val merged = local.merge(remoteContent, now)
                ?: return if (local.snapshot()?.also { it.keys.wipe() } == null) VaultSyncOutcome.NOT_READY else VaultSyncOutcome.LOCAL_ERROR
            added += merged.stats.added; updated += merged.stats.updated; removed += merged.stats.removed
            if (VaultMerge.futureDated(merged.state, now) > 0 && note == VaultSyncNote.NONE) note = VaultSyncNote.CLOCK_AHEAD_ITEMS
            if (note == VaultSyncNote.NONE || note == VaultSyncNote.CLOCK_AHEAD_ITEMS) {
                if (merged.stats.conflicts > 0) note = VaultSyncNote.KEPT_BOTH else if (merged.stats.returned > 0) note = VaultSyncNote.DELETED_ITEM_RETURNED
            }

            val devices = devicesAfter(state, remote?.devices.orEmpty(), now, leaving)
            val digest = VaultSyncCodec.digest(merged.state, devices)
            val remoteDigest = when {
                got.status == 304 -> state.lastDigest
                remoteContent != null -> VaultSyncCodec.digest(VaultMerge.prune(VaultMerge.normalize(remoteContent), now), VaultMerge.pruneDevices(VaultMerge.mergeDevices(remote!!.devices, emptyList()), now))
                else -> ""
            }
            val skew = if (got.serverTime > 0) now - got.serverTime else state.clockAheadMs
            val finalNote = note

            if (!mustUpload && remoteDigest.isNotEmpty() && remoteDigest == digest) {
                val hash = if (got.status == 304) state.lastBlobHash else remoteHash
                local.update { it.finished(remoteRevision, hash, digest, now, devices, added, updated, removed, finalNote, skew) }
                return VaultSyncOutcome.OK
            }

            // Past every number this phone has seen, so a revision number is never used twice for different content.
            val newRevision = maxOf(remoteRevision, state.lastRevision) + 1
            val plain = VaultSyncCodec.encode(VaultSyncDoc(items = merged.state.items, tombstones = merged.state.tombstones, devices = devices))
            val blob = try { VaultSyncCrypto.sealDoc(keys, newRevision, plain) } finally { plain.fill(0) }
            val put = transport.putDoc(keys, remoteRevision, newRevision, blob)
            when {
                put.ok -> {
                    val hash = VaultSyncCrypto.sha256Hex(blob)
                    local.update { it.finished(newRevision, hash, digest, now, devices, added, updated, removed, finalNote, skew) }
                    return VaultSyncOutcome.OK
                }
                put.status == 412 -> clock.sleep(conflictBackoffMs(attempt, Math.random()))   // another phone wrote first: fetch its copy and merge again
                put.status == 413 -> return if (put.code == "doc_too_large") VaultSyncOutcome.TOO_LARGE else VaultSyncOutcome.QUOTA
                else -> return failure(put) ?: VaultSyncOutcome.SERVER_ERROR
            }
        }
        return VaultSyncOutcome.BUSY
    }

    private fun VaultSyncState.finished(revision: Long, blobHash: String, digest: String, now: Long, devices: List<VaultSyncDevice>,
                                        added: Int, updated: Int, removed: Int, note: VaultSyncNote, skew: Long): VaultSyncState = copy(
        lastRevision = revision, lastBlobHash = blobHash, lastDigest = digest, lastSyncAt = now, devices = devices,
        lastAdded = added, lastUpdated = updated, lastRemoved = removed, clockAheadMs = skew,
        lastNote = if (note != VaultSyncNote.NONE) note.name else lastNote,
        lastNoteAt = if (note != VaultSyncNote.NONE) now else lastNoteAt,
    )

    /** The list of phones after this sync: everyone's newest entry, with this phone's own entry refreshed about once a day. */
    internal fun devicesAfter(state: VaultSyncState, remote: List<VaultSyncDevice>, now: Long, leaving: Boolean): List<VaultSyncDevice> {
        val all = VaultMerge.mergeDevices(state.devices, remote)
        val mine = all.firstOrNull { it.id == state.deviceId }
        val stale = mine == null || mine.left != leaving || mine.name != state.deviceName || now - mine.seen >= HEARTBEAT_MS
        if (!stale) return VaultMerge.pruneDevices(all, now)
        // Later than the entry it replaces, or the other phones would keep the old one.
        val seen = if (mine == null) now else maxOf(now, if (mine.seen == Long.MAX_VALUE) mine.seen else mine.seen + 1)
        val fresh = VaultSyncDevice(state.deviceId, state.deviceName, seen, left = leaving)
        return VaultMerge.pruneDevices(VaultMerge.mergeDevices(all.filter { it.id != state.deviceId }, listOf(fresh)), now)
    }

    // ---- Attachments ----------------------------------------------------------------------------------------------------------

    /**
     * Files attached to items travel as separate encrypted blobs. A file never changes once attached (editing means
     * removing it and attaching another), so each is uploaded once, by whichever phone has it, and downloaded by the
     * phones that lack it. A file the server refuses (too large, or the group's space is used up) stays on the phone
     * that has it and is listed as not synced.
     */
    internal fun syncAttachments(local: VaultSyncLocal, transport: VaultSyncTransport, clock: Clock, keys: VaultSyncKeys) {
        val snap = local.snapshot() ?: return
        snap.keys.wipe()
        val wanted = LinkedHashMap<String, String>()   // attachment id -> item id
        for (item in snap.content.items) for (id in VaultVersions.attachments(item)) wanted.putIfAbsent(id, item.id)
        val before = snap.state
        // Nothing attached now and nothing left on the server: no reason to ask.
        if (wanted.isEmpty() && before.attachmentsOnServer == 0) {
            if (before.attachmentsSynced != 0 || before.attachmentsWaiting != 0 || before.attachmentsSkipped.isNotEmpty())
                local.update { it.copy(attachmentsSynced = 0, attachmentsWaiting = 0, attachmentsSkipped = emptyList()) }
            return
        }

        val listing = transport.listAttachments(keys)
        if (!listing.ok) return
        val json = listing.json() ?: return
        val today = listing.number("today")
        val limits = json["limits"] as? JsonObject
        val maxBytes = (limits?.get("attachmentBytes") as? JsonPrimitive)?.longOrNull ?: 0L
        val idleDays = listing.number("idleDays").toInt()
        val onServer = HashMap<String, Long>()   // slot -> day it was stored
        for (entry in (json["items"] as? JsonArray).orEmpty()) {
            val o = entry as? JsonObject ?: continue
            val slot = (o["id"] as? JsonPrimitive)?.contentOrNull ?: continue
            onServer[slot] = (o["day"] as? JsonPrimitive)?.longOrNull ?: today
        }

        var synced = 0; var waiting = 0; var transfers = 0; var held = onServer.size
        var quotaHit = false
        val skipped = ArrayList<VaultSyncSkipped>()
        val slots = HashSet<String>()
        for ((id, itemId) in wanted) {
            if (!local.ready()) return
            val slot = VaultSyncCrypto.attachmentSlot(keys, id)
            slots += slot
            val size = local.attachmentSize(id)
            if (slot in onServer) {
                if (size >= 0) { synced++; continue }
                if (transfers >= MAX_TRANSFERS) { waiting++; continue }
                transfers++
                val got = transport.getAttachment(keys, slot)
                val plain = if (got.status == 200) try { VaultSyncCrypto.openAttachment(keys, slot, got.body) } catch (e: VaultSyncCrypto.BadBlob) { null } else null
                if (plain != null && local.writeAttachment(id, plain)) synced++ else waiting++
                plain?.fill(0)
            } else if (size < 0) {
                waiting++   // not on this phone and not on the server yet: the phone that has it has not uploaded it
            } else if (maxBytes > 0 && VaultSyncCrypto.sealedSize(size) > maxBytes) {
                skipped += VaultSyncSkipped(id, itemId, REASON_TOO_LARGE)
            } else if (quotaHit) {
                skipped += VaultSyncSkipped(id, itemId, REASON_QUOTA)
            } else if (transfers >= MAX_TRANSFERS) {
                waiting++
            } else {
                transfers++
                val plain = local.readAttachment(id)
                if (plain == null) { waiting++; continue }
                val blob = try { VaultSyncCrypto.sealAttachment(keys, slot, plain) } finally { plain.fill(0) }
                val put = transport.putAttachment(keys, slot, blob)
                when {
                    put.ok -> { synced++; held++ }
                    put.status == 413 && put.code == "attachment_too_large" -> skipped += VaultSyncSkipped(id, itemId, REASON_TOO_LARGE)
                    put.status == 413 || put.status == 507 -> { quotaHit = true; skipped += VaultSyncSkipped(id, itemId, REASON_QUOTA) }
                    else -> waiting++
                }
            }
        }
        // Files no item mentions any more. The grace period covers a phone that uploaded a file a moment before its item.
        for ((slot, day) in onServer) if (slot !in slots && day + ATTACHMENT_GRACE_DAYS < today && transport.deleteAttachment(keys, slot).ok) held--

        val syncedNow = synced; val waitingNow = waiting; val heldNow = held
        local.update { it.copy(attachmentsSynced = syncedNow, attachmentsWaiting = waitingNow, attachmentsSkipped = skipped, attachmentsOnServer = heldNow,
            maxAttachmentBytes = if (maxBytes > 0) maxBytes else it.maxAttachmentBytes, idleDays = if (idleDays > 0) idleDays else it.idleDays) }
    }

    // ---- Turning sync on, joining, leaving ------------------------------------------------------------------------------------

    /** "Turn on sync": makes a new group on the server with fresh keys, remembers them in the vault, and uploads the vault. */
    fun enable(local: VaultSyncLocal, transport: VaultSyncTransport, clock: Clock, deviceId: String, deviceName: String, server: String): VaultSyncOutcome {
        val keys = VaultSyncCrypto.newKeys()
        try {
            val made = transport.createGroup(keys)
            failure(made)?.let { return it }
            if (!made.ok) return VaultSyncOutcome.SERVER_ERROR
            if (!local.start(keys, VaultSyncState(deviceId = deviceId, deviceName = deviceName, joinedAt = clock.now(), server = server, idleDays = made.number("idleDays").toInt()))) {
                transport.deleteGroup(keys)   // do not leave an empty group behind that no phone knows
                return VaultSyncOutcome.LOCAL_ERROR
            }
        } finally { keys.wipe() }
        return sync(local, transport, clock)
    }

    /** The last step of joining, after the person typed the right code: check the keys work, remember them, sync. */
    fun join(local: VaultSyncLocal, transport: VaultSyncTransport, clock: Clock, keys: VaultSyncKeys, deviceId: String, deviceName: String, server: String, atLeast: Long = 0): VaultSyncOutcome {
        val status = transport.status(keys)
        failure(status)?.let { return it }
        if (!status.ok) return VaultSyncOutcome.SERVER_ERROR
        // [atLeast] came sealed from the phone that added this one: an older copy than that phone has is refused outright.
        if (status.number("revision") !in atLeast..MAX_REVISION) return if (status.number("revision") < atLeast) VaultSyncOutcome.OLD_COPY else VaultSyncOutcome.SERVER_ERROR
        if (!local.start(keys, VaultSyncState(deviceId = deviceId, deviceName = deviceName, joinedAt = clock.now(), server = server, lastRevision = atLeast, idleDays = status.number("idleDays").toInt()))) return VaultSyncOutcome.LOCAL_ERROR
        return sync(local, transport, clock)
    }

    /** "Stop syncing on this phone": tells the other phones if it can, then forgets the group here. Items stay on the phone. */
    fun leave(local: VaultSyncLocal, transport: VaultSyncTransport, clock: Clock): Boolean {
        sync(local, transport, clock, leaving = true, withAttachments = false)
        return local.stop(VaultSyncStopped.NONE)
    }

    // ---- Change the sync code ---------------------------------------------------------------------------------------------------

    /** [left]: files that only the server has and that could not be copied to this phone. */
    class Fetched(val outcome: VaultSyncOutcome, val left: Int)

    /**
     * Copies every file that only the server still has to this phone, all of them and not a few per sync. Called before the server is
     * told to throw its files away: after that nobody could get them back.
     */
    fun fetchWaiting(local: VaultSyncLocal, transport: VaultSyncTransport): Fetched {
        val snap = local.snapshot() ?: return Fetched(VaultSyncOutcome.NOT_READY, 0)
        val keys = snap.keys
        try {
            val missing = snap.content.items.flatMapTo(LinkedHashSet()) { VaultVersions.attachments(it) }.filter { local.attachmentSize(it) < 0 }
            if (missing.isEmpty()) return Fetched(VaultSyncOutcome.OK, 0)
            val listing = transport.listAttachments(keys)
            // Without the list nobody knows which of them the server has, so all of them count.
            val entries = (if (listing.ok) listing.json()?.get("items") as? JsonArray else null) ?: return Fetched(failure(listing) ?: VaultSyncOutcome.SERVER_ERROR, missing.size)
            val onServer = entries.mapNotNullTo(HashSet()) { ((it as? JsonObject)?.get("id") as? JsonPrimitive)?.contentOrNull }
            val waiting = missing.map { it to VaultSyncCrypto.attachmentSlot(keys, it) }.filter { it.second in onServer }
            var left = 0
            waiting.forEachIndexed { i, (id, slot) ->
                if (!local.ready()) return Fetched(VaultSyncOutcome.NOT_READY, left + waiting.size - i)
                val got = transport.getAttachment(keys, slot)
                if (got.status == 0) return Fetched(VaultSyncOutcome.OFFLINE, left + waiting.size - i)
                val plain = if (got.status == 200) try { VaultSyncCrypto.openAttachment(keys, slot, got.body) } catch (e: VaultSyncCrypto.BadBlob) { null } else null
                if (plain == null || !local.writeAttachment(id, plain)) left++
                plain?.fill(0)
            }
            return Fetched(VaultSyncOutcome.OK, left)
        } finally { keys.wipe() }
    }

    /**
     * New access secret and new sync key for the same group. The server swaps the secret, replaces the copy with one
     * encrypted under the new key and deletes the group's attachments in one step, so phones with the old keys are
     * shut out at once and nothing readable with the old key stays behind. They keep their items and can be added again.
     * Files only the server has are copied here first. If some cannot be, nothing changes and [filesLeft] gets their number, unless
     * the person accepted losing that many ([loseUpTo]).
     */
    fun rotate(local: VaultSyncLocal, transport: VaultSyncTransport, clock: Clock, loseUpTo: Int = 0, filesLeft: (Int) -> Unit = {}): VaultSyncOutcome {
        for (attempt in 0 until MAX_ATTEMPTS) {
            // Take in what the other phones wrote before they are shut out.
            val first = sync(local, transport, clock, withAttachments = false)
            if (first != VaultSyncOutcome.OK) return first
            val files = fetchWaiting(local, transport)
            if (files.outcome == VaultSyncOutcome.NOT_READY || files.outcome == VaultSyncOutcome.OFFLINE) return files.outcome
            if (files.left > loseUpTo) { filesLeft(files.left); return VaultSyncOutcome.FILES_WAITING }
            val snap = local.snapshot() ?: return VaultSyncOutcome.NOT_READY
            val old = snap.keys
            val fresh = VaultSyncKeys(old.groupId.copyOf(), VaultSyncCrypto.randomBytes(VaultSyncKeys.SIZE), VaultSyncCrypto.randomBytes(VaultSyncKeys.SIZE))
            try {
                if (!local.setPendingKeys(fresh)) return VaultSyncOutcome.LOCAL_ERROR
                val now = clock.now()
                val content = VaultMerge.prune(VaultMerge.normalize(snap.content), now)
                val devices = listOf(VaultSyncDevice(snap.state.deviceId, snap.state.deviceName, now))
                val newRevision = snap.state.lastRevision + 1
                val plain = VaultSyncCodec.encode(VaultSyncDoc(items = content.items, tombstones = content.tombstones, devices = devices))
                val blob = try { VaultSyncCrypto.sealDoc(fresh, newRevision, plain) } finally { plain.fill(0) }
                val reply = transport.rotate(old, fresh.accessSecret, snap.state.lastRevision, newRevision, blob)
                if (reply.ok) {
                    val hash = VaultSyncCrypto.sha256Hex(blob)
                    val digest = VaultSyncCodec.digest(content, devices)
                    val promoted = local.promotePendingKeys {
                        it.copy(lastRevision = newRevision, lastBlobHash = hash, lastDigest = digest, lastSyncAt = now, lastTryAt = now, lastOutcome = VaultSyncOutcome.OK.name,
                            devices = devices, attachmentsSynced = 0, attachmentsWaiting = 0, attachmentsSkipped = emptyList(), attachmentsOnServer = 0)
                    } ?: return VaultSyncOutcome.LOCAL_ERROR
                    try { syncAttachments(local, transport, clock, promoted) } finally { promoted.wipe() }   // upload the files again under the new key
                    return VaultSyncOutcome.OK
                }
                // Status 0 (no answer) may mean the server did it and the answer was lost: keep the new keys on file, the next sync finds out.
                if (reply.status != 0) local.setPendingKeys(null)
                if (reply.status == 412) { clock.sleep(conflictBackoffMs(attempt, Math.random())); continue }
                return failure(reply) ?: VaultSyncOutcome.SERVER_ERROR
            } finally { old.wipe(); fresh.wipe() }
        }
        return VaultSyncOutcome.BUSY
    }

    // ---- Delete the copy on the server --------------------------------------------------------------------------------------------

    enum class Deleted { VERIFIED, NOT_CONFIRMED, FAILED }
    class DeleteResult(val result: Deleted, val outcome: VaultSyncOutcome, val filesLeft: Int = 0)

    /**
     * Asks the server to delete the group and everything stored for it, then asks for the group again: only the
     * answer "there is no such group" counts as proof. Sync is then off on this phone; the items stay. Files only the server
     * has are copied here first, as in [rotate].
     */
    fun deleteServerCopy(local: VaultSyncLocal, transport: VaultSyncTransport, loseUpTo: Int = 0): DeleteResult {
        val files = fetchWaiting(local, transport)
        if (files.left > loseUpTo) when (files.outcome) {
            VaultSyncOutcome.OFFLINE -> return DeleteResult(Deleted.FAILED, VaultSyncOutcome.OFFLINE)
            // No copy, or none this phone may touch: the answer to the request below says so, and nothing can be lost by it.
            VaultSyncOutcome.GONE, VaultSyncOutcome.CODE_CHANGED, VaultSyncOutcome.NOT_SIGNED_IN, VaultSyncOutcome.NOT_READY -> {}
            else -> return DeleteResult(Deleted.FAILED, VaultSyncOutcome.FILES_WAITING, files.left)
        }
        val snap = local.snapshot() ?: return DeleteResult(Deleted.FAILED, VaultSyncOutcome.NOT_READY)
        val keys = snap.keys
        try {
            val reply = transport.deleteGroup(keys)
            val why = failure(reply)
            if (why != null && why != VaultSyncOutcome.GONE) return DeleteResult(Deleted.FAILED, why)
            if (why == null && !reply.ok) return DeleteResult(Deleted.FAILED, VaultSyncOutcome.SERVER_ERROR)
            val check = transport.status(keys)
            return when {
                failure(check) == VaultSyncOutcome.GONE -> { local.stop(VaultSyncStopped.NONE); DeleteResult(Deleted.VERIFIED, VaultSyncOutcome.OK) }
                check.ok -> DeleteResult(Deleted.FAILED, VaultSyncOutcome.SERVER_ERROR)   // the server still answers for the group: do not claim it is gone
                else -> { local.stop(VaultSyncStopped.NONE); DeleteResult(Deleted.NOT_CONFIRMED, failure(check) ?: VaultSyncOutcome.SERVER_ERROR) }
            }
        } finally { keys.wipe() }
    }

    // ---- Adding a phone ---------------------------------------------------------------------------------------------------------------

    enum class OfferProblem { NONE, CODE_ALREADY_USED, UNUSABLE_CODE }
    class OfferResult(val outcome: VaultSyncOutcome, val offer: VaultSyncPairing.Offer? = null, val problem: OfferProblem = OfferProblem.NONE)

    /** On a phone that syncs, after scanning the new phone's code: seal the keys to it and leave the ticket on the server. No digits yet, see [checkReceipt]. */
    fun offer(local: VaultSyncLocal, transport: VaultSyncTransport, joinerPublicKey: ByteArray): OfferResult {
        val snap = local.snapshot() ?: return OfferResult(VaultSyncOutcome.NOT_READY)
        val keys = snap.keys
        try {
            val offer = try { VaultSyncPairing.makeOffer(joinerPublicKey, keys, snap.state.lastRevision.coerceIn(0, MAX_REVISION)) } catch (e: VaultSyncPairing.BadTicket) { return OfferResult(VaultSyncOutcome.SERVER_ERROR, problem = OfferProblem.UNUSABLE_CODE) }
            val reply = transport.postTicket(keys, offer.ticketId, offer.body)
            // The server keeps one ticket per code and never a second: somebody already answered this code.
            if (reply.status == 409) return OfferResult(VaultSyncOutcome.SERVER_ERROR, problem = OfferProblem.CODE_ALREADY_USED)
            failure(reply)?.let { return OfferResult(it) }
            if (!reply.ok) return OfferResult(VaultSyncOutcome.SERVER_ERROR)
            return OfferResult(VaultSyncOutcome.OK, offer)
        } finally { keys.wipe() }
    }

    enum class Receipt {
        WAITING,
        /** The new phone holds this phone's ticket and no other. Only now may the digits be shown. */
        CONFIRMED,
        /** Something else answered: the new phone was given a ticket this phone did not make. */
        NOT_OURS,
        FAILED,
    }
    class ReceiptResult(val receipt: Receipt, val outcome: VaultSyncOutcome = VaultSyncOutcome.OK)

    /** Asked every few seconds by the phone that made the ticket. */
    fun checkReceipt(transport: VaultSyncTransport, offer: VaultSyncPairing.Offer): ReceiptResult {
        val reply = transport.getReceipt(offer.ticketId)
        return when {
            reply.status == 200 -> ReceiptResult(if (VaultSyncPairing.receiptMatches(offer, reply.body)) Receipt.CONFIRMED else Receipt.NOT_OURS)
            reply.status == 404 && reply.code == "waiting" -> ReceiptResult(Receipt.WAITING)
            else -> ReceiptResult(Receipt.FAILED, failure(reply) ?: VaultSyncOutcome.SERVER_ERROR)
        }
    }

    enum class Ticket { WAITING, READY, USED_OR_EXPIRED, NOT_FOR_THIS_PHONE, FAILED }
    class TicketResult(val ticket: Ticket, val opened: VaultSyncPairing.Opened? = null, val outcome: VaultSyncOutcome = VaultSyncOutcome.OK)

    /** On the new phone: ask whether the ticket has arrived. The server hands it out once. */
    fun takeTicket(transport: VaultSyncTransport, joiner: VaultSyncPairing.Joiner): TicketResult {
        val reply = transport.takeTicket(joiner.ticketId)
        return when {
            reply.status == 200 -> try { TicketResult(Ticket.READY, VaultSyncPairing.openOffer(joiner, reply.body)) } catch (e: VaultSyncPairing.BadTicket) { TicketResult(Ticket.NOT_FOR_THIS_PHONE) }
            reply.status == 404 && reply.code == "waiting" -> TicketResult(Ticket.WAITING)
            reply.status == 410 -> TicketResult(Ticket.USED_OR_EXPIRED)
            else -> TicketResult(Ticket.FAILED, outcome = failure(reply) ?: VaultSyncOutcome.SERVER_ERROR)
        }
    }

    /** On the new phone, right after [takeTicket]: tell the other phone that its ticket is the one that arrived. */
    fun leaveReceipt(transport: VaultSyncTransport, joiner: VaultSyncPairing.Joiner, opened: VaultSyncPairing.Opened): VaultSyncOutcome {
        val reply = transport.postReceipt(joiner.ticketId, opened.receipt)
        return if (reply.ok) VaultSyncOutcome.OK else failure(reply) ?: VaultSyncOutcome.SERVER_ERROR
    }
}
