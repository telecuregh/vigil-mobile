package app.vigil.security.vault

import kotlinx.serialization.EncodeDefault
import kotlinx.serialization.ExperimentalSerializationApi
import kotlinx.serialization.Serializable
import java.util.UUID

/*
 * The vault's data model. It lives in this file, free of Android imports, so that merging and syncing can be
 * unit-tested on a plain JVM. VaultStore.kt holds the store itself.
 */

enum class ItemType(val label: String) { LOGIN("Login"), CARD("Payment card"), IDENTITY("ID document"), NOTE("Secure note"), SEED("Crypto seed phrase"), WIFI("Wi-Fi"), PASSKEY("Passkey"), OTHER("Other") }

@OptIn(ExperimentalSerializationApi::class)
@Serializable
data class VaultItem(
    val id: String = UUID.randomUUID().toString(),
    val type: ItemType,
    val title: String,
    val fields: Map<String, String> = emptyMap(),   // e.g. username/password/url, number/expiry/cvv, id number/expiry/country
    val notes: String = "",
    val attachments: List<String> = emptyList(),      // attachment ids (encrypted files in vault/att/)
    val favorite: Boolean = false,
    val created: Long = System.currentTimeMillis(),
    val updated: Long = System.currentTimeMillis(),
    val decoy: Boolean = false,
    /** Which edits this copy includes (see [VaultVersions]). Written by the vault itself; null until an item is first edited. */
    @EncodeDefault(EncodeDefault.Mode.NEVER) val version: VaultVersion? = null,
)

/** One edit: [a] the vault that made it, [n] that vault's count of edits to the item, [t] when. */
@Serializable
data class VaultDot(val a: String, val n: Int, val t: Long)

/** A value that lost to another phone's change of the same part ([cell]), kept for the person. */
@Serializable
data class VaultOther(val cell: String, val value: String, val dot: VaultDot)

/** An item's record of its changes, explained in [VaultVersions]. */
@OptIn(ExperimentalSerializationApi::class)
@Serializable
data class VaultVersion(
    val seen: Map<String, Int>,
    /** The edit that set every part not listed in [cells]. */
    val base: VaultDot,
    @EncodeDefault(EncodeDefault.Mode.NEVER) val cells: Map<String, VaultDot> = emptyMap(),
    @EncodeDefault(EncodeDefault.Mode.NEVER) val others: List<VaultOther> = emptyList(),
    @EncodeDefault(EncodeDefault.Mode.NEVER) val siblings: List<VaultItem> = emptyList(),
)

/**
 * The record a deleted item leaves behind while sync is on, so the deletion reaches the person's other phones
 * instead of the item coming back from them. It holds no content: only the id and when it was deleted. For a
 * passkey it also keeps the highest use counter seen, so the counter can never go backwards if the passkey returns.
 *
 * [seen] names the edits the deleted copy included. The deletion removes exactly those: an edit made on another phone
 * that the person had not seen when they deleted the item brings the item back instead of being lost with it.
 * Tombstones written before [seen] existed go by time ([before]) and only against copies without a record.
 */
@OptIn(ExperimentalSerializationApi::class)
@Serializable
data class VaultTombstone(
    val id: String,
    val deletedAt: Long,
    @EncodeDefault(EncodeDefault.Mode.NEVER) val signCount: Long = 0,
    @EncodeDefault(EncodeDefault.Mode.NEVER) val lastUsed: Long = 0,
    @EncodeDefault(EncodeDefault.Mode.NEVER) val seen: Map<String, Int> = emptyMap(),
    /** Only when a tombstone without [seen] was merged into this one: its time. */
    @EncodeDefault(EncodeDefault.Mode.NEVER) val before: Long = 0,
)

/** One phone in the sync group, as the phones themselves report it inside the encrypted copy. The server never sees it. */
@Serializable
data class VaultSyncDevice(
    val id: String,
    val name: String,
    val seen: Long,              // that phone's own clock at its last sync that wrote this entry
    val left: Boolean = false,   // the phone stopped syncing; kept for a while so the others drop it from their lists
)

/** What is encrypted and uploaded: the items, the deletion records and the list of phones. Decoy items are never in it. */
@Serializable
data class VaultSyncDoc(
    val format: Int = FORMAT,
    val items: List<VaultItem> = emptyList(),
    val tombstones: List<VaultTombstone> = emptyList(),
    val devices: List<VaultSyncDevice> = emptyList(),
) {
    companion object {
        /** Raised only when an older app could misread a newer copy. A phone that sees a higher number asks for an app update instead of guessing. 2: items and deletions carry their edits. */
        const val FORMAT = 2
    }
}

/**
 * Sync bookkeeping for this phone. It holds no key and no item content, and it is stored inside the encrypted vault
 * file next to the items (the keys are a separate, additionally sealed field of that file, see [VaultSyncKeys]).
 */
@Serializable
data class VaultSyncState(
    val deviceId: String,
    val deviceName: String,
    val joinedAt: Long = 0,
    /** The server this group lives on. Sync pauses instead of asking another server, which would answer "no such group". */
    val server: String = "",
    /** Highest revision of the server's copy this phone has accepted or written, and the SHA-256 of that ciphertext. */
    val lastRevision: Long = 0,
    val lastBlobHash: String = "",
    /** Digest of the document's content at that revision as this phone saw it, to tell later whether anything changed here. */
    val lastDigest: String = "",
    /** Last sync that finished, on this phone's clock, and when the last try was made. */
    val lastSyncAt: Long = 0,
    val lastTryAt: Long = 0,
    /** Name of the [VaultSyncOutcome] of the last try. */
    val lastOutcome: String = "",
    /** Something worth telling the person about the last sync that changed data in an unusual way (see [VaultSyncNote]). */
    val lastNote: String = "",
    val lastNoteAt: Long = 0,
    /** Counts from the last sync that finished. */
    val lastAdded: Int = 0,
    val lastUpdated: Int = 0,
    val lastRemoved: Int = 0,
    /** The phones in the group as of the last merge (this phone included). */
    val devices: List<VaultSyncDevice> = emptyList(),
    /** What the server said its limits are, so the screen can explain them without a network call. 0 = not known yet. */
    val idleDays: Int = 0,
    val maxAttachmentBytes: Long = 0,
    /** Attachment sync as of the last pass. */
    val attachmentsSynced: Int = 0,
    val attachmentsWaiting: Int = 0,
    val attachmentsSkipped: List<VaultSyncSkipped> = emptyList(),
    /** Files the server held for the group after the last pass, including ones waiting to be cleaned up. */
    val attachmentsOnServer: Int = 0,
    /** This phone's clock minus the server's at the last sync, in milliseconds. Only used to warn about a wrong clock. */
    val clockAheadMs: Long = 0,
    /**
     * Set while "Change the sync code" is in flight: the new keys, sealed like the current ones. If the app dies between
     * the server accepting the change and this phone saving it, the next sync finds them here and finishes the change.
     */
    val pendingKeys: String = "",
)

/** An attachment that is not on the server, and why, for the "not synced" list. */
@Serializable
data class VaultSyncSkipped(val attachmentId: String, val itemId: String, val reason: String)

/**
 * The three secrets of a sync group, as raw bytes so they can be zeroed.
 *  - [groupId] names the group. The server stores only its SHA-256.
 *  - [accessSecret] proves a phone may read and write the group's encrypted copy. The server stores only its SHA-256.
 *  - [syncKey] encrypts everything. It is never sent to the server in any form.
 */
class VaultSyncKeys(val groupId: ByteArray, val accessSecret: ByteArray, val syncKey: ByteArray) {
    init {
        require(groupId.size == SIZE && accessSecret.size == SIZE && syncKey.size == SIZE) { "Sync keys must be 32 bytes each" }
    }

    fun copy() = VaultSyncKeys(groupId.copyOf(), accessSecret.copyOf(), syncKey.copyOf())

    /** groupId | accessSecret | syncKey, for sealing. The caller zeroes the result. */
    fun pack(): ByteArray = groupId + accessSecret + syncKey

    fun wipe() { groupId.fill(0); accessSecret.fill(0); syncKey.fill(0) }

    fun sameAs(other: VaultSyncKeys) =
        java.security.MessageDigest.isEqual(groupId, other.groupId) &&
            java.security.MessageDigest.isEqual(accessSecret, other.accessSecret) &&
            java.security.MessageDigest.isEqual(syncKey, other.syncKey)

    companion object {
        const val SIZE = 32
        fun unpack(packed: ByteArray): VaultSyncKeys {
            require(packed.size == 3 * SIZE) { "Bad sync key bundle" }
            return VaultSyncKeys(packed.copyOfRange(0, SIZE), packed.copyOfRange(SIZE, 2 * SIZE), packed.copyOfRange(2 * SIZE, 3 * SIZE))
        }
    }
}

/** How a sync try ended. The screen turns each into a plain sentence. */
enum class VaultSyncOutcome {
    /** Finished: this phone and the server's copy now hold the same items. */
    OK,
    /** The vault is locked or sync is off: nothing was tried. */
    NOT_READY,
    /** No internet, or the server did not answer. Changes wait on the phone. */
    OFFLINE,
    /** The server answered with an error of its own. */
    SERVER_ERROR,
    /** The server asked this phone to slow down. */
    TOO_MANY_REQUESTS,
    /** The plan on this phone does not include the vault (or it ended). */
    PLAN_REQUIRED,
    /** This phone is not signed in to Vigil's server (no license or device registration). */
    NOT_SIGNED_IN,
    /** The phone now talks to a different Vigil server than the one the group lives on. */
    WRONG_SERVER,
    /** Other phones kept writing at the same moment; this phone gave up for now and will try again. */
    BUSY,
    /** The server no longer has this group: it was deleted from another phone, or expired. */
    GONE,
    /** The server refused this phone's access secret: the sync code was changed on another phone. */
    CODE_CHANGED,
    /** The copy was written by a newer Vigil than this phone has. */
    NEEDS_UPDATE,
    /** The vault is larger than the server accepts. */
    TOO_LARGE,
    /** The server's storage for this group or for everyone is full. */
    QUOTA,
    /** This phone could not save the merged vault to its own storage. */
    LOCAL_ERROR,
    /** A phone that is just joining was given an older copy than the phone that added it has. Nothing was taken from it. */
    OLD_COPY,
    /** Attached files would have been lost for good, so nothing was changed on the server. */
    FILES_WAITING,
}

/** Joining another phone's group sends it everything in this vault, now and later. Both the screen and the manager go by this. */
object VaultJoinRules {
    /** An empty vault has nothing to give away. Hidden decoys count: the vault is in use. */
    fun needsPassword(items: Int): Boolean = items > 0
    /** [verified]: the master password was entered for this very pairing. */
    fun mayJoin(items: Int, verified: Boolean): Boolean = verified || !needsPassword(items)
}

/** Unusual things a finished sync did, kept so the screen can say so plainly. */
enum class VaultSyncNote {
    NONE,
    /** The server's copy was older than one this phone had already seen; this phone sent its own. */
    SERVER_WAS_OLDER,
    /** The server's copy could not be decrypted (damaged, or not written by one of the person's phones); this phone replaced it. */
    SERVER_COPY_DAMAGED,
    /** The server showed a different copy under a revision number this phone had already seen; both were merged. */
    SERVER_COPY_DIFFERED,
    /** Some items carry a date far in the future: one of the phones has a wrong clock. */
    CLOCK_AHEAD_ITEMS,
    /** Two phones changed the same part of an item. Both values were kept: one is current, the other is listed in the item. */
    KEPT_BOTH,
    /** An item was deleted on one phone while another changed it. The changed item was kept. */
    DELETED_ITEM_RETURNED,
}

/** Why sync is off on this phone when the person did not turn it off here. Stored in the vault so it survives a restart. */
enum class VaultSyncStopped {
    NONE,
    /** Deleted on the server (from another phone, or unused for too long). */
    SERVER_COPY_GONE,
    /** The sync code was changed on another phone. */
    CODE_CHANGED,
    /** The keys saved on this phone could not be read back (for example after the phone's secure storage was reset). */
    KEYS_UNREADABLE,
}
