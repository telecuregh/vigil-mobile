package app.vigil.security.vault

import android.content.Context
import android.os.Handler
import android.os.Looper
import android.os.SystemClock
import android.util.Log
import app.vigil.security.core.EventKind
import app.vigil.security.core.EventLog
import app.vigil.security.core.KeystoreCrypto
import app.vigil.security.core.Prefs
import app.vigil.security.core.Severity
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.serialization.Serializable
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import java.io.File
import java.io.FileOutputStream
import java.util.UUID
import javax.crypto.Cipher

/**
 * What the vault file holds, encrypted. The fields after `createdAt` belong to sync and have defaults, so a vault or
 * backup written before sync existed opens unchanged.
 *
 * [syncKeys] is the sync group's keys, sealed with a Keystore key of this phone and then encrypted again with the rest
 * of the vault. A backup file opened on another phone therefore never gives access to the sync group.
 */
@Serializable
private data class VaultDoc(
    val items: List<VaultItem> = emptyList(),
    val createdAt: Long = System.currentTimeMillis(),
    val tombstones: List<VaultTombstone> = emptyList(),
    val sync: VaultSyncState? = null,
    val syncKeys: String = "",
    val syncStopped: String = "",
    /** Names this vault in the record of edits each item keeps (see VaultVersions). Random; a new one after every restore or import and whenever sync starts. */
    val editor: String = "",
)

/**
 * Feature 7. Encrypted-at-rest vault, unlocked with a master password (scrypt → AES-256-GCM) or biometrics
 * (the derived key is wrapped by a biometric-bound Keystore key). Key material lives only in RAM while unlocked
 * and is zeroed on lock / auto-lock / process death.
 *
 * Auto-lock is enforced two ways: a main-looper timer, and a monotonic deadline (SystemClock.elapsedRealtime,
 * which keeps counting while the device sleeps) that is checked every time [unlocked] is read. The second is
 * what guarantees the vault is locked after a doze/sleep even if the timer never got to fire.
 *
 * Heavy calls ([create], [unlock], [changePassword], [importEncrypted]) run scrypt (~32 MB, 100s of ms):
 * call them from a background dispatcher, never the main thread.
 */
object VaultStore {
    private const val TAG = "VaultStore"
    private val json = Json { ignoreUnknownKeys = true; encodeDefaults = true }
    private lateinit var file: File
    private lateinit var attDir: File
    private lateinit var bioFile: File
    private var key: ByteArray? = null
    private var salt: ByteArray? = null
    private val _items = MutableStateFlow<List<VaultItem>>(emptyList())
    val items: StateFlow<List<VaultItem>> get() = _items
    private var createdAt = System.currentTimeMillis()
    private var tombstones: List<VaultTombstone> = emptyList()   // only kept once sync has been on
    private var editor = newEditor()
    private var syncKeys = ""                                   // sealed, see VaultDoc; never the raw keys
    private val _syncState = MutableStateFlow<VaultSyncState?>(null)
    /** Sync bookkeeping while the vault is unlocked; null when it is locked or sync is off. */
    val syncState: StateFlow<VaultSyncState?> get() = _syncState
    private val _syncStopped = MutableStateFlow(VaultSyncStopped.NONE)
    /** Why sync went off by itself, until it is turned on again. */
    val syncStopped: StateFlow<VaultSyncStopped> get() = _syncStopped
    /** Called after the person (or an app feature) changed an item, and after an unlock. Must return at once. */
    @Volatile internal var onLocalChange: (() -> Unit)? = null
    @Volatile internal var onUnlocked: (() -> Unit)? = null
    /** Called with all saved items after an unlock and after every change that was saved (also one that came through sync). Must return at once. */
    @Volatile internal var onItems: ((List<VaultItem>) -> Unit)? = null
    private val _unlocked = MutableStateFlow(false)
    /** Reading this also enforces the auto-lock deadline, so `VaultStore.unlocked.value` is never stale-true. */
    val unlocked: StateFlow<Boolean> get() { enforceAutoLock(); return _unlocked }
    private val handler = Handler(Looper.getMainLooper())
    private val lockRunnable = Runnable { lock() }
    @Volatile private var lockDeadline = 0L          // elapsedRealtime at which the vault must be locked; 0 = never
    @Volatile private var lastTouchAt = 0L

    /** Human-readable reason for the last failed operation (IO error, corrupt file…), or null. */
    @Volatile var lastError: String? = null
        private set

    private fun newEditor() = VaultSyncCrypto.hex(VaultSyncCrypto.randomBytes(4))

    private val initialized get() = ::file.isInitialized

    fun init(ctx: Context) {
        file = File(ctx.filesDir, "vault/vault.vglt"); attDir = File(ctx.filesDir, "vault/att"); bioFile = File(ctx.filesDir, "vault/bio.blob")
        file.parentFile?.mkdirs(); attDir.mkdirs()
        VaultSyncManager.attach(ctx)
        VaultHints.attach(ctx)
    }

    fun exists() = initialized && file.exists()
    fun biometricEnrolled() = initialized && bioFile.exists() && KeystoreCrypto.exists(KeystoreCrypto.KEY_VAULT_BIO)

    @Synchronized
    fun create(password: CharArray) {
        check(initialized) { "Vault not initialised" }
        require(!file.exists()) { "Vault already exists" }
        val s = VaultCrypto.randomBytes(32)
        val k = VaultCrypto.deriveKey(password, s)
        salt = s; key = k
        _items.value = emptyList(); createdAt = System.currentTimeMillis(); clearSyncMemory(); editor = newEditor()
        if (!persist()) {
            // Could not write the file: do not pretend a vault exists.
            k.fill(0); key = null; salt = null
            throw java.io.IOException(lastError ?: "Could not write vault file")
        }
        _unlocked.value = true; touch()
        EventLog.add(EventKind.VAULT, Severity.INFO, "Vault created", "scrypt N=2^${VaultCrypto.LOG_N}, AES-256-GCM")
    }

    @Synchronized
    fun unlock(password: CharArray): Boolean {
        if (!exists()) { lastError = "No vault found"; return false }
        val blob = runCatching { file.readBytes() }.getOrElse { lastError = "Cannot read vault file: ${it.message}"; return false }
        val h = runCatching { VaultCrypto.readHeader(blob) }.getOrElse { lastError = "Vault file is corrupt or not a ShieldLark vault"; return false }
        val k = VaultCrypto.deriveKey(password, h.salt, h.logN, h.r, h.p)
        val plain = runCatching { VaultCrypto.open(k, blob) }.getOrElse {
            k.fill(0)
            lastError = "Wrong password"
            EventLog.add(EventKind.VAULT, Severity.LOW, "Failed vault unlock", "Wrong master password")
            return false
        }
        return finishUnlock(k, h.salt, plain)
    }

    /** Checks a password against the vault file without changing lock state. */
    @Synchronized
    fun verifyPassword(password: CharArray): Boolean {
        if (!exists()) return false
        val blob = runCatching { file.readBytes() }.getOrNull() ?: return false
        val h = runCatching { VaultCrypto.readHeader(blob) }.getOrNull() ?: return false
        val k = VaultCrypto.deriveKey(password, h.salt, h.logN, h.r, h.p)
        val ok = runCatching { VaultCrypto.open(k, blob).fill(0) }.isSuccess
        k.fill(0)
        return ok
    }

    private fun finishUnlock(k: ByteArray, s: ByteArray, plain: ByteArray): Boolean {
        val doc = try {
            json.decodeFromString<VaultDoc>(String(plain))
        } catch (e: Exception) {
            k.fill(0); plain.fill(0)
            // The parser's own message quotes the text it failed on, which here is the decrypted vault: never log or show it.
            lastError = "Vault decrypted but its contents are unreadable. Update ShieldLark if this vault was last opened in a newer version."
            Log.e(TAG, "vault decode failed: ${e.javaClass.simpleName}")
            return false
        }
        plain.fill(0)
        key?.fill(0)
        key = k; salt = s
        _items.value = doc.items
        createdAt = doc.createdAt; tombstones = doc.tombstones; syncKeys = doc.syncKeys
        editor = doc.editor.ifEmpty { newEditor() }
        _syncState.value = doc.sync
        _syncStopped.value = VaultSyncStopped.entries.firstOrNull { it.name == doc.syncStopped } ?: VaultSyncStopped.NONE
        val stageDir = File(attDir.parentFile, "att-rekey")
        if (stageDir.isDirectory) runCatching { AttachmentRekey.recover(attDir, stageDir) { VaultCrypto.openBlob(k, it) } }
        _unlocked.value = true; lastError = null; touch()
        onUnlocked?.invoke()
        onItems?.invoke(_items.value)
        return true
    }

    /** Biometric path: caller obtains an authenticated Cipher from BiometricPrompt using [biometricDecryptCipher]. */
    @Synchronized
    fun unlockWithBiometric(authedCipher: Cipher): Boolean {
        if (!exists()) return false
        val wrapped = runCatching { bioFile.readBytes() }.getOrNull() ?: return false
        if (wrapped.size <= 12) return false
        val k = runCatching { authedCipher.doFinal(wrapped, 12, wrapped.size - 12) }.getOrNull() ?: return false
        val blob = runCatching { file.readBytes() }.getOrNull() ?: return false
        val h = runCatching { VaultCrypto.readHeader(blob) }.getOrNull() ?: return false
        val plain = runCatching { VaultCrypto.open(k, blob) }.getOrNull() ?: run { k.fill(0); return false }
        return finishUnlock(k, h.salt, plain)
    }
    fun biometricDecryptCipher(): Cipher = KeystoreCrypto.decryptCipher(KeystoreCrypto.KEY_VAULT_BIO, bioFile.readBytes().copyOfRange(0, 12), biometricBound = true)
    fun biometricEncryptCipher(): Cipher = KeystoreCrypto.encryptCipher(KeystoreCrypto.KEY_VAULT_BIO, biometricBound = true)
    /** After the user authenticates with the encrypt cipher, wrap the live key. Requires an unlocked vault. */
    @Synchronized
    fun enrollBiometric(authedCipher: Cipher) {
        val k = key ?: error("locked")
        bioFile.writeBytes(authedCipher.iv + authedCipher.doFinal(k)); Prefs.vaultBiometric = true
    }
    fun disableBiometric() {
        if (initialized) bioFile.delete()
        KeystoreCrypto.delete(KeystoreCrypto.KEY_VAULT_BIO); Prefs.vaultBiometric = false
    }

    @Synchronized
    fun lock() {
        key?.fill(0); key = null; salt = null
        _items.value = emptyList(); _unlocked.value = false
        clearSyncMemory()
        lockDeadline = 0L
        handler.removeCallbacks(lockRunnable)
    }

    private fun clearSyncMemory() {
        tombstones = emptyList(); syncKeys = ""; _syncState.value = null; _syncStopped.value = VaultSyncStopped.NONE
    }

    /** Locks now if the auto-lock deadline has passed. Cheap; safe to call from anywhere. */
    fun enforceAutoLock() {
        val d = lockDeadline
        if (d != 0L && _unlocked.value && SystemClock.elapsedRealtime() >= d) lock()
    }

    /** Resets the auto-lock timer. Call on user interaction. */
    fun touch() {
        val now = SystemClock.elapsedRealtime()
        // Throttle: pointer events can call this hundreds of times a second.
        if (now - lastTouchAt < 500 && lockDeadline != 0L) return
        lastTouchAt = now
        handler.removeCallbacks(lockRunnable)
        val sec = Prefs.vaultAutoLockSec
        if (sec > 0 && _unlocked.value) {
            lockDeadline = now + sec * 1000L
            handler.postDelayed(lockRunnable, sec * 1000L)
        } else lockDeadline = 0L
    }

    /**
     * Add or replace an item. Returns false (and leaves the vault unchanged) if it could not be saved. The whole of [item] is
     * taken as what the person wants: to change only a part of an item that is already saved, use [change] or [saveForm].
     */
    @Synchronized
    fun upsert(item: VaultItem): Boolean = write(item)

    /** Changes a saved item, starting from it as it is at this moment. False if it is no longer there or could not be saved. */
    @Synchronized
    fun change(id: String, edit: (VaultItem) -> VaultItem): Boolean {
        if (key == null) { lastError = "Vault is locked"; return false }
        val live = _items.value.firstOrNull { it.id == id } ?: run { lastError = "This item is no longer in the vault"; return false }
        return write(edit(live))
    }

    enum class FormResult {
        FAILED, SAVED,
        /** Saved, and a part the person changed had been changed on another phone meanwhile: that value is listed under "Also saved". */
        SAVED_BOTH,
        /** The item was deleted on another phone while the form was open. What was typed is saved as the item again. */
        PUT_BACK,
    }

    /**
     * Saves an edit form. [opened] is what the form was filled from, [form] what it holds now. Sync may have changed the
     * item while the form was open, so only the parts the person changed are applied, to the item as it is now.
     */
    @Synchronized
    fun saveForm(opened: VaultItem, form: VaultItem, isNew: Boolean): FormResult {
        if (key == null) { lastError = "Vault is locked"; return FormResult.FAILED }
        val live = _items.value.firstOrNull { it.id == opened.id }
        if (live == null) {
            // The files of a deleted item are gone from this phone with it.
            val kept = if (isNew) form else form.copy(attachments = form.attachments.filter { attachmentFile(it)?.isFile == true })
            return if (!write(kept)) FormResult.FAILED else if (isNew) FormResult.SAVED else FormResult.PUT_BACK
        }
        val merged = VaultVersions.saveForm(opened, form, live)
        return if (!write(merged.item, merged.alsoChanged)) FormResult.FAILED else if (merged.alsoChanged.isEmpty()) FormResult.SAVED else FormResult.SAVED_BOTH
    }

    /** "Use this one": a value listed under "Also saved" becomes the current one, and the current one takes its place in the list. */
    @Synchronized
    fun useOther(id: String, other: VaultVersions.Other): Boolean {
        val live = _items.value.firstOrNull { it.id == id } ?: return false
        if (other !in VaultVersions.others(live)) return false
        return write(VaultVersions.swapIn(live, other), setOf(VaultVersions.cellOf(other)))
    }

    /** Removes one value from "Also saved", on all phones. */
    @Synchronized
    fun dropOther(id: String, other: VaultVersions.Other): Boolean {
        val live = _items.value.firstOrNull { it.id == id } ?: return false
        return write(live, dropOther = other)
    }

    private fun write(item: VaultItem, keep: Set<String> = emptySet(), dropOther: VaultVersions.Other? = null): Boolean {
        if (key == null) { lastError = "Vault is locked"; return false }
        val now = System.currentTimeMillis()
        val previous = _items.value.firstOrNull { it.id == item.id }
        // Track when the password itself last changed (used by the health audit's "old password" check);
        // `updated` moves on every edit, even toggling a favourite, so it can't be used for that.
        var fields = item.fields
        val pw = fields["password"]
        val same = previous != null && previous.fields["password"] == pw
        if (pw != null && (!same || fields["pw_changed"].isNullOrBlank()))
            fields = fields + ("pw_changed" to (if (same) (previous!!.fields["pw_changed"] ?: item.created.toString()) else now.toString()))
        val next = VaultMerge.save(VaultMerge.State(_items.value, tombstones), item.copy(fields = fields), editor, now, keep, dropOther)
        // Files only the replaced copies mentioned have no owner any more once this edit folds the copies into one.
        val orphaned = previous?.let { VaultVersions.attachments(it) - it.attachments.toSet() }.orEmpty()
        if (!commit(next.items, next.tombstones)) return false
        if (orphaned.isNotEmpty()) { val still = next.items.flatMapTo(HashSet()) { VaultVersions.attachments(it) }; for (id in orphaned) if (id !in still) attachmentFile(id)?.delete() }
        lockDeadline = 0L; touch(); onLocalChange?.invoke(); return true
    }

    @Synchronized
    fun delete(id: String): Boolean {
        if (key == null) { lastError = "Vault is locked"; return false }
        val victim = _items.value.firstOrNull { it.id == id }
        // Once sync has been on, a deletion leaves a small record so the item also goes from the other phones. That includes
        // the time after sync stopped by itself: the other phones still have the item when sync is set up again.
        val remember = _syncState.value != null || _syncStopped.value != VaultSyncStopped.NONE
        val next = VaultMerge.delete(VaultMerge.State(_items.value, tombstones), id, System.currentTimeMillis(), remember)
        if (!commit(next.items, next.tombstones)) return false
        victim?.let { VaultVersions.attachments(it) }?.forEach { runCatching { attachmentFile(it)?.delete() } }
        touch(); onLocalChange?.invoke(); return true
    }

    /** Replaces items and deletion records together, or leaves both as they were if the file could not be written. */
    private fun commit(items: List<VaultItem>, records: List<VaultTombstone>): Boolean {
        val oldItems = _items.value; val oldRecords = tombstones
        _items.value = items; tombstones = records
        if (persist()) { onItems?.invoke(items); return true }
        _items.value = oldItems; tombstones = oldRecords
        return false
    }

    @Synchronized
    fun addAttachment(bytes: ByteArray, name: String): String {
        val k = key ?: error("locked")
        val id = UUID.randomUUID().toString() + "_" + name.replace(Regex("[^A-Za-z0-9._-]"), "_")
        // Written beside att/ first: a full disk or a closed app must not leave half a file among the attachments.
        if (!writeAtomically(File(attDir, id), VaultCrypto.sealBlob(k, bytes), File(file.parentFile, "attachment-new.tmp"))) throw java.io.IOException(lastError ?: "Could not save the file")
        return id
    }
    fun readAttachment(id: String): ByteArray {
        return VaultCrypto.openBlob(key ?: error("locked"), requireNotNull(attachmentFile(id)) { "Bad attachment id" }.readBytes())
    }
    /** Deletes the encrypted file; the caller removes the id from its item. */
    fun removeAttachment(id: String) {
        requireNotNull(attachmentFile(id)) { "Bad attachment id" }.delete()
    }
    /** The file name the person chose, from an attachment id ("<uuid>_<name>"). */
    fun attachmentName(id: String): String = id.substringAfter('_', id)

    /**
     * Throws [AttachmentRekey.Unreadable] when an attached file is damaged and its name is not in [loseUnreadable]: the person then decides
     * whether to go on without it. A damaged file must not keep somebody on a password that others know.
     */
    @Synchronized
    fun changePassword(newPassword: CharArray, loseUnreadable: Set<String> = emptySet()) {
        val old = key ?: error("locked")
        val items = _items.value
        val s = VaultCrypto.randomBytes(32)
        val k = VaultCrypto.deriveKey(newPassword, s)
        // Stage re-encrypted attachments first, so a failure part-way leaves the old vault fully readable.
        val stageDir = File(attDir.parentFile, "att-rekey")
        val staged: List<AttachmentRekey.Staged>
        try {
            staged = AttachmentRekey.stage(attDir, stageDir, items.flatMapTo(HashSet()) { VaultVersions.attachments(it) }, loseUnreadable, { VaultCrypto.openBlob(old, it) }, { VaultCrypto.sealBlob(k, it) })
            val prevKey = key; val prevSalt = salt
            key = k; salt = s
            if (!persist()) {
                key = prevKey; salt = prevSalt
                throw java.io.IOException(lastError ?: "Could not write vault file")
            }
        } catch (e: Exception) {
            stageDir.deleteRecursively()
            k.fill(0)
            _items.value = items
            throw e
        }
        // Vault file now uses the new key: promote the staged attachments.
        AttachmentRekey.promote(staged, stageDir)
        old.fill(0)
        if (biometricEnrolled()) disableBiometric()
        EventLog.add(EventKind.VAULT, Severity.INFO, "Master password changed", "Vault re-encrypted with a fresh salt")
    }

    fun exportEncrypted(): ByteArray {
        check(exists()) { "No vault to export" }
        return file.readBytes()   // the file is already ciphertext; safe to back up anywhere (attachments are not included)
    }

    /** How many attached files a backup with files would hold, and their size. */
    fun filesToBackUp(): Pair<Int, Long> = backupIds().mapNotNull(::attachmentFile).filter { it.isFile }.let { f -> f.size to f.sumOf { it.length() } }
    /** Also while locked, when nobody can say which item they belong to. */
    fun anyFiles(): Boolean = initialized && !attDir.list().isNullOrEmpty()
    private fun backupIds() = _items.value.flatMapTo(LinkedHashSet()) { VaultVersions.attachments(it) }

    /** The backup with the attached files in it (see [VaultBackup]). Takes a while: never on the main thread, and the vault stays usable meanwhile. */
    internal fun exportWithFiles(out: java.io.OutputStream): VaultBackup.Report {
        val (k, blob, ids) = synchronized(this) { Triple((key ?: error("Vault is locked")).copyOf(), exportEncrypted(), backupIds().toList()) }
        try {
            return VaultBackup.write(out, blob, k, ids) { id ->
                if (unlocked.value) touch()
                attachmentFile(id)?.takeIf { it.isFile }?.let { f -> try { VaultCrypto.openBlob(k, f.readBytes()) } catch (_: java.security.GeneralSecurityException) { null } catch (_: IllegalArgumentException) { null } catch (_: java.io.IOException) { null } }
            }
        } finally { k.fill(0) }
    }

    /**
     * Restore a backup produced by [exportEncrypted].
     *  - No vault on this device yet: the backup becomes the vault (it keeps its own master password) and is unlocked.
     *  - Vault exists and is unlocked: the backup is decrypted with [password] and any items not already present
     *    (by id) are merged in; nothing is overwritten.
     * A backup never turns sync on: the restored vault starts with sync off, and a merge keeps this phone's own sync.
     * Returns false on a wrong password, a corrupt file or a write failure.
     */
    @Synchronized
    fun importEncrypted(blob: ByteArray, password: CharArray): Boolean = importCount(blob, password) >= 0

    /** Same as [importEncrypted] but returns the number of items added, or -1 on failure. */
    @Synchronized
    fun importCount(blob: ByteArray, password: CharArray): Int {
        val o = openBackup(blob, password) ?: return -1
        // A plain backup has no files in it: drop dangling references.
        return take(blob, o, if (file.exists()) null else ownKey(o, password)) { VaultVersions.withoutFiles(it) }
    }

    private class Opened(val key: ByteArray, val header: VaultCrypto.Header, val doc: VaultDoc)

    private fun openBackup(blob: ByteArray, password: CharArray): Opened? {
        check(initialized) { "Vault not initialised" }
        val h = runCatching { VaultCrypto.readHeader(blob) }.getOrElse { lastError = if (it is VaultCrypto.TooHeavy) it.message else "Not a ShieldLark vault backup"; return null }
        val k = try { VaultCrypto.deriveKey(password, h.salt, h.logN, h.r, h.p) }
            catch (_: OutOfMemoryError) { lastError = "This phone does not have enough free memory to open the backup. Close some apps and try again."; return null }
        val plain = runCatching { VaultCrypto.open(k, blob) }.getOrNull() ?: run { k.fill(0); lastError = "Wrong backup password or damaged file"; return null }
        val doc = runCatching { json.decodeFromString<VaultDoc>(String(plain)) }.getOrNull()
        plain.fill(0)
        if (doc == null) { k.fill(0); lastError = "Backup contents are unreadable"; return null }
        return Opened(k, h, doc)
    }

    /** From a restore on the vault is saved with Vigil's own settings, so its key must be made with them too. */
    private fun ownKey(o: Opened, password: CharArray): ByteArray {
        val h = o.header
        return if (h.logN == VaultCrypto.LOG_N && h.r == VaultCrypto.R && h.p == VaultCrypto.P) o.key.copyOf() else VaultCrypto.deriveKey(password, h.salt)
    }

    /** Puts the items of an opened backup into the vault. [own]: the key of the vault to make, when there is none yet. [prepare]: the item with the files that are there. */
    private fun take(blob: ByteArray, o: Opened, own: ByteArray?, prepare: (VaultItem) -> VaultItem): Int {
        o.key.fill(0)
        val doc = o.doc
        if (own != null) {
            if (file.exists()) { own.fill(0); lastError = "A vault was made meanwhile. Unlock it and import the backup again."; return -1 }
            val incoming = doc.items.map(prepare)
            if (!writeAtomically(file, blob)) { own.fill(0); return -1 }
            if (!finishUnlock(own, o.header.salt, json.encodeToString(VaultDoc(incoming, doc.createdAt)).toByteArray())) return -1
            editor = newEditor()   // the phone the backup came from may go on editing under the old name
            persist()  // re-seal without references to files that are not there
            EventLog.add(EventKind.VAULT, Severity.INFO, "Vault restored from backup", "${incoming.size} items")
            return incoming.size
        }
        if (key == null) { lastError = "Unlock the vault before importing a backup"; return -1 }
        val before = _items.value
        val have = before.map { it.id }.toSet()
        val now = System.currentTimeMillis()
        // An item that was deleted here and is now restored on purpose must be newer than its deletion, or sync would remove it again.
        val name = newEditor()
        val fresh = doc.items.filter { it.id !in have }.map(prepare).map { item ->
            val record = tombstones.firstOrNull { it.id == item.id } ?: return@map item
            VaultMerge.save(VaultMerge.State(emptyList(), listOf(record)), item, name, now).items.single()
        }
        if (fresh.isEmpty()) return 0
        // A backup can bring back an item with an older count of this vault's edits. A new name starts a new count.
        val oldName = editor; editor = name
        if (!commit(before + fresh, tombstones)) { editor = oldName; return -1 }
        touch(); onLocalChange?.invoke()
        EventLog.add(EventKind.VAULT, Severity.INFO, "Backup merged into vault", "${fresh.size} items added")
        return fresh.size
    }

    /**
     * [items]: how many were added, -1 when it failed. [lost]: files of the added items that were not, or not readable, in the backup.
     * [back]: files returned to items that were already here. [offered]: files such items had in the backup and have not here; they
     * come back only with putBack.
     */
    class Imported(val items: Int, val lost: Int = 0, val back: Int = 0, val offered: Int = 0)

    /** Restores or merges either kind of backup. The files are written, encrypted for this vault, before the items that name them. */
    fun importFrom(input: java.io.InputStream, password: CharArray, putBack: Boolean = false): Imported {
        val s = java.io.BufferedInputStream(input, 64 * 1024)
        s.mark(8); val start = ByteArray(4); val got = runCatching { java.io.DataInputStream(s).readFully(start) }.isSuccess; s.reset()
        if (!got || !VaultBackup.isOne(start)) {
            val out = java.io.ByteArrayOutputStream(); val buf = ByteArray(64 * 1024)
            while (true) { val n = s.read(buf); if (n < 0) break; if (out.size() + n > VaultBackup.MAX_VAULT) { lastError = "Not a ShieldLark vault backup"; return Imported(-1) }; out.write(buf, 0, n) }
            val blob = out.toByteArray()
            return synchronized(this) {
                // Its items may name files that only a backup with files brings: say so, never leave it to be found out later.
                val o = openBackup(blob, password) ?: return@synchronized Imported(-1)
                val have = if (file.exists()) _items.value.map { it.id }.toSet() else emptySet()
                val lost = o.doc.items.filter { it.id !in have }.flatMapTo(HashSet()) { VaultVersions.attachments(it) }.size
                val n = take(blob, o, if (file.exists()) null else ownKey(o, password)) { VaultVersions.withoutFiles(it) }
                Imported(n, if (n > 0) lost else 0)
            }
        }
        val data = java.io.DataInputStream(s)
        val blob = try { VaultBackup.vault(data) } catch (e: IllegalArgumentException) { lastError = e.message; return Imported(-1) } catch (_: java.io.IOException) { lastError = "This backup is damaged or incomplete"; return Imported(-1) }
        val o = openBackup(blob, password) ?: return Imported(-1)
        val own = if (file.exists()) null else ownKey(o, password)
        val target = own?.copyOf() ?: synchronized(this) { key?.copyOf() } ?: run { o.key.fill(0); lastError = "Unlock the vault before importing a backup"; return Imported(-1) }
        val plan = RestorePlan(_items.value, o.doc.items)
        val written = HashSet<String>(); val there = HashSet<String>(); val offered = HashSet<String>(); var mended = 0
        var full = false; var taken = false
        fun undo() { for (id in written) if (_items.value.none { id in VaultVersions.attachments(it) }) attachmentFile(id)?.delete() }
        fun opens(f: File) = try { VaultCrypto.openBlob(target, f.readBytes()).fill(0); true } catch (_: java.security.GeneralSecurityException) { false } catch (_: IllegalArgumentException) { false }
        try {
            VaultBackup.files(data, blob, o.key) { id, content ->
                if (unlocked.value) touch()
                if (full) return@files
                val to = attachmentFile(id) ?: return@files
                val use = plan.use(id)
                if (use == RestorePlan.Use.NONE) return@files
                if (use == RestorePlan.Use.ASK && !putBack) { offered += id; return@files }
                // A file that is here and opens is never written over.
                if (use == RestorePlan.Use.MEND && to.isFile && opens(to)) { there += id; return@files }
                if (writeAtomically(to, VaultCrypto.sealBlob(target, content), File(file.parentFile, "attachment-in.tmp"))) { written += id; there += id; if (use == RestorePlan.Use.MEND) mended++ } else full = true
            }
            if (full) { undo(); own?.fill(0); return Imported(-1) }   // no room: lastError says so, and nothing half done stays
            var back = mended
            val n = synchronized(this) {
                if (own == null && key?.contentEquals(target) != true) { lastError = "The vault was locked meanwhile. Unlock it and try again."; o.key.fill(0); return@synchronized -1 }
                val added = take(blob, o, own) { VaultVersions.withFiles(it, there) }
                taken = added >= 0
                if (added >= 0 && putBack) for ((item, files) in plan.offers) {
                    val new = files.filter { it in there }
                    if (new.isNotEmpty() && change(item) { it.copy(attachments = (it.attachments + new).distinct()) }) back += new.size
                }
                if (taken) undo()   // what no item names after all; here, because after a lock no item is known
                added
            }
            if (n < 0) { undo(); return Imported(-1) }
            return Imported(n, if (n == 0) 0 else (plan.added - there).size, back, offered.size)
        } catch (e: Exception) {
            if (!taken) undo()
            lastError = "This backup could not be read"; Log.w(TAG, "import failed: ${e.javaClass.simpleName}")
            return Imported(-1)
        } finally { target.fill(0); o.key.fill(0) }
    }

    /** Seals the current items and writes them atomically. Returns false (and records [lastError]) on IO failure. */
    private fun persist(): Boolean {
        val k = key ?: return false; val s = salt ?: return false
        val plain = json.encodeToString(VaultDoc(_items.value, createdAt, tombstones, _syncState.value, syncKeys, _syncStopped.value.name, editor)).toByteArray()
        return try {
            val ok = writeAtomically(file, VaultCrypto.seal(k, plain, s))
            ok
        } catch (e: Exception) {
            lastError = "Could not save vault: ${e.message}"; Log.e(TAG, "persist failed", e); false
        } finally { plain.fill(0) }
    }

    // ---- Sync between the person's own phones (see VaultSyncProtocol) -----------------------------------------------------------

    private const val SYNC_KEY_ALIAS = "vigil_vault_sync_key"
    private val ATTACHMENT_ID = Regex("[A-Za-z0-9._-]{1,200}")

    private fun sealKeys(keys: VaultSyncKeys): String {
        val packed = keys.pack()
        try { return VaultSyncCrypto.base64Url(KeystoreCrypto.seal(SYNC_KEY_ALIAS, packed)) } finally { packed.fill(0) }
    }
    private fun openKeys(sealed: String): VaultSyncKeys {
        val packed = KeystoreCrypto.open(SYNC_KEY_ALIAS, VaultSyncCrypto.base64UrlDecode(sealed))
        try { return VaultSyncKeys.unpack(packed) } finally { packed.fill(0) }
    }

    private fun commitSync(state: VaultSyncState?, sealed: String, stopped: VaultSyncStopped, records: List<VaultTombstone> = tombstones): Boolean {
        val oldState = _syncState.value; val oldKeys = syncKeys; val oldStopped = _syncStopped.value; val oldRecords = tombstones
        _syncState.value = state; syncKeys = sealed; _syncStopped.value = stopped; tombstones = records
        if (persist()) return true
        _syncState.value = oldState; syncKeys = oldKeys; _syncStopped.value = oldStopped; tombstones = oldRecords
        return false
    }

    /** The file of an attachment id, or null if the id (which may come from another phone) is not a plain file name. */
    private fun attachmentFile(id: String): File? = if (ATTACHMENT_ID.matches(id) && id != "." && id != "..") File(attDir, id) else null

    /** The vault as the sync code sees it. Every call takes the same lock as the edits above. */
    internal val syncPort: VaultSyncLocal = object : VaultSyncLocal {
        private fun open(): Boolean { enforceAutoLock(); return key != null }

        override fun ready() = synchronized(VaultStore) { open() && _syncState.value != null }

        override fun snapshot(): VaultSyncSnapshot? = synchronized(VaultStore) {
            if (!open()) return null
            val state = _syncState.value ?: return null
            val keys = try { openKeys(syncKeys) } catch (e: javax.crypto.AEADBadTagException) {
                // The Keystore key that sealed them is gone (secure storage was reset, or this file came from another phone).
                stop(VaultSyncStopped.KEYS_UNREADABLE); return null
            } catch (e: Exception) {
                Log.w(TAG, "sync keys not readable now: ${e.javaClass.simpleName}"); return null
            }
            VaultSyncSnapshot(keys, state, VaultMerge.State(_items.value.filter { !it.decoy }, tombstones))
        }

        override fun merge(remote: VaultMerge.State?, now: Long): VaultMerge.Result? = synchronized(VaultStore) {
            if (!open() || _syncState.value == null) return null
            val before = _items.value
            val result = VaultMerge.apply(VaultMerge.State(before.filter { !it.decoy }, tombstones), remote, now)
            if (result.changed) {
                val after = result.state.items + before.filter { it.decoy }
                if (!commit(after, result.state.tombstones)) return null
                // Only files an item used to mention: one that was just attached is on disk before its item mentions it.
                val still = after.flatMapTo(HashSet()) { VaultVersions.attachments(it) }
                for (id in before.flatMapTo(HashSet()) { VaultVersions.attachments(it) }) if (id !in still) attachmentFile(id)?.delete()
            }
            result
        }

        override fun update(change: (VaultSyncState) -> VaultSyncState): Boolean = synchronized(VaultStore) {
            if (!open()) return false
            commitSync(change(_syncState.value ?: return false), syncKeys, _syncStopped.value)
        }

        override fun start(keys: VaultSyncKeys, state: VaultSyncState): Boolean = synchronized(VaultStore) {
            if (!open()) return false
            val sealed = runCatching { sealKeys(keys) }.getOrElse { lastError = "This phone's secure storage is not available"; return false }
            // Deletions remembered from before are kept: a phone that joins now may still hold those items. They name exactly
            // the copies that were deleted, so they can never remove anything else.
            val oldName = editor; editor = newEditor()
            commitSync(state, sealed, VaultSyncStopped.NONE).also { if (!it) editor = oldName }
        }

        override fun stop(reason: VaultSyncStopped): Boolean = synchronized(VaultStore) {
            if (!open()) return false
            commitSync(null, "", reason)
        }

        override fun setPendingKeys(keys: VaultSyncKeys?): Boolean = synchronized(VaultStore) {
            if (!open()) return false
            val state = _syncState.value ?: return false
            val sealed = if (keys == null) "" else runCatching { sealKeys(keys) }.getOrElse { return false }
            commitSync(state.copy(pendingKeys = sealed), syncKeys, _syncStopped.value)
        }

        override fun promotePendingKeys(change: (VaultSyncState) -> VaultSyncState): VaultSyncKeys? = synchronized(VaultStore) {
            if (!open()) return null
            val state = _syncState.value ?: return null
            if (state.pendingKeys.isEmpty()) return null
            val keys = runCatching { openKeys(state.pendingKeys) }.getOrElse { return null }
            if (commitSync(change(state).copy(pendingKeys = ""), state.pendingKeys, _syncStopped.value)) keys else { keys.wipe(); null }
        }

        override fun attachmentSize(id: String): Long {
            val f = attachmentFile(id) ?: return -1
            return if (f.isFile) (f.length() - 28).coerceAtLeast(0) else -1   // 12-byte nonce and 16-byte tag, see VaultCrypto.sealBlob
        }

        override fun readAttachment(id: String): ByteArray? = synchronized(VaultStore) {
            if (!open()) return null
            val f = attachmentFile(id) ?: return null
            runCatching { VaultCrypto.openBlob(key!!, f.readBytes()) }.getOrNull()
        }

        override fun writeAttachment(id: String, plain: ByteArray): Boolean = synchronized(VaultStore) {
            if (!open()) return false
            val target = attachmentFile(id) ?: return false
            if (_items.value.none { id in VaultVersions.attachments(it) }) return false   // its item was deleted while the file was downloading
            val tmp = File(file.parentFile, "attachment.tmp")   // outside att/, so a half-written file is never taken for an attachment
            val ok = runCatching { tmp.writeBytes(VaultCrypto.sealBlob(key!!, plain)); tmp.renameTo(target) }.getOrDefault(false)
            if (!ok) tmp.delete()
            ok
        }
    }

    /** True when sync is on and this file could not be synced (too large, or no space left): the item screen can mark it. */
    fun attachmentNotSynced(id: String): Boolean = _syncState.value?.attachmentsSkipped?.any { it.attachmentId == id } == true

    private fun writeAtomically(target: File, data: ByteArray, tmp: File = File(target.parentFile, target.name + ".tmp")): Boolean {
        return try {
            target.parentFile?.mkdirs()
            FileOutputStream(tmp).use { out -> out.write(data); out.flush(); out.fd.sync() }
            if (!tmp.renameTo(target)) {
                // Some filesystems refuse to rename over an existing file.
                java.nio.file.Files.move(tmp.toPath(), target.toPath(), java.nio.file.StandardCopyOption.REPLACE_EXISTING, java.nio.file.StandardCopyOption.ATOMIC_MOVE)
            }
            true
        } catch (e: Exception) {
            tmp.delete()
            lastError = "Could not write ${target.name}: ${e.message}"; Log.e(TAG, "write failed", e); false
        }
    }
}
