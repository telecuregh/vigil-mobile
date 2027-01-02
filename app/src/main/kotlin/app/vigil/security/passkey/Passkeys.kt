package app.vigil.security.passkey

import android.content.Context
import android.os.SystemClock
import app.vigil.security.behavioral.TrustManager
import app.vigil.security.core.CrashReporter
import app.vigil.security.core.EventKind
import app.vigil.security.core.EventLog
import app.vigil.security.core.Severity
import app.vigil.security.license.Licensing
import app.vigil.security.vault.ItemType
import app.vigil.security.vault.VaultItem
import app.vigil.security.vault.VaultStore
import java.io.File

/**
 * Passkeys as vault items. A passkey is an ordinary [VaultItem] of type [ItemType.PASSKEY] whose fields are named by
 * [PasskeyFields]; there is no second store. That is what keeps the private key encrypted with the master password,
 * inside the encrypted backup, and in sync between the person's devices without any passkey-specific code.
 *
 * Everything here needs the vault unlocked, except the questions that are safe to answer while it is locked.
 */
object Passkeys {
    /**
     * Whether the vault is backed up or synced right now, which is what the "backup state" bit tells a site. The app
     * points this at the sync feature. Until it does, Vigil reports "not backed up": the specification says the bit
     * should not be set when the provider cannot be sure, and a site may let someone drop their password on the
     * strength of it.
     */
    @Volatile var backedUp: () -> Boolean = { false }

    /** A vault item that is a passkey. [passkey] is null when this version of Vigil cannot use it. */
    class Saved(val item: VaultItem, val passkey: Passkey?)

    private const val PREFS = "vigil_passkeys"
    private const val KEY_COUNT = "count"
    private const val KEY_STAMP = "stamp"
    private const val ALLOWLIST_ASSET = "passkey/privileged_browsers.json"
    @Volatile private var allowlist: String? = null

    /** Passkeys are part of the vault and follow its plan. */
    fun allowed(): Boolean = Licensing.has(Licensing.Feature.VAULT)

    /** The name of the trusted person using the phone right now if their profile keeps them out of the vault, else null. */
    fun blockedFor(): String? = TrustManager.restrictions.value?.takeIf { !it.canAccessVault }?.name

    /**
     * Makes sure the vault knows where its files are. The main screen does this when it opens, but the system can
     * start Vigil just to ask for passkeys, with no screen. Calling it again changes nothing.
     */
    fun ready(ctx: Context) = VaultStore.init(ctx.applicationContext)

    fun vaultExists(): Boolean = VaultStore.exists()
    fun vaultUnlocked(): Boolean = VaultStore.unlocked.value

    /** Every passkey item in the unlocked vault (empty while locked). Decoy items are never passkeys. */
    fun saved(): List<Saved> {
        // Asking for the lock state also enforces an auto-lock that is due, which reading the items alone does not.
        if (!vaultUnlocked()) return emptyList()
        return VaultStore.items.value.filter { it.type == ItemType.PASSKEY && !it.decoy }.map { Saved(it, PasskeyFields.parse(it.fields)) }
    }

    /** Only the passkeys this version can sign with. */
    fun usable(): List<Saved> = saved().filter { it.passkey != null }

    fun find(itemId: String): Saved? = saved().firstOrNull { it.item.id == itemId }

    /**
     * Saves a new passkey as an item of its own. If it names older ones for the same account ([Passkey.replaces]), those
     * stay usable until the site is known to accept the new one (see [recordUse]). Returns false, with nothing changed, when the
     * vault could not be written.
     */
    fun store(ctx: Context, passkey: Passkey): Boolean {
        if (!VaultStore.upsert(VaultItem(type = ItemType.PASSKEY, title = passkey.title, fields = PasskeyFields.toFields(passkey)))) return false
        rememberCount(ctx)
        EventLog.add(EventKind.VAULT, Severity.INFO, "Passkey created",
            "ShieldLark saved a passkey for " + siteLabel(passkey.title, passkey.rpId) + " in your vault." +
                (if (passkey.replaces.isEmpty()) "" else " Your earlier passkey there stays until the new one has worked."),
            source = passkey.rpId)
        return true
    }

    /**
     * Writes the new last-used time and counter after a sign-in. [accepted] (see [PasskeyMatch.accepted]) says the site
     * is known to accept this passkey: the older ones it replaces are then removed.
     */
    fun recordUse(ctx: Context, item: VaultItem, signCount: Long, now: Long, accepted: Boolean): Boolean {
        val old = if (accepted) PasskeyFields.replaces(item.fields) else emptyList()
        val ok = VaultStore.change(item.id) { live ->
            val fields = PasskeyFields.afterUse(live.fields, signCount, now)
            live.copy(fields = if (accepted) fields - PasskeyFields.REPLACES else fields)
        }
        if (ok) {
            for (id in old) find(id)?.takeIf { it.item.fields[PasskeyFields.RP_ID] == item.fields[PasskeyFields.RP_ID] }?.let { delete(ctx, it) }
            rememberCount(ctx)
        }
        return ok
    }

    fun delete(ctx: Context, saved: Saved): Boolean {
        if (!VaultStore.delete(saved.item.id)) return false
        rememberCount(ctx)
        val rpId = saved.item.fields[PasskeyFields.RP_ID].orEmpty()
        EventLog.add(EventKind.VAULT, Severity.INFO, "Passkey deleted",
            "The passkey for " + siteLabel(saved.item.title, rpId) + " was removed from your vault. It can no longer be used to sign in there.",
            source = rpId)
        return true
    }

    private fun siteLabel(title: String, rpId: String): String = if (title.isBlank() || title == rpId) rpId else "$title ($rpId)"

    /**
     * Notes how many passkeys the vault holds, together with a stamp of the vault file, so that [knownEmpty] can be
     * answered while the vault is locked. Only the number is kept outside the vault, never which sites.
     */
    fun rememberCount(ctx: Context) {
        if (!vaultUnlocked()) return
        val stamp = vaultStamp(ctx) ?: return
        ctx.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit().putInt(KEY_COUNT, saved().size).putString(KEY_STAMP, stamp).apply()
    }

    /**
     * True only when Vigil is certain the locked vault holds no passkey: the last count was zero and the vault file
     * has not changed since. Then there is no point asking the person to unlock. Any doubt (a restore, a sync, an
     * edit, a vault file that moved) answers false, and the unlock option is offered as usual.
     */
    fun knownEmpty(ctx: Context): Boolean {
        val prefs = ctx.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
        if (prefs.getInt(KEY_COUNT, -1) != 0) return false
        val stamp = vaultStamp(ctx) ?: return false
        return prefs.getString(KEY_STAMP, null) == stamp
    }

    private fun vaultStamp(ctx: Context): String? {
        val file = File(ctx.filesDir, "vault/vault.vglt")
        if (!file.isFile) return null
        return file.lastModified().toString() + ":" + file.length()
    }

    /** The browser allow-list that ships with the app (see assets/passkey/NOTICE.txt), or null if it cannot be read. */
    fun privilegedAllowlist(ctx: Context): String? {
        allowlist?.let { return it }
        val text = try { ctx.assets.open(ALLOWLIST_ASSET).use { it.readBytes().toString(Charsets.UTF_8) } } catch (e: Exception) { report("allowlist", e); return null }
        allowlist = text
        return text
    }

    /**
     * Records an unexpected failure without its message: messages from parsers can quote the request, which names
     * the person's account, and nothing about a passkey belongs in a crash report.
     */
    fun report(where: String, t: Throwable) {
        val bare = RuntimeException(t.javaClass.name)
        bare.stackTrace = t.stackTrace
        CrashReporter.recordCaught("Passkeys.$where", bare)
    }
}

/**
 * A sign-in often takes two steps in a row: unlock Vigil from Android's sign-in sheet, then pick the passkey. The
 * person has just proved who they are in the first step, so the second does not ask again. The proof is good for one
 * use, for a short moment, and only when it was given inside this sign-in flow (unlocking the vault in the app does
 * not count).
 */
internal object PasskeySession {
    private const val GRACE_MS = 30_000L
    @Volatile private var verifiedAt = 0L

    fun markVerified() { verifiedAt = SystemClock.elapsedRealtime() }

    fun consumeRecentVerification(): Boolean {
        val at = verifiedAt
        verifiedAt = 0L
        return at != 0L && SystemClock.elapsedRealtime() - at in 0..GRACE_MS && Passkeys.vaultUnlocked()
    }
}
