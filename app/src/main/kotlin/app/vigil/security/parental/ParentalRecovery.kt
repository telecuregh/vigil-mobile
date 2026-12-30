package app.vigil.security.parental

import app.vigil.security.i18n.tr
import android.content.Context
import android.content.SharedPreferences
import android.os.SystemClock
import android.provider.Settings
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import androidx.core.content.ContextCompat
import androidx.core.content.edit
import androidx.fragment.app.FragmentActivity
import app.vigil.security.VigilApp
import app.vigil.security.core.KeystoreCrypto
import kotlinx.serialization.Serializable
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json

/** A phone paired with this one for PIN resets. The secret is sealed with a key that never leaves the phone's hardware. */
@Serializable
data class PairedPhone(val id: String, val name: String, val sealed: String)

/**
 * The ways back in when the parental PIN is forgotten. The phone's own screen lock is NOT one of them, because on a
 * child's phone the child knows it:
 *  1. a paired parent's phone answers a number shown on this phone (works offline, see [ParentPairing]);
 *  2. the one-time recovery code shown at setup;
 *  3. only for a phone set up before 1 and 2 existed: a visible 24-hour wait ([SlowReset]).
 * Each gives a [Grant], and the old PIN stays in force until a new one has been chosen with it.
 */
object ParentalRecovery {
    /** Proof that a reset is allowed. Lives in memory, works once and for ten minutes. */
    class Grant internal constructor(internal val how: String, internal val usesCode: Boolean, internal val sinceMs: Long)

    sealed class Check {
        class Ok(val grant: Grant) : Check()
        data class Wrong(val left: Int) : Check()
        data class Locked(val seconds: Int) : Check()
        /** Nothing to check against, or the number shown has expired. */
        object NotReady : Check()
    }

    private const val KEY_CODE = "recovery_code_hash"
    private const val KEY_WRONG = "recovery_wrong"
    private const val KEY_LOCK_AT = "recovery_lock_at"
    private const val KEY_LOCK_BOOT = "recovery_lock_boot"
    private const val KEY_PARENTS = "paired_parents"
    private const val KEY_WAIT_DONE = "slow_done"
    private const val KEY_WAIT_LAST = "slow_last"
    private const val KEY_WAIT_BOOT = "slow_boot"
    /** Children this phone can help. Kept apart from this phone's own PIN, so removing the PIN doesn't lose them. */
    private const val CHILD_FILE = "vigil_parent_phone"
    private const val KEY_CHILDREN = "children"
    private const val PAIR_ALIAS = "vigil_parental_pair_key"
    private const val GRANT_MS = 10 * 60_000L
    private const val REQUEST_MS = 15 * 60_000L
    private const val MAX_PAIRS = 6

    private val json = Json { ignoreUnknownKeys = true }
    private val ctx: Context get() = VigilApp.instance.applicationContext
    private val sp: SharedPreferences get() = ParentalPin.prefs
    private val childSp: SharedPreferences get() = ctx.getSharedPreferences(CHILD_FILE, Context.MODE_PRIVATE)

    fun phoneTime(): PhoneTime =
        PhoneTime(SystemClock.elapsedRealtime(), Settings.Global.getInt(ctx.contentResolver, Settings.Global.BOOT_COUNT, 0))

    /* ── Recovery code ── */

    val hasCode: Boolean get() = sp.contains(KEY_CODE)

    /** Stores the slow hash of a code the parent says is written down. Call off the main thread. */
    fun saveCode(code: String) {
        val hash = RecoveryCode.hash(code)
        sp.edit { putString(KEY_CODE, hash) }
        cancelSlow()
    }

    /** Call off the main thread: the hash is slow on purpose. */
    @Synchronized
    fun checkCode(typed: String): Check {
        val stored = sp.getString(KEY_CODE, null) ?: return Check.NotReady
        return attempt("recovery code", usesCode = true) { RecoveryCode.matches(typed, stored) }
    }

    /* ── A paired parent's phone (this is the child's phone) ── */

    val pairedParents: List<PairedPhone> get() = readPhones(sp, KEY_PARENTS)

    fun canPairMore(): Boolean = pairedParents.size < MAX_PAIRS

    /** Keeps the pairing only when the number shown by the parent's phone is right, so nobody thinks it worked when it didn't. */
    fun finishPairing(secret: ByteArray, name: String, typedNumber: String): Boolean {
        if (!canPairMore() || !ParentPairing.same(typedNumber, ParentPairing.confirmNumber(secret))) return false
        writePhones(sp, KEY_PARENTS, pairedParents + newPhone(secret, name.ifBlank { "Parent's phone" }))
        cancelSlow()
        return true
    }

    fun unpair(id: String) = writePhones(sp, KEY_PARENTS, pairedParents.filter { it.id != id })

    @Volatile private var request: Pair<String, Long>? = null

    /** The number the parent's phone turns into an answer. A new one every time; it works for 15 minutes. */
    @Synchronized
    fun newRequest(): String = ParentPairing.newRequest().also { request = it to SystemClock.elapsedRealtime() }

    @Synchronized
    fun checkAnswer(typed: String): Check {
        val (number, since) = request ?: return Check.NotReady
        if (SystemClock.elapsedRealtime() - since > REQUEST_MS) { request = null; return Check.NotReady }
        val secrets = pairedParents.mapNotNull { open(it) }
        if (secrets.isEmpty()) return Check.NotReady
        val r = attempt("parent's phone", usesCode = false) { secrets.any { ParentPairing.same(typed, ParentPairing.answer(it, number)) } }
        if (r is Check.Ok || r is Check.Locked) request = null
        return r
    }

    /* ── Slow reset, for phones set up before the two ways above existed ── */

    val slowOffered: Boolean get() = SlowReset.offered(ParentalPin.isSetup, hasCode, pairedParents.count { open(it) != null })

    private fun wait(): WaitState? =
        if (!sp.contains(KEY_WAIT_DONE)) null else WaitState(sp.getLong(KEY_WAIT_DONE, 0), sp.getLong(KEY_WAIT_LAST, 0), sp.getInt(KEY_WAIT_BOOT, 0))

    private fun saveWait(w: WaitState) = sp.edit { putLong(KEY_WAIT_DONE, w.doneMs); putLong(KEY_WAIT_LAST, w.lastMs); putInt(KEY_WAIT_BOOT, w.lastBoot) }

    @Synchronized
    fun startSlow() {
        if (!slowOffered || wait() != null) return
        saveWait(SlowReset.start(phoneTime()))
        ParentalWatch.record(ParentEvent.PIN_RESET_STARTED)
    }

    /** Milliseconds left, or null when no slow reset is running. Also called by the background check so the time counts. */
    @Synchronized
    fun slowLeftMs(): Long? {
        val w = wait() ?: return null
        if (!slowOffered) { cancelSlow(); return null }
        return SlowReset.leftMs(SlowReset.tick(w, phoneTime()).also { saveWait(it) })
    }

    @Synchronized
    fun cancelSlow() { if (sp.contains(KEY_WAIT_DONE)) sp.edit { remove(KEY_WAIT_DONE); remove(KEY_WAIT_LAST); remove(KEY_WAIT_BOOT) } }

    /** After the wait, once the screen lock was confirmed again. */
    fun finishSlow(): Grant? = if (slowLeftMs() == 0L) Grant("24-hour wait and screen lock", false, SystemClock.elapsedRealtime()) else null

    /* ── Using a grant ── */

    internal fun valid(g: Grant): Boolean = SystemClock.elapsedRealtime() - g.sinceMs <= GRANT_MS

    /** Called once the new PIN is in place: the recovery code is one-time, and a running slow reset is over. */
    internal fun used(g: Grant) {
        if (g.usesCode) sp.edit { remove(KEY_CODE) }
        request = null
        cancelSlow()
    }

    private fun attempt(how: String, usesCode: Boolean, test: () -> Boolean): Check {
        val s = AttemptState(sp.getInt(KEY_WRONG, 0), sp.getLong(KEY_LOCK_AT, -1), sp.getInt(KEY_LOCK_BOOT, -1))
        val now = phoneTime()
        val wait = AttemptRules.waitMs(s, now)
        if (wait > 0) return Check.Locked(((wait + 999) / 1000).toInt())
        if (test()) {
            sp.edit { remove(KEY_WRONG); remove(KEY_LOCK_AT); remove(KEY_LOCK_BOOT) }
            return Check.Ok(Grant(how, usesCode, SystemClock.elapsedRealtime()))
        }
        val next = AttemptRules.afterWrong(s, now)
        sp.edit { putInt(KEY_WRONG, next.wrong); putLong(KEY_LOCK_AT, next.lockedSinceMs); putInt(KEY_LOCK_BOOT, next.lockedBoot) }
        if (next.lockedSinceMs < 0) return Check.Wrong(AttemptRules.left(next))
        ParentalWatch.record(ParentEvent.PIN_LOCKOUT)
        return Check.Locked((AttemptRules.LOCK_MS / 1000).toInt())
    }

    /* ── This is the parent's phone ── */

    val children: List<PairedPhone> get() = readPhones(childSp, KEY_CHILDREN)

    fun addChild(secret: ByteArray, name: String): Boolean {
        if (children.size >= MAX_PAIRS) return false
        writePhones(childSp, KEY_CHILDREN, children + newPhone(secret, name.ifBlank { "Child's phone" }))
        return true
    }

    fun removeChild(id: String) = writePhones(childSp, KEY_CHILDREN, children.filter { it.id != id })

    /** Null when the number isn't 8 digits or the pairing can't be read any more. */
    fun answerFor(id: String, number: String): String? {
        if (number.count { it in '0'..'9' } != 8) return null
        return children.firstOrNull { it.id == id }?.let { open(it) }?.let { ParentPairing.answer(it, number) }
    }

    /** Asks for this phone's screen lock or fingerprint. */
    fun confirmScreenLock(activity: FragmentActivity, title: String, onOk: () -> Unit, onFail: (String) -> Unit) {
        val allowed = BiometricManager.Authenticators.BIOMETRIC_WEAK or BiometricManager.Authenticators.DEVICE_CREDENTIAL
        if (BiometricManager.from(activity).canAuthenticate(allowed) != BiometricManager.BIOMETRIC_SUCCESS) {
            onFail("Set a screen lock on this phone first."); return
        }
        val callback = object : BiometricPrompt.AuthenticationCallback() {
            override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) = onOk()
            override fun onAuthenticationError(errorCode: Int, errString: CharSequence) = onFail(errString.toString())
        }
        val info = BiometricPrompt.PromptInfo.Builder().setTitle(tr(title)).setAllowedAuthenticators(allowed).build()
        BiometricPrompt(activity, ContextCompat.getMainExecutor(activity), callback).authenticate(info)
    }

    /* ── Storage ── */

    private fun newPhone(secret: ByteArray, name: String) =
        PairedPhone(java.util.UUID.randomUUID().toString(), name.trim().take(40), android.util.Base64.encodeToString(KeystoreCrypto.seal(PAIR_ALIAS, secret), android.util.Base64.NO_WRAP))

    private fun open(p: PairedPhone): ByteArray? = runCatching { KeystoreCrypto.open(PAIR_ALIAS, android.util.Base64.decode(p.sealed, android.util.Base64.NO_WRAP)) }.getOrNull()

    private fun readPhones(from: SharedPreferences, key: String): List<PairedPhone> =
        from.getString(key, null)?.let { runCatching { json.decodeFromString<List<PairedPhone>>(it) }.getOrNull() } ?: emptyList()

    private fun writePhones(to: SharedPreferences, key: String, list: List<PairedPhone>) = to.edit { putString(key, json.encodeToString(list)) }
}
