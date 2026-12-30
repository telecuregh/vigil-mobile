package app.vigil.security.parental

import android.content.Context
import android.content.SharedPreferences
import androidx.biometric.BiometricManager
import androidx.core.content.edit
import app.vigil.security.core.EventKind
import app.vigil.security.core.EventLog
import app.vigil.security.core.KeystoreCrypto
import app.vigil.security.VigilApp
import app.vigil.security.core.Severity
import java.security.MessageDigest

/**
 * Separate 6-digit parental PIN system, independent from the device lock.
 * Required for: changing parental settings, extending time limits, uninstalling Vigil.
 * Includes biometric option, tamper detection, and brute-force protection.
 */
object ParentalPin {

    private const val PREFS_NAME = "vigil_parental_pin"
    private const val KEY_PIN_HASH = "pin_hash"
    private const val KEY_PIN_SALT = "pin_salt"
    private const val KEY_BIOMETRIC = "biometric_enabled"
    private const val KEY_RECOVERY_EMAIL = "recovery_email"
    private const val KEY_FAILED_ATTEMPTS = "failed_attempts"
    private const val KEY_LOCKED_AT = "locked_since_boot"
    private const val KEY_LOCKED_BOOT = "locked_boot"
    private const val KEY_SETUP_COMPLETE = "setup_complete"

    private const val KS_ALIAS = "vigil_parental_pin_key"

    private var appCtx: Context? = null
    private val ctx: Context get() = appCtx ?: VigilApp.instance.applicationContext.also { appCtx = it }

    fun init(context: Context) {
        appCtx = context.applicationContext
        ParentalWatch.start(context)
    }

    /** Shared with [ParentalRecovery], so removing the PIN also removes its recovery code and paired phones. */
    internal val prefs: SharedPreferences get() = ctx.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)

    /** Whether parental PIN has been set up */
    val isSetup: Boolean
        get() = ctx.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .getBoolean(KEY_SETUP_COMPLETE, false)

    /** Set up a new parental PIN */
    fun setup(pin: String, recoveryEmail: String = ""): Boolean {
        if (pin.length != 6 || !pin.all { it.isDigit() }) return false

        val salt = KeystoreCrypto.seal(KS_ALIAS, ByteArray(16).also { java.security.SecureRandom().nextBytes(it) })
        val hash = hashPin(pin, salt)

        ctx.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE).edit {
            putString(KEY_PIN_HASH, hash.toHex())
            putString(KEY_PIN_SALT, salt.toHex())
            putString(KEY_RECOVERY_EMAIL, recoveryEmail)
            putInt(KEY_FAILED_ATTEMPTS, 0)
            remove(KEY_LOCKED_AT); remove(KEY_LOCKED_BOOT)
            putBoolean(KEY_SETUP_COMPLETE, true)
        }
        EventLog.add(EventKind.PARENTAL, Severity.INFO, "Parental PIN configured",
            if (recoveryEmail.isNotEmpty()) "recovery email set" else "no recovery email")
        ParentalWatch.checkSoon()
        return true
    }

    /** Verify the parental PIN */
    fun verify(pin: String): PinResult {
        if (!isSetup) return PinResult.NOT_SETUP

        val sp = ctx.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)

        // A lock counts running time, not the date: setting the phone's clock forward must not end it.
        val tries = AttemptState(sp.getInt(KEY_FAILED_ATTEMPTS, 0), sp.getLong(KEY_LOCKED_AT, -1), sp.getInt(KEY_LOCKED_BOOT, -1))
        val now = ParentalRecovery.phoneTime()
        val waitMs = AttemptRules.waitMs(tries, now)
        if (waitMs > 0) return PinResult.LOCKED_OUT(((waitMs + 999) / 1000).toInt())

        val storedHash = sp.getString(KEY_PIN_HASH, null) ?: return PinResult.NOT_SETUP
        val storedSalt = sp.getString(KEY_PIN_SALT, null) ?: return PinResult.NOT_SETUP

        val hash = hashPin(pin, storedSalt.fromHex())

        return if (MessageDigest.isEqual(hash.toHex().toByteArray(), storedHash.toByteArray())) {
            // Correct: reset attempts. Knowing the PIN also cancels a slow reset somebody else started.
            sp.edit { putInt(KEY_FAILED_ATTEMPTS, 0); remove(KEY_LOCKED_AT); remove(KEY_LOCKED_BOOT) }
            ParentalRecovery.cancelSlow()
            PinResult.SUCCESS
        } else {
            val next = AttemptRules.afterWrong(tries, now)
            sp.edit { putInt(KEY_FAILED_ATTEMPTS, next.wrong); putLong(KEY_LOCKED_AT, next.lockedSinceMs); putInt(KEY_LOCKED_BOOT, next.lockedBoot) }
            if (next.lockedSinceMs >= 0) {
                ParentalWatch.record(ParentEvent.PIN_LOCKOUT)
                PinResult.LOCKED_OUT((AttemptRules.LOCK_MS / 1000).toInt())
            } else PinResult.WRONG(AttemptRules.left(next))
        }
    }

    /** Change the PIN (requires old PIN verification first) */
    fun changePin(oldPin: String, newPin: String): Boolean {
        if (verify(oldPin) != PinResult.SUCCESS) return false
        return setup(newPin, getRecoveryEmail())
    }

    /**
     * Forgot PIN: replaces it with [newPin] after [ParentalRecovery] checked a parent's phone or a recovery code. The old
     * PIN stays in force until this moment, so there is never a time when the controls are open to anyone.
     */
    fun resetWith(grant: ParentalRecovery.Grant, newPin: String): Boolean {
        if (!ParentalRecovery.valid(grant) || !setup(newPin, getRecoveryEmail())) return false
        ParentalRecovery.used(grant)
        ParentalWatch.record(ParentEvent.PIN_RESET)
        return true
    }

    fun getRecoveryEmail(): String =
        ctx.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .getString(KEY_RECOVERY_EMAIL, "") ?: ""


    /** Biometric authentication as alternative to PIN */
    var biometricEnabled: Boolean
        get() = ctx.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .getBoolean(KEY_BIOMETRIC, false)
        set(value) = ctx.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .edit { putBoolean(KEY_BIOMETRIC, value) }

    fun canUseBiometric(): Boolean {
        val bm = BiometricManager.from(ctx)
        return bm.canAuthenticate(BiometricManager.Authenticators.BIOMETRIC_STRONG) ==
                BiometricManager.BIOMETRIC_SUCCESS
    }


    /** Remove the parental PIN entirely (requires current PIN) */
    fun remove(currentPin: String): Boolean {
        if (verify(currentPin) != PinResult.SUCCESS) return false
        ctx.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE).edit { clear() }
        KeystoreCrypto.delete(KS_ALIAS)
        ParentalWatch.record(ParentEvent.PIN_REMOVED)
        return true
    }

    /* ── Tamper detection ── */

    /**
     * Android is showing "Deactivate this device admin app?". Looking at it is not turning it off, so the watch checks a
     * little later what really happened; the 15-minute check catches a slower answer.
     */
    fun onAdminDeactivateAttempt() {
        if (!isSetup) return
        if (ParentalWatch.guardSettings && SettingsGuard.openMsLeft() == 0L) ParentalWatch.record(ParentEvent.SETTINGS_OPENED)
        ParentalWatch.checkSoon(20_000)
    }

    /** The accessibility service was unbound. The watch confirms it is really switched off before telling anyone. */
    fun onAccessibilityDisabled() = ParentalWatch.checkSoon(3_000)

    /* ── Crypto helpers ── */

    private fun hashPin(pin: String, salt: ByteArray): ByteArray {
        // PBKDF2-like: SHA-256 with 10000 iterations
        val md = MessageDigest.getInstance("SHA-256")
        var hash = md.digest(salt + pin.toByteArray())
        for (i in 0 until 10_000) {
            md.update(hash); md.update(salt)
            hash = md.digest() // identical output to digest(hash + salt), without re-creating the digest 10k times
        }
        return hash
    }

    private fun ByteArray.toHex(): String = joinToString("") { "%02x".format(it) }
    private fun String.fromHex(): ByteArray = chunked(2).map { it.toInt(16).toByte() }.toByteArray()

    /* ── Result types ── */

    sealed class PinResult {
        object SUCCESS : PinResult()
        object NOT_SETUP : PinResult()
        data class WRONG(val attemptsRemaining: Int) : PinResult()
        data class LOCKED_OUT(val secondsRemaining: Int) : PinResult()
    }

}
