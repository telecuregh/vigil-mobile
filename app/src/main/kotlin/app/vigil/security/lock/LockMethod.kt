package app.vigil.security.lock

/** How App Lock checks that it is you. */
enum class LockMethod { STRONG_BIOMETRIC, SCREEN_LOCK, NONE }

object LockMethodPolicy {
    /**
     * A strong fingerprint or face when there is one, else the phone's own PIN, pattern or password. Weak face unlock is
     * never chosen by itself. NONE means the phone has no screen lock at all, so nobody can be checked.
     */
    fun choose(strongBiometricReady: Boolean, phoneHasScreenLock: Boolean): LockMethod = when {
        strongBiometricReady -> LockMethod.STRONG_BIOMETRIC
        phoneHasScreenLock -> LockMethod.SCREEN_LOCK
        else -> LockMethod.NONE
    }

    /**
     * After too many failed tries Android switches the sensor off, for good until the screen lock is entered. Offering the
     * screen lock then is not a weaker door: whoever knows it could add their own fingerprint anyway.
     */
    fun afterError(errorCode: Int, phoneHasScreenLock: Boolean): LockMethod? =
        if (phoneHasScreenLock && errorCode in SENSOR_UNUSABLE) LockMethod.SCREEN_LOCK else null

    /** BiometricPrompt: ERROR_HW_UNAVAILABLE, ERROR_LOCKOUT, ERROR_LOCKOUT_PERMANENT, ERROR_NO_BIOMETRICS, ERROR_HW_NOT_PRESENT. */
    private val SENSOR_UNUSABLE = setOf(1, 7, 9, 11, 12)

    /** Android 10 cannot ask for the screen lock alone; there the prompt also takes any fingerprint or face the phone itself unlocks with. */
    fun screenLockAlonePossible(sdk: Int): Boolean = sdk >= 30
}
