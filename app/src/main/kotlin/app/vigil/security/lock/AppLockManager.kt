package app.vigil.security.lock

import app.vigil.security.core.Prefs

/**
 * Per-app biometric lock (task #1). In-memory only, deliberately not persisted: every process
 * restart (including after the system kills Vigil in the background) re-locks everything, which
 * is the safe default for a security app — an attacker who force-stops Vigil gains nothing.
 */
object AppLockManager {
    private val unlockedUntil = java.util.concurrent.ConcurrentHashMap<String, Long>()

    fun isLocked(pkg: String) = pkg in Prefs.lockedApps

    fun needsAuth(pkg: String): Boolean {
        if (!isLocked(pkg)) return false
        val until = unlockedUntil[pkg] ?: return true
        return android.os.SystemClock.elapsedRealtime() >= until
    }

    /** Called after a successful biometric prompt. timeoutSec=0 means "require auth every time the app is foregrounded again". */
    fun markUnlocked(pkg: String) {
        val timeoutSec = Prefs.appLockTimeoutSec
        // "Every time" means: stay unlocked while you're in the app, lock again once you leave it (see onForeground).
        unlockedUntil[pkg] = if (timeoutSec <= 0) Long.MAX_VALUE else android.os.SystemClock.elapsedRealtime() + timeoutSec * 1000L
    }

    /** A different app came to the front: with "lock every time", every other unlocked app locks again. */
    fun onForeground(pkg: String, ownPkg: String) {
        if (Prefs.appLockTimeoutSec > 0 || pkg == ownPkg || pkg == "com.android.systemui" || "inputmethod" in pkg || "keyboard" in pkg) return
        unlockedUntil.keys.filter { it != pkg }.forEach { unlockedUntil.remove(it) }
    }

    /** Settings screen toggling an app on/off the locked list re-locks it immediately. */
    fun forgetSession(pkg: String) { unlockedUntil.remove(pkg) }
    fun forgetAllSessions() { unlockedUntil.clear() }
}
