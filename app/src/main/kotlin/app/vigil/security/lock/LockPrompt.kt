package app.vigil.security.lock

/**
 * When the lock screen is shown again. One opening of an app gives several window events in a row, and only the first may bring up
 * the lock. But an app that was left and opened again within that moment is a new opening. Times are from the clock that only runs forward.
 */
class LockPrompt {
    private var asked = ""
    private var at = 0L

    /** Another app is in front, so what comes next is a new opening. The fingerprint window, the keyboard and Vigil's own lock are not "another app". */
    fun front(pkg: String, ownPkg: String) {
        if (pkg != asked && pkg != ownPkg && pkg != "com.android.systemui" && listOf("inputmethod", "keyboard", "biometric").none { it in pkg }) asked = ""
    }

    /** 0: show the lock now. Otherwise look again after so many milliseconds, whether this app is still in front without it. */
    fun wait(pkg: String, now: Long): Long {
        val left = if (pkg == asked) at + SAME_MS - now else 0L
        if (left > 0) return left
        asked = pkg; at = now
        return 0
    }

    companion object { const val SAME_MS = 1000L }
}
