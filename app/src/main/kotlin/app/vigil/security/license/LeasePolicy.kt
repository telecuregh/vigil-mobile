package app.vigil.security.license

/** Local offline access window. Not a cryptographically signed server lease. */
object LeasePolicy {
    const val WINDOW_MS = 30L * 24 * 60 * 60 * 1000
    fun valid(id: String, storedId: String?, wall: Long, elapsed: Long, boot: Int,
              nowWall: Long, nowElapsed: Long, nowBoot: Int): Boolean {
        if (id.isBlank() || id != storedId || wall <= 0 || elapsed < 0 || nowWall < wall || nowElapsed < 0) return false
        if (nowWall - wall >= WINDOW_MS) return false
        // Fail closed if reboot identity cannot be established; require online validation.
        if (boot < 0 || nowBoot < 0 || nowBoot < boot) return false
        if (boot == nowBoot && (nowElapsed < elapsed || nowElapsed - elapsed >= WINDOW_MS)) return false
        return true
    }
}
