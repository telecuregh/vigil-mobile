package app.vigil.security.overlay

/** A window as Android describes it to an accessibility service. [front]: active or focused. [typing]: it has the focus, so the keyboard. [pkg] is asked for only when it is needed: each answer is a call to another app. */
class SeenWindow(val kind: Kind, val layer: Int, val front: Boolean, val typing: Boolean, val pip: Boolean, val left: Int, val top: Int, val right: Int, val bottom: Int, owner: () -> String?) {
    /** OVER: "display over other apps" windows and Android's own panels. OTHER: keyboards, dividers, accessibility layers. */
    enum class Kind { APP, OVER, OTHER }
    val pkg: String? by lazy(LazyThreadSafetyMode.NONE, owner)
    val area get() = (right - left).coerceAtLeast(0).toLong() * (bottom - top).coerceAtLeast(0)
    /** How much of [under] this one covers, 0 to 1. */
    fun covers(under: SeenWindow): Float {
        val w = minOf(right, under.right) - maxOf(left, under.left); val h = minOf(bottom, under.bottom) - maxOf(top, under.top)
        return if (w <= 0 || h <= 0 || under.area == 0L) 0f else w.toLong() * h / under.area.toFloat()
    }
}

/** Which app the person is in, and which window over it is an attack. Pure. */
object OverlayRules {
    /**
     * The app the person is looking at. Normally the app window with focus. A fake login box that takes the keyboard also takes the focus,
     * and then no app window has it: the app is the one under that box. In split screen that is a sensitive one if the box covers it.
     * Null when it cannot be told, for example while the notification shade is down. [stranger]: a window that may be an attack at all.
     */
    fun target(all: List<SeenWindow>, sensitive: Set<String>, stranger: (String) -> Boolean): SeenWindow? {
        val apps = all.filter { it.kind == SeenWindow.Kind.APP && !it.pip }
        apps.firstOrNull { it.front }?.let { return it }
        val box = all.filter { it.kind == SeenWindow.Kind.OVER && it.typing }.maxByOrNull { it.layer } ?: return null
        if (box.pkg?.let(stranger) != true) return null
        val under = apps.filter { a -> a.layer < box.layer && box.covers(a) >= SOME && apps.none { it.layer > a.layer && it.covers(a) >= MOST } }.sortedByDescending { it.layer }
        return under.firstOrNull { it.pkg in sensitive } ?: under.firstOrNull()
    }

    class Suspect(val pkg: String, val cover: Float, val typing: Boolean)

    /**
     * The windows of other apps over [target] that are an attack. One that takes the keyboard is the strongest sign: a bubble or a
     * blue-light filter has no need for it, so it counts at any time. Others count when they come as the app opens or cover most of it.
     */
    fun suspects(all: List<SeenWindow>, target: SeenWindow, sinceOpened: Long, stranger: (String) -> Boolean): List<Suspect> = all.mapNotNull { w ->
        if (w.kind != SeenWindow.Kind.OVER || w.pip || w.layer <= target.layer) return@mapNotNull null
        val cover = w.covers(target)
        val needed = if (w.typing || sinceOpened <= 5_000L) SOME else MOST
        if (cover < needed) return@mapNotNull null
        val p = w.pkg ?: return@mapNotNull null
        if (p == target.pkg || !stranger(p)) null else Suspect(p, cover, w.typing)
    }.sortedByDescending { it.typing }.distinctBy { it.pkg }

    private const val SOME = 0.30f
    private const val MOST = 0.70f
}
