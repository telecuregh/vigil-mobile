package app.vigil.security.callerid

/** Holds the one card on screen. A removal that was asked for an earlier card never takes down a later one. Use on one thread. */
internal class CardSlot<V : Any>(private val remove: (V) -> Unit) {
    var now: V? = null
        private set

    /** The old card goes first, at once, and only then the new one comes. */
    fun show(card: V, add: (V) -> Unit) { clear(); add(card); now = card }

    /** [only]: do nothing unless this is still the card on screen. True when a card went. */
    fun clear(only: V? = null): Boolean {
        val v = now ?: return false
        if (only != null && only !== v) return false
        now = null
        remove(v)
        return true
    }
}

/**
 * When the call is over for the card. Android tells the present state as soon as one listens, and while a call is still being
 * screened it does not ring yet. So "not ringing" counts only after it rang.
 */
internal class RingEnd {
    private var rang = false
    fun over(ringing: Boolean): Boolean { if (ringing) rang = true; return rang && !ringing }
}
