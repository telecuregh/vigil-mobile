package app.vigil.security.ai.phone

/**
 * The one action waiting for the person to agree. A "yes" counts only for it, only as their very next words, and only for
 * 30 seconds. Any other input forgets it. Nothing from a message or a model is ever given to [input].
 */
class PendingConfirm(private val now: () -> Long) {
    sealed interface Reply {
        data class Go(val action: PhoneAction) : Reply
        data object Cancelled : Reply
        /** A yes that came too late. Nothing is done. */
        data object Expired : Reply
        /** Not an answer to a waiting action: the words are handled as usual. */
        data object Other : Reply
    }

    private var waiting: PhoneAction? = null
    private var since = 0L

    @Synchronized fun offer(action: PhoneAction) { waiting = action; since = now() }
    @Synchronized fun clear() { waiting = null }

    @Synchronized fun input(said: String): Reply {
        val action = waiting ?: return Reply.Other
        waiting = null
        val words = said.lowercase().split(Regex("[^\\p{L}]+")).filter { it.isNotEmpty() && it !in POLITE }.joinToString(" ")
        return when {
            words in NO -> Reply.Cancelled
            words !in YES || !ActionGate.yesAllowed(action.kind) -> Reply.Other
            now() - since !in 0..LIMIT_MS -> Reply.Expired
            else -> Reply.Go(action)
        }
    }

    /** The button: true once, for the waiting action, in time. */
    @Synchronized fun take(action: PhoneAction): Boolean {
        val good = waiting === action && now() - since in 0..LIMIT_MS
        if (waiting === action) waiting = null
        return good
    }

    companion object {
        const val LIMIT_MS = 30_000L
        private val POLITE = setOf("vigil", "please", "por", "favor", "thanks", "gracias")
        private val YES = setOf("yes", "yes send", "yes send it", "yes call", "yes do it", "send it", "do it", "confirm", "go ahead", "yes go ahead",
            "sí", "si", "sí envíalo", "envíalo", "sí llama", "hazlo", "confirmar", "adelante")
        private val NO = setOf("no", "cancel", "no cancel", "don t", "don t send it", "never mind", "nevermind", "cancelar", "no lo envíes")
    }
}
