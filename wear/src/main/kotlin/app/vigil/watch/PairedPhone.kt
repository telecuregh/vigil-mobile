package app.vigil.watch

/** State, permission checks and actions refer to the same Wear Data Layer node. */
internal object PairedPhone {
    fun target(owner: String?, reachable: Set<String>): String? =
        if (!owner.isNullOrBlank()) owner.takeIf { it in reachable }
        else reachable.singleOrNull()?.takeIf { it.isNotBlank() }

    fun accepts(owner: String?, source: String): Boolean =
        source.isNotBlank() && (owner.isNullOrBlank() || owner == source)

    fun newer(owner: String?, source: String, previous: Long, incoming: Long, now: Long): Boolean {
        if (!accepts(owner, source) || incoming <= 0 || incoming > now + 60_000L) return false
        // Permit recovery from a phone clock corrected backwards.
        return previous > now + 60_000 || incoming > previous
    }

    /** A warning cannot be acted on after its notification would already have expired. */
    fun callCurrent(owner: String?, source: String, timestamp: Long, now: Long): Boolean =
        accepts(owner, source) && timestamp > 0 && now - timestamp in -5_000L..90_000L
}

/** The watch may stop waiting on screen before the phone finishes its SMS retries. */
internal data class PendingSos(
    val request: String,
    val node: String,
    val startedAt: Long,
    val waiting: Boolean = false,
) {
    enum class Result { IGNORE, PENDING, FINAL }

    fun receive(source: String, reply: Reply, now: Long): Result {
        if (startedAt <= 0 || now - startedAt !in 0L..REPLY_WINDOW) return Result.IGNORE
        if (!reply.matches(request, source, node) || reply.ok != (reply.state == "sent")) return Result.IGNORE
        return when {
            reply.state != "waiting" -> Result.FINAL
            waiting -> Result.IGNORE
            else -> Result.PENDING
        }
    }

    companion object {
        // Leave room for the two-hour retry window on the phone and a delayed carrier callback.
        const val REPLY_WINDOW = 4 * 60 * 60_000L
        const val CONFIRMATION_TIMEOUT = 35_000L

        fun message(waiting: Boolean, reply: Reply?): String = when {
            reply != null && reply.state != "waiting" -> reply.text.ifBlank { reply.sosTitle }
            !waiting -> "SOS unconfirmed. Check your phone."
            else -> reply?.text?.takeIf { it.isNotBlank() } ?: "Waiting for your phone to confirm SOS."
        }
    }
}
