package app.vigil.security.watch

/** Empty identifies the legacy protocol. Invalid IDs must never fall back to it. */
internal object WatchRequests {
    const val KEEP = 24 * 60 * 60_000L
    fun parse(data: ByteArray): String? {
        if (data.isEmpty()) return ""
        if (data.size != 36) return null
        val id = data.decodeToString()
        return id.takeIf { runCatching { java.util.UUID.fromString(id).toString() }.getOrNull() == it }
    }

    fun key(node: String, request: String): String = "$node/$request"

    fun expired(at: Long, now: Long) = now - at > KEEP
}
