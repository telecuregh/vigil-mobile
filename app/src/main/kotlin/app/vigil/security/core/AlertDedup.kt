package app.vigil.security.core

// Keep no plaintext in the cache. A shared greeting or template must not hide a different link or account.
private fun messageKey(text: String): String {
    val normalized = text.trim().replace(Regex("\\s+"), " ")
    return java.util.Base64.getEncoder().encodeToString(
        java.security.MessageDigest.getInstance("SHA-256").digest(normalized.toByteArray()))
}

/** One message = at most one alert, even when several checks (SMS, receipt, email) look at the same text. */
object AlertDedup {
    private val recent = object : LinkedHashMap<String, Long>(64, 0.75f, true) {
        override fun removeEldestEntry(e: MutableMap.MutableEntry<String, Long>?) = size > 300
    }


    /** True the first time this text is alerted on (within 30 minutes); false for repeats. */
    fun first(text: String): Boolean = synchronized(recent) {
        val k = messageKey(text); val now = System.currentTimeMillis()
        val last = recent[k]
        if (last != null && now - last < 30 * 60_000L) false else { recent[k] = now; true }
    }
}

/**
 * A text arrives twice: as an SMS broadcast and as the texting app's notification. The SMS check marks it here, and the
 * notification check skips it, so each text is screened (and counted) once. RCS chats have no SMS broadcast and are
 * screened from the notification.
 */
object ScreenDedup {
    private val recent = object : LinkedHashMap<String, Long>(64, 0.75f, true) {
        override fun removeEldestEntry(e: MutableMap.MutableEntry<String, Long>?) = size > 300
    }

    fun mark(text: String) { synchronized(recent) { recent[messageKey(text)] = System.currentTimeMillis() } }
    fun seenRecently(text: String, withinMs: Long = 120_000L): Boolean = synchronized(recent) {
        val t = recent[messageKey(text)]; t != null && System.currentTimeMillis() - t < withinMs
    }
}
