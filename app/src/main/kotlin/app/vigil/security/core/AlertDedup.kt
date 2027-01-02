package app.vigil.security.core

// Keep no plaintext in the cache. A shared greeting or template must not hide a different link or account.
private fun messageKey(text: String): String {
    val normalized = text.trim().replace(Regex("\\s+"), " ")
    return java.util.Base64.getEncoder().encodeToString(
        java.security.MessageDigest.getInstance("SHA-256").digest(normalized.toByteArray()))
}

/** One message = at most one alert, even when several checks (SMS, receipt, email) look at the same text. */
object AlertDedup {
    internal fun firstMessage(channel: String, sender: String, text: String, scope: String = "") =
        first("message\u0000$channel\u0000$scope\u0000$sender\u0000$text")

    internal fun mailbox(account: String, delivery: String): String =
        account.trim().lowercase() + "\u0000" + delivery

    internal fun conversation(pkg: String, thread: String, ids: List<String>, group: Boolean) =
        listOf(pkg, thread, ids.sorted().joinToString(), group.toString()).joinToString("\u0000")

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

    private fun smsKey(sender: String, body: String): String? {
        val raw = sender.trim().removePrefix("tel:")
        val id = if (raw.all { it in "0123456789+ .-()" }) raw.filter { it in "+0123456789" } else raw
        return id.takeIf { it.isNotBlank() }?.let { "sms\u0000$it\u0000$body" }
    }

    internal fun screenedSms(sender: String, body: String) { smsKey(sender, body)?.let(::mark) }

    /** Claim at most one corresponding direct-message preview. Never suppress a group thread. */
    internal fun claimSms(sender: String, body: String, ids: List<String>, group: Boolean): Boolean {
        if (group) return false
        val phone = ids.filter { it.startsWith("tel:") }
        if (phone.size > 1) return false
        val key = smsKey(phone.singleOrNull() ?: sender, body) ?: return false
        val at = synchronized(recent) { recent.remove(messageKey(key)) } ?: return false
        return System.currentTimeMillis() - at in 0L..120_000L
    }

    fun mark(text: String) { synchronized(recent) { recent[messageKey(text)] = System.currentTimeMillis() } }
    fun seenRecently(text: String, withinMs: Long = 120_000L): Boolean = synchronized(recent) {
        val t = recent[messageKey(text)]; t != null && System.currentTimeMillis() - t < withinMs
    }
}
