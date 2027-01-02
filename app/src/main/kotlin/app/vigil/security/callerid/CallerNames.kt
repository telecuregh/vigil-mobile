package app.vigil.security.callerid

import app.vigil.security.core.Severity
import kotlinx.coroutines.*

/** All names label a number, never authenticate the person speaking. */
internal object CallerNames {
    private val whitespace = Regex("[\\p{Cc}\\p{Z}\\u202A-\\u202E\\u2066-\\u2069]+")
    private val placeholder = Regex(
        "(?:unknown(?: name| caller)?|unavailable|anonymous|private(?: number| caller)?|no caller id|restricted|blocked|wireless caller|out of area|toll free(?: caller| call)?)",
        RegexOption.IGNORE_CASE
    )

    fun clean(raw: String?, fromContact: Boolean = false): String? {
        val text = raw?.replace(whitespace, " ")?.trim()?.take(80) ?: return null
        if (text.isBlank() || text.all { it.isDigit() || it in " #+().-*" }) return null
        return text.takeUnless { !fromContact && placeholder.matches(it) }
    }

    /** A saved name has priority. Keep the directory's risk flags independent of the displayed name. */
    fun resolve(number: String, contact: String?, directory: CallerInfo?, carrier: String?, hidden: Boolean): CallerInfo? {
        if (hidden || number.isBlank()) return null
        val base = directory?.takeIf { it.number == number }
            ?: CallerInfo(number, null, null, false, null, "unknown", 0, null)
        clean(contact, true)?.let { return base.copy(name = it, nameSource = "contacts", verified = false, businessCategory = null) }
        val listed = clean(base.name)
        if (listed != null && (base.verified || base.nameSource != "verified")) return base.copy(name = listed)
        val network = clean(carrier)
        return base.copy(name = network, nameSource = network?.let { "carrier" }, verified = false, businessCategory = null)
    }

    fun warning(level: Severity, failed: Boolean) = when {
        failed -> "Caller ID failed verification"
        level >= Severity.HIGH -> "High risk"
        level >= Severity.MEDIUM -> "Possible spam"
        else -> null
    }
}

// A slow provider or DNS lookup must never hold up Telecom. Timeout the wait itself:
// cancelling a blocking HTTPS request does not necessarily interrupt its thread.
internal suspend fun <T> CoroutineScope.withCallerBudget(ms: Long, query: () -> T): T? {
    if (ms <= 0) return null
    val work = async(Dispatchers.IO) { query() }
    return try { withTimeoutOrNull(ms) { work.await() } } finally { work.cancel() }
}
