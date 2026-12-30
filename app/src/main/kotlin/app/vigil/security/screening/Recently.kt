package app.vigil.security.screening

import app.vigil.security.core.EventKind
import app.vigil.security.core.EventLog
import app.vigil.security.core.SecurityEvent
import app.vigil.security.core.Severity

/** What else happened on this phone just before. A scam often comes as a call, then a text, then an app to install. */
internal object Recently {
    private const val HOURS = 3 * 3_600_000L
    private val KINDS = setOf(EventKind.CALL, EventKind.SMS, EventKind.MESSAGE, EventKind.EMAIL, EventKind.LINK, EventKind.DEEPFAKE)

    fun trouble(now: Long, sender: String, not: Long = 0L): String = runCatching { trouble(EventLog.events.value, now, sender, not) }.getOrDefault("")

    /** The title of the newest suspicious event of the last three hours that is not about [sender] itself. */
    internal fun trouble(events: List<SecurityEvent>, now: Long, sender: String, not: Long = 0L): String = events.filter {
        it.id != not && it.kind in KINDS && it.severity >= Severity.HIGH && it.ts in (now - HOURS)..now && (sender.isBlank() || !it.source.equals(sender, true)) }.maxByOrNull { it.ts }?.title.orEmpty()
}
