package app.vigil.security.i18n

import app.vigil.security.core.EventKind
import app.vigil.security.core.SecurityEvent

/**
 * The detail of an event, ready to be drawn. For a flagged text or chat message the detail is the message itself, so it
 * is marked and stays exactly as it was sent. Every other detail is Vigil's own wording and is translated when drawn.
 */
fun shownDetail(e: SecurityEvent, part: String = e.detail): String =
    if (isMessageBody(e.kind == EventKind.SMS || e.kind == EventKind.MESSAGE, e.title)) raw(part) else part

/** `SmsReceiver.report` stores the message only for "<channel> flagged: …". */
internal fun isMessageBody(message: Boolean, title: String): Boolean = message && " flagged: " in title
