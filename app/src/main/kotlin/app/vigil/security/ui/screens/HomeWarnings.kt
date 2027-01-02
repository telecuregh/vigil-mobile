package app.vigil.security.ui.screens

import app.vigil.security.core.*
import app.vigil.security.incident.NextRisk
import app.vigil.security.incident.Story

/** Render only fixed, evidence-based phrases on Home. Private content stays in the investigation. */
internal data class HomeWarning(val channel: String, val heading: String, val advice: String)

internal fun homeWarning(e: SecurityEvent): HomeWarning {
    val channel = when (e.kind) {
        EventKind.SMS -> "SMS warning"
        EventKind.CALL -> "Incoming call"
        EventKind.EMAIL -> "Email"
        EventKind.MESSAGE -> "Message"
        EventKind.DEEPFAKE -> if ("voice" in e.tags) "Voice check" else "Media check"
        else -> "Security warning"
    }
    if (e.kind == EventKind.CALL) {
        if ("impersonation" in e.tags && "call-words" in e.tags)
            return HomeWarning("Voice check", "Possible family impersonation", "Pause before paying. Call back on a saved number.")
        if ("call-words" in e.tags)
            return HomeWarning("Voice check", "Suspicious spoken request", "Call back on a saved number before taking action.")
        if ("Caller ID failed verification" in e.tags)
            return HomeWarning(channel, "Caller ID failed verification", "The number may be spoofed. Call back on a saved number.")
    }
    if (e.kind == EventKind.DEEPFAKE && "voice" in e.tags && "ai" in e.tags)
        return HomeWarning(channel, "Possible synthetic speech", "Confirm the caller’s identity another way.")
    if (e.kind in setOf(EventKind.MESSAGE, EventKind.SMS, EventKind.EMAIL)) {
        val path = NextRisk.path(e.tags)
        if (path != null) {
            val heading = when (path) {
                NextRisk.Path.CODE -> "Suspicious code request"
                NextRisk.Path.TRANSFER -> "Check the payment request"
                NextRisk.Path.DEBIT -> "Unexpected wallet approval"
                NextRisk.Path.ACCESS -> "Remote access request"
                NextRisk.Path.QR -> "Sign-in QR request"
                NextRisk.Path.SITE -> "Check the destination"
            }
            return HomeWarning(channel, heading, path.step)
        }
    }
    return HomeWarning(channel, e.basis.label, e.basis.guidance)
}

internal fun linkedWarnings(stories: List<Story>, recent: List<SecurityEvent>): Boolean {
    if (stories.isEmpty()) return false
    val visible = recent.mapTo(HashSet()) { it.id }
    return stories.any { story -> story.open && !story.muted &&
        story.signals.asSequence().filter { it.proof && it.eventId !in story.clearedEventIds && it.eventId in visible }
            .map { it.eventId }.distinct().take(2).count() == 2 }
}
