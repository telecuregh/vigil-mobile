package app.vigil.security.ai

import android.content.Context
import app.vigil.security.core.EventKind
import app.vigil.security.core.EventLog
import app.vigil.security.core.Prefs
import app.vigil.security.core.SecurityEvent
import app.vigil.security.core.Severity
import app.vigil.security.overlay.OverlayGuard
import app.vigil.security.overlay.ScreenWatch
import app.vigil.security.overlay.VigilAccessibilityService
import app.vigil.security.voice.spokenWordsOf

/** Answer from the retained log. Don't pass screen text, app-provided labels or event details into chat. */
internal object PhoneActivity {
    private val question = Regex("""(?:(?:what is|whats) (?:happening|going on) (?:on|with|in) my phone|what happened (?:on|to) my phone|is (?:anything|something)(?: suspicious| unusual)? (?:happening|going on) (?:on|with|in) my phone|what (?:have you detected|did you detect) on my phone|any (?:new )?(?:threats|warnings) on my phone)(?: now| right now| recently| lately| in the last hour)?""")
    fun requested(text:String) = text.length <= 140 && '\n' !in text &&
        question.matches(spokenWordsOf(text).removePrefix("hey vigil ").removePrefix("vigil "))

    fun summary(events:List<SecurityEvent>?, now:Long):String {
        if (events == null) return "I couldn't read the Activity Log, so I can't tell what happened."
        val recent = events.filter { it.ts in (now - 3_600_000L)..now }
        val alerts = recent.filter { it.severity >= Severity.MEDIUM }
        if (recent.isEmpty()) return "I have no saved activity for the last hour. That doesn't rule out risks."
        val latest = (alerts.ifEmpty { recent }).maxBy { it.ts }
        val age = (now - latest.ts) / 60_000L
        val time = when (age) { 0L -> "less than a minute ago"; 1L -> "a minute ago"; else -> "$age minutes ago" }
        val source = when {
            EventLog.TAG_READ_ON_SCREEN in latest.tags -> "screen check"
            latest.kind == EventKind.SMS -> "text message"
            latest.kind == EventKind.APPLOCK -> "app lock"
            else -> latest.kind.name.lowercase(java.util.Locale.ROOT)
        }
        return when (alerts.size) {
            0 -> "No warnings recorded in the last hour. The latest activity was a $source event $time."
            1 -> "One warning in the last hour. It was a $source warning $time."
            else -> "${alerts.size} warnings in the last hour. The latest was a $source warning $time."
        }
    }

    fun answer(ctx:Context):Answer {
        if (ctx.getSystemService(android.app.KeyguardManager::class.java)?.isDeviceLocked != false)
            return Answer("Activity","Unlock your phone to review its recent activity.")
        val now = System.currentTimeMillis()
        val events = EventLog.reviewEvents()?.let { app.vigil.security.core.UpdateReview.current(it) }
        val words = summary(events, now)
        val screen = when {
            !VigilAccessibilityService.connected.value -> "Screen access is disconnected."
            ScreenWatch.expanded() -> "Watch other apps is on."
            else -> "Watch other apps is off or unavailable."
        }
        val notifications = when {
            !Prefs.notifScreening -> "Notification screening is off."
            !OverlayGuard.isNotificationListenerEnabled(ctx) -> "ShieldLark needs notification access."
            else -> "Notification screening is enabled."
        }
        val details = events.orEmpty().filter { it.ts in (now-3_600_000L)..now && it.severity >= Severity.MEDIUM }
            .sortedByDescending { it.ts }.take(5).joinToString("\n") {
                val from = if (EventLog.TAG_READ_ON_SCREEN in it.tags) " on screen" else ""
                "• ${PersonalAi.time(it.ts)} · ${it.kind.name}$from · ${it.severity.name}"
            }
        val text = listOf(words, details, "$screen $notifications", "I can only review activity available to ShieldLark.").filter { it.isNotBlank() }.joinToString("\n\n")
        return Answer("Phone activity",text,route="log",spoken="$words $screen")
    }
}
