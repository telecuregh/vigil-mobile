package app.vigil.security.email

import android.content.Context
import app.vigil.security.core.EventKind
import app.vigil.security.core.EventLog
import app.vigil.security.core.SecurityEvent
import app.vigil.security.core.Severity

/**
 * Until 2.14.2 the AI alone could call an email a scam, and it was wrong about many real ones. Those entries are moved out
 * of the warnings once. Nothing is deleted, and what the rules found or what talked to an AI checker stays as it was.
 */
internal object OldEmailAlerts {
    fun aiAlone(e: SecurityEvent): Boolean = e.kind == EventKind.EMAIL && e.severity >= Severity.MEDIUM && "ai" in e.tags && "ai-injection" !in e.tags &&
        (e.title.endsWith("scam email found by ShieldLark's AI") || e.title.endsWith("AI suggests email review") || e.title.startsWith("Check this email in") && "ShieldLark's AI" in e.title)

    fun calmed(e: SecurityEvent) = e.copy(severity = Severity.LOW,
        detail = "Only the AI flagged this, with nothing to prove it, so it is no longer a warning. If you did not expect this email, still check the sender.\n" + e.detail.take(3800))

    fun calmDown(ctx: Context) {
        val p = ctx.getSharedPreferences("vigil_email_sync", Context.MODE_PRIVATE)
        if (p.getBoolean("ai_alone_calmed", false)) return
        Thread {
            runCatching { EventLog.relabel(::aiAlone, ::calmed); p.edit().putBoolean("ai_alone_calmed", true).apply() }
        }.apply { isDaemon = true }.start()
    }
}
