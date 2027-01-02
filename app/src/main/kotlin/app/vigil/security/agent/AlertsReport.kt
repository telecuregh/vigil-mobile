package app.vigil.security.agent

import app.vigil.security.agent.AgentText.t
import app.vigil.security.ai.phone.Privately

/** "Check my alerts": Vigil's own warnings and the notifications on the phone now. */
object AlertsReport {
    data class Warning(val severity: String, val title: String, val time: String)
    data class Note(val pkg: String, val app: String, val title: String, val text: String, val time: String)
    data class Report(val text: String, val spoken: String, val quoted: Boolean)

    /** [notes] is null when Vigil has no notification access, so "none" is never said when it could not look. */
    fun build(warnings: List<Warning>, notes: List<Note>?): Report {
        val out = StringBuilder()
        out.appendLine(t("ShieldLark's own warnings, past 24 hours:") + " " + warnings.size)
        warnings.take(6).forEach { out.appendLine("• ${it.severity} · ${it.title.take(100)} · ${it.time}") }
        out.appendLine()
        if (notes == null) out.appendLine(t("ShieldLark cannot see your notifications. Turn on notification access for ShieldLark in Android settings."))
        else {
            out.appendLine(t("Notifications on your phone now:") + " " + notes.size)
            notes.take(12).forEach { n ->
                val line = if (AgentSafety.sensitiveApp(n.pkg, n.app)) t("(Hidden for a banking or security app.)") else {
                    val both = n.title + "\n" + n.text
                    if (Privately.holdsSecret(both)) t("(Holds a code or password. Open the app to read it.)")
                    else listOf(Privately.snippet(n.title, 60, ""), Privately.snippet(n.text, 100, "")).filter { it.isNotBlank() }.joinToString(": ")
                }
                out.appendLine("• ${n.app} · ${n.time}\n  $line")
            }
            if (notes.size > 12) out.appendLine(t("Only the newest 12 are shown."))
        }
        val spoken = t("ShieldLark warnings:") + " " + warnings.size + ". " +
            (if (notes == null) t("I cannot see your notifications.") else t("Notifications:") + " " + notes.size + ". " + t("They are on your screen."))
        return Report(out.toString().trim(), spoken, quoted = !notes.isNullOrEmpty())
    }
}
