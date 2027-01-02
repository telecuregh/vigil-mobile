package app.vigil.security.knowledge

import android.content.Context
import app.vigil.security.callerid.CallerId
import app.vigil.security.callerid.CallerIdOverlay
import app.vigil.security.callerid.RecentCallers
import app.vigil.security.baseline.Baseline
import app.vigil.security.baseline.FacetStatus
import app.vigil.security.core.EventLog
import app.vigil.security.core.SecurityEvent
import app.vigil.security.core.Severity
import app.vigil.security.incident.IncidentCorrelationEngine
import app.vigil.security.screening.NumberIntel
import app.vigil.security.threatintel.ThreatIntelEngine
import java.text.DateFormat
import java.util.Date

/**
 * Reads this phone's real state from the engines that own it, for the assistant's "phone facts" answers. The wording
 * lives in [PhoneFactsText]; this file only gathers. Each engine is read through one small function, so when an engine
 * gains a better read API there is exactly one place to change.
 */
object PhoneFacts {
    /**
     * What Change Watch (the baseline engine) knows, or null when it has not read the phone yet or is not part of the
     * plan. Then "what changed on my phone?" is answered from the change events in the activity log (tag "drift").
     * Kept as a variable so the one reader can be replaced in a test.
     */
    @Volatile var baselineReader: (() -> BaselineView?)? = ::readBaseline

    private fun readBaseline(): BaselineView? {
        if (!Baseline.allowed()) return null
        val ui = Baseline.state.value
        if (!ui.loaded || ui.data.lastCheckAt == 0L) return null
        return BaselineView(
            learning = ui.data.facets.values.any { it.firstAt != 0L && it.status == FacetStatus.LEARNING },
            // "live" is the engine's own rule for what still needs a decision: undecided and serious, or "Not me" and still there.
            changes = ui.data.drifts.filter { it.live }.sortedByDescending { it.firstAt }.map { "${time(it.firstAt)} · ${it.title.take(140)}" },
            checkedAt = ui.data.lastCheckAt,
        )
    }

    private fun time(ms: Long): String = DateFormat.getDateTimeInstance(DateFormat.MEDIUM, DateFormat.SHORT).format(Date(ms))

    private fun level(s: Severity) = s.ordinal

    private fun events(): List<FactEvent> = EventLog.current().map(::fact)

    private fun fact(e: SecurityEvent) = FactEvent(e.ts, e.kind.name, level(e.severity), e.title, e.detail, e.source, e.tags)

    /** The attacks in progress, as the story engine holds them. One the person said was their own doing is left out. */
    private fun stories(): List<StoryFact> = IncidentCorrelationEngine.active.value.filter { !it.muted }.map { s ->
        StoryFact(s.title, s.severity, s.changedAt, s.eventIds.distinct().size, s.signals.map { it.kind }.filter { it.isNotBlank() }.distinct(),
            s.summary.ifBlank { s.why.lastOrNull().orEmpty() }, s.actions.firstOrNull()?.text.orEmpty())
    }

    fun attack(): FactsAnswer {
        val now = System.currentTimeMillis()
        val warnings = EventLog.current().count { it.ts in (now - PhoneFactsText.DAY)..now && it.severity >= Severity.MEDIUM && "story" !in it.tags }
        return PhoneFactsText.attack(runCatching { stories() }.getOrDefault(emptyList()), warnings, ::time)
    }

    fun changes(): FactsAnswer {
        val baseline = runCatching { baselineReader?.invoke() }.getOrNull()
        return PhoneFactsText.changes(baseline, events(), System.currentTimeMillis(), ::time)
    }

    fun money(): FactsAnswer = PhoneFactsText.money(events(), System.currentTimeMillis(), ::time)

    /** What threat intelligence holds for a website, in plain words, or null when it has no entry. Never says "safe". */
    suspend fun siteIntel(host: String): String? {
        val result = runCatching { ThreatIntelEngine.lookup(ThreatIntelEngine.IndicatorType.DOMAIN, host) }.getOrNull() ?: return null
        val sources = result.indicator?.sources?.map { it.name }?.distinct()?.take(3)?.joinToString(", ").orEmpty()
        return when (result.verdict) {
            ThreatIntelEngine.Verdict.MALICIOUS -> "listed as malicious" + if (sources.isEmpty()) "" else " (source: $sources)"
            ThreatIntelEngine.Verdict.SUSPICIOUS -> "listed as suspicious" + if (sources.isEmpty()) "" else " (source: $sources)"
            else -> null
        }
    }

    fun caller(ctx: Context, current: Boolean): FactsAnswer {
        fun unavailable(reason: String) = FactsAnswer("Caller ID", reason, "callerid", false)
        if (ctx.getSystemService(android.app.KeyguardManager::class.java).isDeviceLocked)
            return unavailable("Unlock your phone to see caller ID.")
        if (current) {
            val ringing = CallerIdOverlay.ringingNumber ?: return unavailable("No caller ID available right now.")
            return number(ctx, ringing)
        }
        val calls = RecentCallers.read(ctx, limit = 1) ?: return unavailable("Allow call history to see the last caller.")
        val last = calls.firstOrNull() ?: return unavailable("No recent calls found.")
        return number(ctx, last.number ?: return unavailable("Hidden number"))
    }

    fun number(ctx: Context, raw: String?): FactsAnswer {
        val number = raw?.takeIf { it.count(Char::isDigit) >= 7 } ?: return PhoneFactsText.numberNeeded()
        val info = CallerId.known(ctx, number)
        val verdict = NumberIntel.assessCall(ctx, number)
        val blocked = runCatching { NumberIntel.isBlocked(number) }.getOrDefault(false)
        return PhoneFactsText.number(verdict.number.ifBlank { number }, level(verdict.severity), verdict.reasons, verdict.inContacts, blocked,
            // No separate threat-intelligence line: NumberIntel.assess already asks the signed threat list about the number
            // and says what it found in its reasons, so a second line would repeat it.
            intel = null, events = events(), now = System.currentTimeMillis(), time = ::time,
            name = info?.name, source = info?.sourceLabel(), callReport = verdict.callReport, reported = info?.let { it.isSpam || it.isSuspicious } == true)
    }
}
