package app.vigil.security.email

import android.Manifest
import android.content.Context
import android.content.pm.PackageManager
import android.provider.ContactsContract.CommonDataKinds.Email
import app.vigil.security.core.Severity
import app.vigil.security.identity.BrokerRegistry
import app.vigil.security.identity.PrivacyActivity
import app.vigil.security.threatintel.*

/** Independent evidence. A directory match, saved contact or past reply never authenticates mail. */
internal object SenderContext {
    private const val KEY = "saved_sender_context"
    fun enabled(ctx: Context) = ctx.getSharedPreferences(KEY,0).getBoolean("enabled",false) &&
        ctx.checkSelfPermission(Manifest.permission.READ_CONTACTS) == PackageManager.PERMISSION_GRANTED
    fun enable(ctx: Context, on: Boolean) = ctx.getSharedPreferences(KEY,0).edit().putBoolean("enabled",on).apply()
    private val address = Regex("""[^\s@<>;,]+@[^\s@<>;,]+\.[^\s@<>;,]+""")
    private fun saved(ctx: Context, sender: String): Boolean {
        if (!enabled(ctx) || PrivacyActivity.paused.value) return false
        PrivacyActivity.note(PrivacyActivity.Use.CONTACT)
        return ctx.contentResolver.query(Email.CONTENT_URI,arrayOf(Email.ADDRESS),
            "${Email.ADDRESS} = ? COLLATE NOCASE",arrayOf(sender),null)?.use { cursor ->
            cursor.moveToFirst() && sender.equals(cursor.getString(0),true)
        } == true
    }

    @Volatile private var registry: BrokerRegistry? = null
    fun directory(ctx: Context, sender: String): String {
        if (!address.matches(sender)) return ""
        val known = runCatching { saved(ctx,sender) }.getOrDefault(false)
        val index = registry ?: runCatching {
            ctx.assets.open("brokers-2026.json").bufferedReader().use { BrokerRegistry(it.readText()) }
        }.getOrNull()?.also { registry=it }
        val registered = index?.lookup(sender.substringAfter('@')).orEmpty()
        val listed = registered.any { it.email.equals(sender,true) }
        val note = when {
            listed -> "The address and domain match a published California broker registration."
            registered.isNotEmpty() -> "The domain appears in California’s broker registry."
            else -> ""
        }
        return listOf(if (known) "This address is in your phone contacts." else "",note)
            .filter { it.isNotEmpty() }.joinToString(" ")
    }

    fun reports(from: String, reply: String,
                lookup: (String) -> IntelFinding? = { ThreatIntelEngine.senderHost(it) }): List<Pair<String, IntelFinding>> =
        listOf("Sender" to from, "Reply-to" to reply).filter { address.matches(it.second) }
            .map { it.first to it.second.substringAfter('@').lowercase() }.distinctBy { it.second }
            .mapNotNull { (role,host) -> lookup(host)?.let { role to it } }

    fun check(report: EmailReport, from: String, reply: String,
              lookup: (String) -> IntelFinding? = { ThreatIntelEngine.senderHost(it) }): EmailReport =
        applyReports(report, reports(from, reply, lookup))

    fun applyReports(report: EmailReport, hits: List<Pair<String, IntelFinding>>): EmailReport {
        if (hits.isEmpty()) return report
        val lines = hits.sortedByDescending { it.second.band }.map { (role,hit) ->
            val kind = when {
                hit.kind == IntelKind.C2 || Regex("""(?i)\b(c2|command.and.control)\b""").containsMatchIn(hit.why) -> "command-and-control report"
                hit.kind == IntelKind.PHISHING && hit.why.startsWith("Historical") -> "past phishing report · Dec 2026"
                hit.kind == IntelKind.PHISHING -> "phishing report"
                hit.kind == IntelKind.MALWARE -> "malware report"
                else -> "threat report"
            }
            val strength = if (hit.signed && hit.band == IntelBand.PROOF) "signed threat list" else "unconfirmed"
            val sources = when (hit.sourceCount) {
                0 -> "source unknown"
                1 -> "1 source"
                else -> "${hit.sourceCount} sources"
            }
            val attribution = hit.sources.asSequence()
                .map { it.filter { c -> c.isLetterOrDigit() || c in " ._-" }.trim().take(44) }
                .filter { it.isNotBlank() }.distinct().take(2).joinToString(", ")
            val names = if (attribution.isEmpty()) "" else " · $attribution"
            "$role domain · ${hit.value} · $kind ($strength, $sources)$names"
        }
        val strong = hits.any { it.second.signed && it.second.band == IntelBand.PROOF }
        if (!strong) return report.copy(findings=(report.findings+lines).distinct())
        return report.copy(severity=maxOf(report.severity,Severity.HIGH),score=maxOf(report.score,0.85f),
            findings=(lines+report.findings).distinct(), evidence=(lines.take(1)+report.evidence).distinct(),
            vouched=false, verdictStage="email-technical-evidence", basis=app.vigil.security.core.WarningBasis.DOMAIN,lookTwice=false,
            summary="A sender or reply domain is on ShieldLark’s threat list. Do not click or reply.")
    }
}
