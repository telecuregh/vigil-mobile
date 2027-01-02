package app.vigil.security.core

import android.content.Context
import androidx.work.*
import app.vigil.security.email.DomainAge
import app.vigil.security.email.EmailScanner
import app.vigil.security.email.SenderVerification
import app.vigil.security.identity.PrivacyActivity
import app.vigil.security.license.Licensing
import app.vigil.security.ml.*
import app.vigil.security.proof.*
import app.vigil.security.threatintel.HistoricalCheck
import java.util.concurrent.TimeUnit
import kotlinx.coroutines.*
import kotlinx.serialization.Serializable

/** Stored with the encrypted review. Only public registrable domains and findings, never a copy of the message. */
@Serializable
internal data class DomainFinding(
    val at: Long,
    val domain: String,
    val days: Int?,
    val listed: Boolean?,
    val community: Int,
    val conclusion: Conclusion
) {
    enum class Conclusion { RETAINED, CORROBORATED, CORRECTED }
    val reason get() = when {
        conclusion == Conclusion.CORRECTED -> "Likely false alarm. Sender alignment passed, the link matches and the message asks for no sensitive action."
        listed == true -> "Phishing.Database lists this domain. The report alone cannot verify the sender."
        community > 0 -> "Community reports exist. They do not establish fraud."
        days != null && days < 30 -> "Recently registered domain. Verify the request independently."
        conclusion == Conclusion.CORROBORATED -> "The saved content also triggered a warning on this phone."
        else -> "The domain check did not resolve the original warning."
    }
}

internal object WarningResearch {
    private const val HOUR = 3_600_000L
    private val channels = setOf(EventKind.SMS, EventKind.MESSAGE, EventKind.EMAIL, EventKind.LINK)
    private val weak = setOf(WarningBasis.AI, WarningBasis.LINK, WarningBasis.MESSAGE, WarningBasis.MAIL)
    private val connected by lazy { Constraints.Builder().setRequiredNetworkType(NetworkType.CONNECTED).build() }

    fun candidate(e: SecurityEvent) = EventLog.TAG_READ_ON_SCREEN !in e.tags && e.kind in channels && e.severity >= Severity.MEDIUM

    // A partial local replay cannot disprove a report, a carrier result or failed authentication.
    fun protectOriginal(e: SecurityEvent, replay: UpdateReview.Row): UpdateReview.Row {
        if (e.severity < Severity.MEDIUM || (e.kind !in channels && e.kind != EventKind.CALL)) return replay
        if (replay.current == null && e.basis !in setOf(WarningBasis.AUTH, WarningBasis.DOMAIN, WarningBasis.LINK_REPORT) && "Caller ID failed verification" !in e.tags) return replay
        if (replay.current != null && replay.current >= e.severity) return replay
        return replay.copy(current = e.severity, skipped = null)
    }

    fun allowed(e: SecurityEvent) = EventLog.TAG_READ_ON_SCREEN !in e.tags && DomainAge.enabled() && !PrivacyActivity.paused.value &&
        (e.kind != EventKind.LINK || (Prefs.onlineLinkCheck && Licensing.has(Licensing.Feature.LIVE_LINKS)))

    fun schedule(ctx: Context) {
        if (!app.vigil.security.edition.Edition.FULL) return
        runCatching {
            WorkManager.getInstance(ctx).enqueueUniquePeriodicWork("warning-research", ExistingPeriodicWorkPolicy.KEEP,
                PeriodicWorkRequestBuilder<WarningResearchWorker>(6, TimeUnit.HOURS)
                    .setConstraints(connected).setInitialDelay(1, TimeUnit.HOURS).build())
        }
    }

    fun followUp(ctx: Context) {
        if (!DomainAge.enabled() || PrivacyActivity.paused.value) return
        runCatching {
            WorkManager.getInstance(ctx).enqueueUniqueWork("warning-follow-up", ExistingWorkPolicy.KEEP,
                OneTimeWorkRequestBuilder<WarningResearchWorker>().setConstraints(connected)
                    .setInitialDelay(15, TimeUnit.MINUTES).build())
        }
    }

    fun due(e: SecurityEvent, previous: UpdateReview.Row?, now: Long): Boolean =
        candidate(e) && now - e.ts in 0..(7 * 24 * HOUR) && NewMessages.visible(e, now) &&
            (previous?.research == null || now - previous.research.at >= 6 * HOUR)

    /** Size limits keep mixed, ambiguous and incomplete destinations out of automatic corrections. */
    fun hosts(e: SecurityEvent, proof: CaseFile): List<String> {
        val addresses = if (e.kind == EventKind.EMAIL)
            proof.headers.filter { it.label == "From" }.map { EmailScanner.addrOf(it.value) } else emptyList()
        return DomainAge.hosts(proof.text, addresses, proof.links.take(10).map { it.value to "" })
            .map { it.lowercase() }.distinct().take(18).toList()
    }

    fun mayCorrect(e: SecurityEvent, proof: CaseFile, domain: String, facts: SiteFacts.Registration,
                   statement: Boolean, safeLinks: Boolean): Boolean {
        if (e.kind != EventKind.EMAIL || e.severity != Severity.MEDIUM || e.basis !in weak ||
            (proof.basis != null && proof.basis !in weak) || proof.sure != Sure.POSSIBLE ||
            facts.reported != false || !facts.communityChecked || facts.community != 0 || (facts.days ?: 0) < 365 ||
            !statement || !safeLinks || proof.note.isNotBlank() || proof.text.length !in 1..7999) return false
        // Medium mail always has a highlighted Assessment. Exempt only the generic summary.
        // A specific request, brand conflict, or any other independent warning still vetoes a correction.
        val assessment = proof.verification.singleOrNull { it.label == "Assessment" } ?: return false
        if (assessment.bad && assessment.value != EmailScanner.GENERAL_REVIEW) return false
        if (proof.verification.singleOrNull { it.label == "Domain authentication" }?.value !=
            SenderVerification.alignedResult(domain)) return false
        if (proof.headers.any { it.bad || it.label in setOf("Attachment", "Replies go to") } ||
            proof.verification.any { it.bad && it !== assessment && it.label != WarningBasis.LINK.label } ||
            proof.clues.any { it.strong } || proof.tactics.any { it.strong } ||
            e.tags.any { it.startsWith("reason:") || it == "impersonation" }) return false
        if (proof.headers.singleOrNull { it.label.startsWith("DMARC · ") }?.value != "pass") return false
        val sender = proof.headers.singleOrNull { it.label == "From" }?.value ?: return false
        if (EmailScanner.addrOf(sender).substringAfter('@', "").lowercase() != domain) return false
        if (proof.links.size !in 1..5 || proof.links.any { it.value.length >= 300 }) return false
        return hosts(e, proof).all { it == domain || it == "www.$domain" }
    }

    /** No negative listing, age, familiar name or AI score can clear an alert on its own. */
    fun decide(e: SecurityEvent, proof: CaseFile, domain: String, facts: SiteFacts.Registration,
               local: Severity, statement: Boolean, safeLinks: Boolean, now: Long): UpdateReview.Row {
        val correction = local < Severity.MEDIUM && mayCorrect(e, proof, domain, facts, statement, safeLinks)
        val conclusion = when {
            correction -> DomainFinding.Conclusion.CORRECTED
            local >= Severity.MEDIUM -> DomainFinding.Conclusion.CORROBORATED
            else -> DomainFinding.Conclusion.RETAINED
        }
        return UpdateReview.Row(e.ts, e.severity, if (correction) Severity.LOW else maxOf(e.severity, local),
            basis = UpdateReview.Basis.RESEARCH,
            research = DomainFinding(now, domain, facts.days, facts.reported, facts.community, conclusion))
    }
}

class WarningResearchWorker(ctx: Context, params: WorkerParameters) : CoroutineWorker(ctx, params) {
    private data class Input(val event: SecurityEvent, val proof: CaseFile, val names: List<String>)

    override suspend fun doWork(): Result = withContext(Dispatchers.IO) {
        val ctx = applicationContext
        if (!DomainAge.enabled() || PrivacyActivity.paused.value) return@withContext Result.success()
        val old = UpdateReview.report.value
        if (old == null || UpdateReview.status.value.isNotEmpty()) return@withContext Result.retry()
        val now = System.currentTimeMillis()
        val suffixes = UrlFeaturizer.suffixes() ?: return@withContext Result.retry()
        val inputs = EventLog.events.value.asSequence()
            .filter { WarningResearch.due(it, old.prior(it), now) && WarningResearch.allowed(it) }
            .sortedBy { old.prior(it)?.research?.at ?: 0L }
            .take(80).mapNotNull { e ->
                val proof = ProofStore.read(ctx, e.id) ?: return@mapNotNull null
                val names = DomainAge.domains(WarningResearch.hosts(e, proof).asSequence(), suffixes)
                if (names.isEmpty()) null else Input(e, proof, names)
            }.take(20).toList()
        if (inputs.isEmpty()) return@withContext Result.success()
        fun eligible(input: Input) = WarningResearch.allowed(input.event) &&
            EventLog.events.value.any { it.id == input.event.id && it.ts == input.event.ts && NewMessages.visible(it) }
        val facts = mutableMapOf<String, SiteFacts.Registration>()
        val targets = inputs.flatMap { it.names }.distinct().take(20)
        for (chunk in targets.chunked(5)) {
            ensureActive()
            val names = chunk.filter { name -> inputs.any { name in it.names && eligible(it) } }
            if (names.isNotEmpty()) runCatching { DomainAge.refresh(ctx, names) }.getOrNull()?.let { facts.putAll(it) }
        }
        val rows = mutableMapOf<Long, UpdateReview.Row>()
        for (input in inputs) {
            ensureActive()
            if (!eligible(input)) continue
            val (e, proof, names) = input
            val site = names.mapNotNull { name -> facts[name]?.let { name to it } }
                .filter { (_, v) -> v.days != null || v.reported != null || v.community > 0 }
                .maxByOrNull { (_, v) -> when { v.reported == true -> 3; v.community > 0 -> 2; (v.days ?: 30) < 30 -> 1; else -> 0 } } ?: continue
            val row = runCatching {
                HistoricalCheck.read {
                    val text = ScamAnalyzer.analyze(ctx, if (e.kind == EventKind.LINK) "" else proof.text)
                    val checks = proof.links.map { UrlAnalyzer.analyze(ctx, it.value) }
                    val safe = names.size == 1 && checks.isNotEmpty() && checks.all {
                        it.safe && !it.reportedDomain && it.hosts.size == 1 &&
                            it.host in setOf(site.first, "www." + site.first) && it.url.startsWith("https://") &&
                            it.reasons.none { r -> r.startsWith("ShieldLark could not") || r.startsWith("You marked") }
                    }
                    val statement = !text.unread && text.intent == IntentCue.STATEMENT && text.proofs.none { it.strong }
                    val severity = maxOf(text.severity, checks.maxOfOrNull { it.severity } ?: Severity.INFO)
                    WarningResearch.decide(e, proof, site.first, site.second, severity, statement, safe, now)
                }
            }.getOrNull() ?: continue
            val prior = old.prior(e)
            if (prior?.current != null && prior.current > e.severity && prior.current > (row.current ?: e.severity)) continue
            rows[e.id] = row
        }
        ensureActive()
        if (rows.isEmpty()) return@withContext if (facts.isEmpty() && runAttemptCount < 2) Result.retry() else Result.success()
        if (!DomainAge.enabled() || PrivacyActivity.paused.value) return@withContext Result.success()
        val retained = rows.filterKeys { id -> inputs.any { it.event.id == id && eligible(it) } }
        if (!UpdateReview.mergeResearch(ctx, old, retained)) return@withContext Result.retry()
        if (retained.any { (id, row) -> row.change == UpdateReview.Change.WEAKER &&
                old.rows[id]?.change != UpdateReview.Change.WEAKER }) {
            Notifier.alert(ctx, "An earlier warning changed", "A likely false alarm was moved to history. Review the evidence.",
                Severity.LOW, route = "changed_ratings", id = NoticeIds.CHANGED_RATINGS)
        }
        Result.success()
    }
}
