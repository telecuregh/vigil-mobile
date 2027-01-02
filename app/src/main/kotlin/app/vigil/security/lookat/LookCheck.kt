package app.vigil.security.lookat

import android.content.Context
import app.vigil.security.core.CrashReporter
import app.vigil.security.core.Severity
import app.vigil.security.ml.ScamAnalyzer
import app.vigil.security.ml.UrlAnalyzer
import app.vigil.security.ml.UrlVerdict
import app.vigil.security.payment.PaymentGuard
import app.vigil.security.receipt.PaymentTemplates
import app.vigil.security.receipt.ReceiptVerifier

/**
 * The one place an on-device language model plugs in. Set [explain] to add a plain explanation under the result.
 * [LookReport.text] is untrusted: fence it (gateway/PromptFence) before it goes into a prompt. The answer is shown as
 * an extra note; it cannot change the level, the findings or the advice. Return null to show nothing.
 */
object LookExplain {
    @Volatile var explain: suspend (LookReport) -> String? = { null }
}

/** Runs Vigil's existing rules on what was read. Nothing is logged or saved: the person asked about one picture. */
object LookCheck {
    private val RECEIPT_WORDS = Regex("(?i)\\b(?:you sent|sent to|you paid|paid to|received|payment successful|successful|completed|transaction|confirmation|reference)\\b")

    /** [fromCamera]: a photo of a paper or screen has no file history worth examining, so only its words are checked. */
    fun run(ctx: Context, read: LookReader.Read, fromCamera: Boolean): LookReport {
        val hits = ArrayList<RuleHit>()
        val notChecked = ArrayList(read.failed)
        val codes = read.codes.map(LookCodes::read)
        val sites = mutableSetOf<String>()
        var proof: app.vigil.security.proof.CaseFile? = null
        fun check(name: String, block: () -> Unit) {
            runCatching(block).onFailure { CrashReporter.recordCaught("LookCheck", it); notChecked += name }
        }

        val written = (listOf(read.text) + codes.filter { it.kind == CodeKind.TEXT_MESSAGE || it.kind == CodeKind.PLAIN || it.kind == CodeKind.EMAIL }.map { it.target })
            .filter { it.isNotBlank() }.joinToString("\n")

        if (written.isNotBlank()) check("Scam wording") {
            val v = ScamAnalyzer.analyze(ctx, written)
            if (v.severity >= Severity.MEDIUM) {
                val level = level(v.severity)
                proof = runCatching { app.vigil.security.proof.Proofs.message(ctx, written, v, place = app.vigil.security.proof.Place.MESSAGE) }.getOrNull()
                v.evidence.ifEmpty { listOf(v.summary) }.forEach { hits += RuleHit(level, "Scam warning sign", it) }
            }
            if (v.lookTwice && v.severity < Severity.MEDIUM) {
                hits += RuleHit(LookLevel.CAUTION, "Check the request", v.summary)
            }
            v.urls.filter { !it.safe }.forEach { sites += it.host; hits += link(it) }
        }

        // The AI on this phone reads the words too. It can add a warning, never take one away.
        if (written.isNotBlank() && hits.none { it.level == LookLevel.DANGER } && app.vigil.security.ml.ScamJudge.worthAsking(written)) check("ShieldLark's AI") {
            val d = app.vigil.security.ai.AiScamCheck.look(ctx, written, "picture")
            if (d != null && d.outcome != app.vigil.security.ml.ScamJudge.Outcome.NONE && proof == null) proof = app.vigil.security.proof.Proofs.ai(written, d.evidence)
            when (d?.outcome) {
                app.vigil.security.ml.ScamJudge.Outcome.ALERT -> hits += RuleHit(LookLevel.DANGER, "Scam warning sign", d.evidence)
                app.vigil.security.ml.ScamJudge.Outcome.CHECK -> hits += RuleHit(LookLevel.CAUTION, "Scam warning sign", d.evidence)
                else -> Unit
            }
        }

        codes.filter { it.target.isNotBlank() && (it.kind == CodeKind.WEB || it.kind == CodeKind.PAY_APP) }.forEach { code ->
            check("The link in the code") {
                val v = UrlAnalyzer.analyze(ctx, code.target)
                if (!v.safe) { sites += v.host; hits += link(v) }
            }
        }

        if (sites.isNotEmpty()) check("Recent warnings") {
            val cases = app.vigil.security.incident.IncidentCorrelationEngine.stories.value
            val channels = app.vigil.security.incident.RiskLinks.sources(sites, cases, System.currentTimeMillis())
            if (channels.isNotEmpty())
                hits += RuleHit(LookLevel.CAUTION, "Seen in a recent warning",
                    "A risky link in this picture uses the same site as a recent warning (${channels.joinToString { it.label }}) in the last 24 hours. This could be another copy.",
                    todo = "Check the request separately in the official app.")
        }

        if (read.text.isNotBlank()) check("Payment details") {
            PaymentGuard.analyzeMessage(read.text).forEach { a ->
                // Only the trusted-payee rules' own decisions raise the verdict. "Not on your list" is true of nearly
                // every real bill, so it is shown as something to confirm, not as a warning.
                val strong = a.type == PaymentGuard.AlertType.PAYMENT_INSTRUCTION || a.type == PaymentGuard.AlertType.DESTINATION_CHANGE
                hits += RuleHit(if (strong) LookLevel.CAUTION else LookLevel.NOTHING_FOUND, a.summary, a.detail, todo = a.recommendedAction)
            }
        }

        var receipt = false
        check("Receipt checks") {
            if (read.text.isNotBlank() && RECEIPT_WORDS.containsMatchIn(read.text) && PaymentTemplates.matchTemplate(read.text) != null) {
                receipt = true
                val v = if (fromCamera) ReceiptVerifier.verifyText(read.text) else ReceiptVerifier.verifyBytes(read.bytes, read.text)
                val level = when (v.authenticity) {
                    ReceiptVerifier.Authenticity.FORGED, ReceiptVerifier.Authenticity.LIKELY_FORGED -> LookLevel.DANGER
                    ReceiptVerifier.Authenticity.SUSPICIOUS -> LookLevel.CAUTION
                    else -> null
                }
                if (level != null) v.findings.forEach { hits += RuleHit(level, "Receipt check", it.description) }
            }
        }

        val marks = proof?.let { p -> p.clues.flatMap { it.marks }.ifEmpty { p.tactics.flatMap { it.marks } } }.orEmpty()
        return LookRules.report(read.text, codes, hits, receipt, notChecked.distinct())
            .copy(proof = proof, marked = read.lines.filter { l -> marks.any { it.start < l.end && it.end > l.start } })
    }

    private fun level(s: Severity) = if (s >= Severity.HIGH) LookLevel.DANGER else LookLevel.CAUTION

    private fun link(v: UrlVerdict) = RuleHit(level(v.severity), "Risky link", v.reasons.joinToString("\n"), v.displayHost, "Do not open the link.")
}
