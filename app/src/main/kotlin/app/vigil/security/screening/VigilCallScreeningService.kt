package app.vigil.security.screening

import android.telecom.Call
import android.telecom.TelecomManager
import android.os.SystemClock
import app.vigil.security.callerid.CallerId
import app.vigil.security.callerid.CallerIdOverlay
import app.vigil.security.callerid.CallerNames
import app.vigil.security.callerid.withCallerBudget
import app.vigil.security.i18n.raw
import app.vigil.security.i18n.tr
import kotlinx.coroutines.*
import android.telecom.CallScreeningService
import app.vigil.security.core.EventKind
import app.vigil.security.core.EventLog
import app.vigil.security.core.Notifier
import app.vigil.security.core.Prefs
import app.vigil.security.core.Severity

/** A block match is final. Never wait for contacts or reputation once policy decides. */
internal sealed interface LocalCall {
    data object Blocked : LocalCall
    data class Checked(val assessment: NumberVerdict, val savedName: String?) : LocalCall
}

internal inline fun localCall(blocked: Boolean, check: () -> LocalCall.Checked): LocalCall =
    if (blocked) LocalCall.Blocked else check()

/** Screen calls locally first. Leave headroom for Android's five-second screening deadline. */
class VigilCallScreeningService : CallScreeningService() {
    private val screening = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate)

    override fun onDestroy() {
        screening.cancel()
        super.onDestroy()
    }

    override fun onScreenCall(details: Call.Details) {
        if (details.callDirection != Call.Details.DIRECTION_INCOMING) return
        val deadline = SystemClock.elapsedRealtime() + 3400L
        screening.launch {
            var answered = false
            try {
                fun answer(response: CallResponse) {
                    respondToCall(details, response)
                    answered = true
                }
                if (!Prefs.callScreening) answer(CallResponse.Builder().build())
                else screen(details, deadline, ::answer)
            } catch (cancelled: CancellationException) {
                throw cancelled
            } catch (t: Throwable) {
                if (!answered) runCatching { respondToCall(details, CallResponse.Builder().build()) }
                app.vigil.security.core.CrashReporter.recordCaught("VigilCallScreeningService", t)
                if (!answered) runCatching { EventLog.add(EventKind.CALL, Severity.LOW, "Call could not be screened", t.javaClass.simpleName) }
            }
        }
    }

    private suspend fun screen(details: Call.Details, deadline: Long, answer: (CallResponse) -> Unit) {
        val hidden = details.handlePresentation != TelecomManager.PRESENTATION_ALLOWED
        val number = details.handle?.schemeSpecificPart?.takeUnless { hidden || it.isBlank() }
        val cnam = if (hidden || details.callerDisplayNamePresentation != TelecomManager.PRESENTATION_ALLOWED) null
            else CallerNames.clean(details.callerDisplayName)
        val decision = screening.withCallerBudget(deadline - SystemClock.elapsedRealtime()) {
            localCall(number != null && NumberIntel.isBlocked(number)) {
                LocalCall.Checked(NumberIntel.assessCall(this, number, hidden), number?.let { CallerId.contactName(this, it) })
            }
        } ?: error("Screening timed out")
        if (decision is LocalCall.Blocked) {
            answer(CallResponse.Builder().setDisallowCall(true).setRejectCall(true)
                .setSkipNotification(true).setSkipCallLog(false).build())
            EventLog.add(EventKind.CALL, Severity.INFO, "A block rule from you or your organization stopped this call", "", number.orEmpty())
            return
        }
        val (local, saved) = decision as LocalCall.Checked
        val nameV = NameAndSpamDetector.assessName(cnam)
        // Network calls must run off the Telecom callback thread. A timeout keeps the local decision.
        val directory = if (number != null && saved == null && !local.inContacts && Prefs.callerIdOnline) {
            screening.withCallerBudget(deadline - SystemClock.elapsedRealtime()) {
                runCatching { CallerId.lookupBlocking(this, number, fast = true) }.getOrNull()
            }
        } else null
        val info = CallerNames.resolve(local.number, saved, directory, cnam, hidden)
        val failed = !hidden && android.os.Build.VERSION.SDK_INT >= 30 &&
            runCatching { details.callerNumberVerificationStatus }.getOrNull() == android.telecom.Connection.VERIFICATION_STATUS_FAILED
        val reasons = local.reasons.toMutableList()
        var sev = local.severity
        var score = local.score
        // Impersonation / scam-style display names (IRS, bank, Apple Support, …)
        if (nameV.isLikelyScamName || nameV.impersonates != null) {
            reasons.addAll(0, nameV.reasons)
            score = maxOf(score, nameV.score)
            if (nameV.severity > sev) sev = nameV.severity
        }
        // Community / directory name can also be an impersonation claim
        directory?.takeUnless { it.nameSource == "contacts" }?.name?.let { reportedName ->
            val rn = NameAndSpamDetector.assessName(reportedName)
            if (rn.isLikelyScamName) {
                reasons.add(0, "Directory label \"$reportedName\" looks like brand/government impersonation")
                if (rn.severity > sev) sev = rn.severity
                score = maxOf(score, rn.score)
            }
        }
        if (info != null) {
            when {
                info.isSpam -> {
                    reasons.add(0, info.reportSummary().ifBlank { "Likely spam" })
                    // Directory scores from old servers and historical complaints are advisory.
                    val level = if (info.autoRejectEligible) Severity.CRITICAL else Severity.HIGH
                    sev = maxOf(sev, level)
                    score = maxOf(score, if (info.autoRejectEligible) 0.9f else 0.7f)
                }
                info.isSuspicious -> {
                    reasons.add(0, info.reportSummary().ifBlank { "Possible spam" })
                    if (sev < Severity.MEDIUM) sev = Severity.MEDIUM
                    score = maxOf(score, 0.5f)
                }
            }
        }
        if (failed) {
            reasons.add(0, "Caller ID failed verification")
            if (sev < Severity.HIGH) sev = Severity.HIGH
        }
        val v = local.copy(severity = sev, reasons = reasons, score = score)
        val reject = Prefs.autoRejectHighRisk && v.severity >= Severity.CRITICAL
        // Bank pause: a hidden number, and any proof against the caller, only exist here.
        if (!reject) runCatching { app.vigil.security.guardian.CallWatch.onScreened(v.number, hidden, local.inContacts, v.severity, v.reasons.firstOrNull()) }
        val resp = CallResponse.Builder()
            .setDisallowCall(reject)
            .setRejectCall(reject)
            .setSkipNotification(false)
            .setSkipCallLog(false)
            .build()
        answer(resp)
        val warning = when {
            failed -> CallerNames.warning(v.severity, true)
            v.warning != null -> "FCA scam warning"
            v.severity == Severity.MEDIUM && v.callReport?.caution == true -> v.callReport.headline
            else -> CallerNames.warning(v.severity, false)
        }
        val label = info?.name ?: v.number.ifBlank { tr("Hidden number") }
        if (v.severity >= Severity.MEDIUM) {
            val e = EventLog.add(EventKind.CALL, v.severity, if (reject) "Blocked call · check the number" else warning ?: "Incoming call warning", v.reasons.joinToString("\n"), v.number, v.score, v.reasons, app.vigil.security.core.WarningBasis.CALL)
            Notifier.alert(this, if (reject) "ShieldLark blocked a call" else warning!!,
                raw(if (info?.name != null) "$label · ${v.number}" else label), v.severity,
                route = app.vigil.security.proof.ProofStore.route(e), bridgeTag = if (reject) null else app.vigil.security.watch.WatchBridge.BRIDGE_TAG_CALL)
            // Scam call warning on a Wear OS watch running Vigil (Premium), with a Decline button.
            if (!reject) app.vigil.security.watch.WatchBridge.callWarning(this, v.number.ifBlank { "Hidden number" },
                if (v.severity >= Severity.HIGH) "Likely scam call" else "Possible spam call", v.reasons.firstOrNull().orEmpty())
        } else {
            EventLog.add(EventKind.CALL, Severity.INFO, "Incoming call screened", v.reasons.joinToString(", "), v.number, v.score)
        }
        if (!reject && info != null) {
            val level = when {
                v.severity >= Severity.HIGH -> "spam"
                v.severity >= Severity.MEDIUM -> "suspicious"
                info.verified -> "verified"
                else -> "info"
            }
            val source = info.sourceLabel()
            val detail = warning ?: v.callReport?.headline ?: source ?: if (v.note != null) "Check before calling back" else ""
            val title = info.name?.let { raw(it) } ?: v.warning?.let { "Impersonation reported" }
                ?: if (v.callReport != null) "Unsaved number" else "Unknown caller"
            CallerIdOverlay.show(this, title, v.number, detail, level)
            if (!CallerIdOverlay.canShow(this) && warning == null && info.name != null && info.nameSource != "contacts") {
                Notifier.alert(this, title, listOfNotNull(v.number, source?.let { tr(it) }).joinToString(" · "), Severity.INFO, route = "callerid")
            }
        }
    }
}
