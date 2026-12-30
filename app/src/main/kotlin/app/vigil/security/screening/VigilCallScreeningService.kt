package app.vigil.security.screening

import android.telecom.Call
import android.telecom.CallScreeningService
import app.vigil.security.core.EventKind
import app.vigil.security.core.EventLog
import app.vigil.security.core.Notifier
import app.vigil.security.core.Prefs
import app.vigil.security.core.Severity

/**
 * Feature 1 (calls). Runs for every incoming call once the user grants Vigil the Call Screening role.
 * Decision is made locally in < 50 ms from number heuristics + local call history.
 */
class VigilCallScreeningService : CallScreeningService() {
    override fun onScreenCall(details: Call.Details) {
        try {
            screen(details)
        } catch (t: Throwable) {
            // Telecom needs an answer within a few seconds: if scoring fails, let the call through and say so.
            app.vigil.security.core.CrashReporter.recordCaught("VigilCallScreeningService", t)
            runCatching { respondToCall(details, CallResponse.Builder().build()) }
            runCatching { EventLog.add(EventKind.CALL, Severity.LOW, "Call could not be screened", t.message ?: t.javaClass.simpleName) }
        }
    }

    private fun screen(details: Call.Details) {
        if (details.callDirection != Call.Details.DIRECTION_INCOMING) { respondToCall(details, CallResponse.Builder().build()); return }
        if (!Prefs.callScreening) { respondToCall(details, CallResponse.Builder().build()); return }
        val number = details.handle?.schemeSpecificPart
        val hidden = details.handlePresentation != android.telecom.TelecomManager.PRESENTATION_ALLOWED
        // Carrier / CNAM display name when available (Android may expose via CallerDisplayName)
        val cnam = runCatching {
            @Suppress("DEPRECATION")
            details.callerDisplayName?.takeIf { it.isNotBlank() }
        }.getOrNull()
        val local = NumberIntel.assess(this, number, hidden)
        val nameV = NameAndSpamDetector.assessName(cnam)
        // Caller ID: ask the Vigil community directory about unknown numbers (only the number is sent; contacts never are).
        val info = if (Prefs.callerIdOnline && !number.isNullOrBlank() && !local.inContacts && !hidden)
            runCatching { app.vigil.security.callerid.CallerId.lookupBlocking(this, number, fast = true) }.getOrNull() else null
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
        info?.name?.let { reportedName ->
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
                    reasons.add(0, when {
                        info.spamReports > 0 -> "Reported as spam by ${info.spamReports} Vigil users" + (info.category?.let { " ($it)" } ?: "")
                        info.fccComplaints > 0 -> "${info.fccComplaints} people reported this number to the FCC as a robocaller"
                        else -> "Known spam number"
                    })
                    if (sev < Severity.CRITICAL) sev = Severity.CRITICAL
                    score = maxOf(score, 0.9f)
                }
                info.isSuspicious -> {
                    reasons.add(0, if (info.fccComplaints > 0) "${info.fccComplaints} FCC robocall complaints about this number" else "Reported by other Vigil users as possibly spam")
                    if (sev < Severity.MEDIUM) sev = Severity.MEDIUM
                    score = maxOf(score, 0.5f)
                }
            }
        }
        // The carrier's own check of the caller ID (STIR/SHAKEN, Android 11+). FAILED is proof the number shown is faked,
        // which is how voice-clone scams make a call look like it comes from family.
        if (!hidden && android.os.Build.VERSION.SDK_INT >= 30 &&
            runCatching { details.callerNumberVerificationStatus }.getOrNull() == android.telecom.Connection.VERIFICATION_STATUS_FAILED) {
            reasons.add(0, if (local.inContacts) "Your carrier says this call is NOT really from your saved contact: someone is faking their number. Voice-clone scams start this way."
                else "Your carrier says this caller ID is fake (the number shown was spoofed)")
            if (sev < Severity.HIGH) sev = Severity.HIGH
        }
        val v = local.copy(severity = sev, reasons = reasons, score = score)
        // A number you (or your organization) blocked is always rejected, silently. Other calls are only
        // auto-rejected when you turned that on.
        val blockedByYou = NumberIntel.isBlocked(number)
        val reject = blockedByYou || (Prefs.autoRejectHighRisk && v.severity >= Severity.CRITICAL)
        // Bank pause: a hidden number, and any proof against the caller, only exist here.
        if (!reject) runCatching { app.vigil.security.guardian.CallWatch.onScreened(v.number, hidden, local.inContacts, v.severity, v.reasons.firstOrNull()) }
        val resp = CallResponse.Builder()
            .setDisallowCall(reject)
            .setRejectCall(reject)
            .setSkipNotification(blockedByYou)
            .setSkipCallLog(false)
            .build()
        respondToCall(details, resp)
        if (blockedByYou) {
            EventLog.add(EventKind.CALL, Severity.INFO, "Blocked a call from a number on your block list", v.reasons.joinToString("\n"), v.number, v.score)
            return
        }
        if (v.severity >= Severity.MEDIUM) {
            val e = EventLog.add(EventKind.CALL, v.severity, if (reject) "Blocked scam-pattern call" else "Suspicious incoming call", v.reasons.joinToString("\n"), v.number, v.score, v.reasons)
            val who = info?.name?.let { "$it · " } ?: ""
            Notifier.alert(this, if (reject) "Vigil blocked a call" else "Caution: suspicious call", "$who${v.number.ifBlank { "Hidden number" }} — ${v.reasons.first()}", v.severity, route = app.vigil.security.proof.ProofStore.route(e), bridgeTag = if (reject) null else app.vigil.security.watch.WatchBridge.BRIDGE_TAG_CALL)
            // Scam call warning on a Wear OS watch running Vigil (Premium), with a Decline button.
            if (!reject) app.vigil.security.watch.WatchBridge.callWarning(this, v.number.ifBlank { "Hidden number" },
                if (v.severity >= Severity.HIGH) "Likely scam call" else "Possible spam call", v.reasons.firstOrNull().orEmpty())
        } else {
            EventLog.add(EventKind.CALL, Severity.INFO, "Incoming call screened", v.reasons.joinToString(", "), v.number, v.score)
        }
        // Truecaller-style caller card over the ringing screen (falls back to a notification without overlay permission).
        if (!reject && !local.inContacts && !number.isNullOrBlank() && !hidden) {
            val ov = app.vigil.security.callerid.CallerIdOverlay
            val hint = app.vigil.security.callerid.CallerId.localHint(number).orEmpty()
            val title = when {
                v.severity >= Severity.HIGH -> "⚠ Likely scam"
                info?.name != null -> info.name
                v.severity >= Severity.MEDIUM -> "Possible spam"
                else -> "Unknown caller"
            }
            val sub = listOfNotNull(number, hint.ifBlank { null }).joinToString(" · ")
            val detail = when {
                v.severity >= Severity.MEDIUM -> v.reasons.firstOrNull().orEmpty()
                info != null -> listOfNotNull(info.detail().ifBlank { null }, v.note).joinToString("\n")
                else -> v.note.orEmpty()
            }
            val level = when { v.severity >= Severity.HIGH -> "spam"; v.severity >= Severity.MEDIUM -> "suspicious"; info?.verified == true -> "verified"; else -> "info" }
            if (ov.canShow(this)) ov.show(this, title, sub, detail, level)
            // Without the overlay, only a NAME is worth a notification; "Incoming: Unknown caller" is noise.
            else if (v.severity < Severity.MEDIUM && info?.name != null) Notifier.alert(this, if (info.verified) "Verified: $title" else "Incoming: $title", listOf(sub, detail).filter { it.isNotBlank() }.joinToString(" — "), Severity.INFO, route = "callerid")
        }
    }
}
