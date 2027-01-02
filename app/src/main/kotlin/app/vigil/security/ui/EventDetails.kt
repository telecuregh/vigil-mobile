@file:OptIn(androidx.compose.foundation.layout.ExperimentalLayoutApi::class)

package app.vigil.security.ui

import app.vigil.security.core.isThreat
import app.vigil.security.i18n.shownDetail
import app.vigil.security.i18n.tr
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import app.vigil.security.i18n.Text
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import app.vigil.security.core.EventKind
import app.vigil.security.core.EventLog
import app.vigil.security.core.SecurityEvent
import app.vigil.security.core.Severity
import app.vigil.security.screening.NumberIntel
import java.text.DateFormat
import java.util.Date

/** Lets any screen ask the app to open another screen (handled in Root). */
object EventNav { val request = mutableStateOf<String?>(null) }

/** Remote-help records carry the tag "remote". Message screening uses the same word for a scam pattern, so the kind is checked too. */
private fun isRemoteHelp(e: SecurityEvent) = e.kind == EventKind.SECURITY && "remote" in e.tags

private fun plainMeaning(e: SecurityEvent): String = when {
    "story" in e.tags -> "ShieldLark grouped related signals. Review their order before assuming they have the same cause."
    "command-refused" in e.tags -> "A command arrived from your organization's console and this phone did not carry it out. The reason is below. If you were expecting it, ask your administrator to send it again."
    "command" in e.tags -> "Your organization's console sent this phone a command. What the phone did with it is below. If you did not expect it, ask your administrator. Open Organization to see how this phone is managed."
    isRemoteHelp(e) -> when {
        "remote:blocked" in e.tags -> "A phone tried to connect to this one with nobody here to approve it, and ShieldLark refused. Open Remote help to see which phones may connect, and switch off any you do not know."
        "remote:notice" in e.tags -> "ShieldLark ended a remote connection because it could not keep the notice on screen that shows someone is connected. Open Remote help to check which phones may connect."
        else -> "This is a record of unattended access to this phone from a phone you approved. Open Remote help to see or change which phones may connect."
    }
    "payee:verified" in e.tags -> "You called the number you had saved and the request was real."
    "payee" in e.tags -> "A message asked you to pay somewhere new, or said a number or account changed. Call the person on the number you saved before the message arrived, not a number from the message. Open Trusted payees to see who to call."
    "drift" in e.tags -> "Something on this phone changed since ShieldLark learned what is normal here. Open Change Watch and say whether it was you."
    e.severity >= Severity.MEDIUM -> app.vigil.security.i18n.tr(e.basis.guidance)
    else -> meaningByKind(e)
}

private fun meaningByKind(e: SecurityEvent): String = if (e.severity < Severity.MEDIUM && app.vigil.security.ml.ScamAnalyzer.TAG_TWICE in e.tags)
    "It reads very much like known scams, but ShieldLark could not prove it. Check with the sender another way before you do what it asks."
    else if (e.severity < Severity.MEDIUM && app.vigil.security.ml.ScamAnalyzer.TAG_PART in e.tags) "This message is very long and ShieldLark read only part of it. Be careful with anything it asks you to do."
    else "Details recorded by ShieldLark."

/** Where to go to act on this kind of event. */
/** Opens the place an alert is about: the feature's screen, or the live map centered on the tracker it's about. */
fun openEvent(e: SecurityEvent) {
    val (route, _) = routeFor(e) ?: ("log" to "")
    if (route == "tracker_map" && e.source.isNotBlank()) app.vigil.security.ui.screens.TrackerMapFocus.mac.value = e.source
    EventNav.request.value = route
}

private fun routeFor(e: SecurityEvent): Pair<String, String>? = when {
    "story" in e.tags -> "incidents" to "Open Attack stories"
    "command" in e.tags && app.vigil.security.edition.Edition.FULL -> "org" to "Open Organization"
    isRemoteHelp(e) -> "remotehelp" to "Open Remote help"
    "payee" in e.tags -> "payment" to "Open Trusted payees"
    "drift" in e.tags -> "baseline" to "Open Change Watch"
    "receipt" in e.tags -> "receipt" to "Open Receipt checker"
    "cell" in e.tags -> "cell_guard" to "Open Cell Guard"
    "drone" in e.tags -> "drone_watch" to "Open Drone Watch"
    "tracker" in e.tags && e.source.isNotBlank() -> "tracker_map" to "Show it on the map"
    e.kind == EventKind.UPDATE -> "updates" to "Open Updates"
    e.kind == EventKind.CALL -> "callerid" to "Look up in Caller ID"
    e.kind == EventKind.SMS || e.kind == EventKind.MESSAGE -> "screening" to "Open Message screening"
    e.kind == EventKind.EMAIL -> "email" to "Open Email protection"
    e.kind == EventKind.LINK -> "links" to "Open Link checker"
    e.kind == EventKind.RADAR || e.kind == EventKind.PERMISSION -> "threat_radar" to "Open Threat Radar"
    e.kind == EventKind.OVERLAY -> "privacy" to "Review apps"
    e.kind == EventKind.IDENTITY -> "breach" to "Open Breach check"
    e.kind == EventKind.DEEPFAKE -> "deepfake" to "Open Voice-clone check"
    e.kind == EventKind.HONEYPOT -> "honeypot" to "Open Honeypot"
    e.kind == EventKind.RANSOMWARE -> "ransomware" to "Open Ransomware shield"
    e.kind == EventKind.FAMILY -> if (app.vigil.security.edition.Edition.FULL) "family_location" to "Open the family map" else "driving" to "Open Driving safety"
    e.kind == EventKind.PARENTAL -> "parental" to "Open Parental controls"
    e.kind == EventKind.BEHAVIORAL -> "behavioral" to "Open Behavior lock"
    e.kind == EventKind.SOS -> "sos" to "Open SOS"
    e.kind == EventKind.NETWORK -> "vpn" to "Open VPN"
    else -> null
}

internal fun looksLikePhone(s: String) = app.vigil.security.screening.PhoneNumbers.canBlock(s)

@Composable
fun EventDetailDialog(e: SecurityEvent, onClose: () -> Unit) {
    val ctx = LocalContext.current
    // A flagged email, text or chat message opens as what it is: the whole message, marked, with the investigation under it.
    if (e.severity >= Severity.MEDIUM && e.isThreat && e.kind in setOf(EventKind.EMAIL, EventKind.SMS, EventKind.MESSAGE)) {
        LaunchedEffect(e.id) { EventNav.request.value = app.vigil.security.proof.ProofStore.route(e); onClose() }
        return
    }
    var blocked by remember(e.id) { mutableStateOf(looksLikePhone(e.source) && NumberIntel.normalize(e.source) in NumberIntel.blocklist()) }
    var copied by remember(e.id) { mutableStateOf(false) }
    val reason = if (e.isThreat && e.severity >= Severity.MEDIUM) app.vigil.security.i18n.tr(e.basis.label) else null
    val full = buildString {
        appendLine(e.title)
        if (reason != null) appendLine(reason + " · " + plainMeaning(e))
        if (e.source.isNotBlank()) appendLine("From: ${e.source}")
        appendLine(DateFormat.getDateTimeInstance(DateFormat.MEDIUM, DateFormat.SHORT).format(Date(e.ts)))
        if (e.detail.isNotBlank()) { appendLine(); appendLine(shownDetail(e)) }
    }
    AlertDialog(
        properties = androidx.compose.ui.window.DialogProperties(securePolicy = androidx.compose.ui.window.SecureFlagPolicy.SecureOn),
        onDismissRequest = onClose,
        confirmButton = { TextButton(onClose) { Text("Close") } },
        dismissButton = {
            TextButton({ Thread { runCatching { EventLog.dismiss(e.id) } }.start(); onClose() }) { Text("Dismiss alert") }
        },
        title = { Text(e.title, fontWeight = FontWeight.Bold) },
        text = {
            Column(Modifier.verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    SeverityChip(e.severity)
                    Text(DateFormat.getDateTimeInstance(DateFormat.MEDIUM, DateFormat.SHORT).format(Date(e.ts)),
                        style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                }
                if (e.source.isNotBlank()) Text("From: ${e.source}", style = MaterialTheme.typography.bodyMedium, fontWeight = FontWeight.Medium)

                Text(reason ?: "What this means", fontWeight = FontWeight.SemiBold)
                Text(plainMeaning(e), style = MaterialTheme.typography.bodyMedium)

                if (e.detail.isNotBlank()) {
                    Text("What ShieldLark observed", fontWeight = FontWeight.SemiBold)
                    e.detail.lines().filter { it.isNotBlank() }.take(20).forEach { Text("• " + shownDetail(e, it), style = MaterialTheme.typography.bodySmall) }
                }
                if (e.score > 0f) Text(app.vigil.security.i18n.tr("Risk score") + " " + (e.score * 100).toInt().coerceIn(0, 100) + "/100", style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)

                Spacer(Modifier.height(4.dp))
                if (e.severity >= Severity.MEDIUM && e.isThreat) Button({ EventNav.request.value = app.vigil.security.proof.ProofStore.route(e); onClose() }, Modifier.fillMaxWidth()) { Text("Review evidence") }
                routeFor(e)?.let { (route, label) ->
                    OutlinedButton({ openEvent(e); onClose() }, Modifier.fillMaxWidth()) { Text(label) }
                }
                if (looksLikePhone(e.source)) OutlinedButton({
                    if (blocked) NumberIntel.unblock(e.source) else NumberIntel.block(e.source); blocked = !blocked
                }, Modifier.fillMaxWidth()) { Text(if (blocked) "Unblock this number" else "Block this number") }
                if (looksLikePhone(e.source) && blocked) {
                    Text("ShieldLark now rejects every call from this number. Android only lets your phone's own Messages app block texts, so add it there too.",
                        style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    TextButton({
                        (ctx.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager).setPrimaryClip(ClipData.newPlainText("Number", e.source))
                        runCatching { ctx.startActivity(ctx.getSystemService(android.telecom.TelecomManager::class.java).createManageBlockedNumbersIntent().addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)) }
                    }) { Text("Block texts too (number copied)") }
                }
                FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                    OutlinedButton({
                        (ctx.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager).setPrimaryClip(ClipData.newPlainText("ShieldLark alert", tr(full))); copied = true
                    }) { Text(if (copied) "Copied" else "Copy") }
                    OutlinedButton({
                        runCatching {
                            ctx.startActivity(Intent.createChooser(Intent(Intent.ACTION_SEND).setType("text/plain")
                                .putExtra(Intent.EXTRA_TEXT, tr("ShieldLark alert:\n$full")), tr("Share alert")).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
                        }
                    }) { Text("Share") }
                }
            }
        }
    )
}
