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
    "story" in e.tags -> "Several warning signs on this phone belong together, so Vigil counts them as one attack. Open Attack stories to see what happened, in order, and what to do now."
    "command-refused" in e.tags -> "A command arrived from your organization's console and this phone did not carry it out. The reason is below. If you were expecting it, ask your administrator to send it again."
    "command" in e.tags -> "Your organization's console sent this phone a command. What the phone did with it is below. If you did not expect it, ask your administrator. Open Organization to see how this phone is managed."
    isRemoteHelp(e) -> when {
        "remote:blocked" in e.tags -> "A phone tried to connect to this one with nobody here to approve it, and Vigil refused. Open Remote help to see which phones may connect, and switch off any you do not know."
        "remote:notice" in e.tags -> "Vigil ended a remote connection because it could not keep the notice on screen that shows someone is connected. Open Remote help to check which phones may connect."
        else -> "This is a record of unattended access to this phone from a phone you approved. Open Remote help to see or change which phones may connect."
    }
    "payee:verified" in e.tags -> "You called the number you had saved and the request was real."
    "payee" in e.tags -> "A message asked you to pay somewhere new, or said a number or account changed. Call the person on the number you saved before the message arrived, not a number from the message. Open Trusted payees to see who to call."
    "drift" in e.tags -> "Something on this phone changed since Vigil learned what is normal here. Open Change Watch and say whether it was you."
    e.kind == EventKind.EMAIL && e.severity >= Severity.MEDIUM -> meaningByKind(e) + " " + if ("ai" in e.tags) "Found by: Vigil's AI." else "Found by: Vigil's rules, not the AI."
    else -> meaningByKind(e)
}

private fun meaningByKind(e: SecurityEvent): String = if (e.severity < Severity.MEDIUM && app.vigil.security.ml.ScamAnalyzer.TAG_TWICE in e.tags)
    "It reads very much like known scams, but Vigil could not prove it. Check with the sender another way before you do what it asks."
    else if (e.severity < Severity.MEDIUM && app.vigil.security.ml.ScamAnalyzer.TAG_PART in e.tags) "This message is very long and Vigil read only part of it. Be careful with anything it asks you to do."
    else when (e.kind) {
    EventKind.CALL -> "Vigil checked this call. " + if (e.severity >= Severity.MEDIUM) "The number or call pattern matches scam calls. Don't share codes, passwords or payment details, and don't call back numbers they give you." else "Nothing risky was found."
    EventKind.SMS, EventKind.MESSAGE -> if (e.severity >= Severity.MEDIUM) "This message has signs of a scam (urgent wording, money requests, suspicious links or numbers). Don't reply, click links or send money. If it claims to be your bank or a company, contact them using the number on their official website." else "Vigil checked this message and found nothing risky."
    EventKind.EMAIL -> if (e.severity >= Severity.HIGH) "This email looks like phishing or a fake invoice. Don't click links, open attachments or call numbers in it. Check your real account by typing the company's website yourself."
        else if (e.severity == Severity.MEDIUM) "Vigil is not calling this email a scam. One thing in it is worth a look, shown below. If you know the sender and expected it, tap Not a scam." else "Vigil checked this email and found nothing risky."
    EventKind.LINK -> "Vigil checked this link. " + if (e.severity >= Severity.MEDIUM) "It looks dangerous (phishing, malware or a fake site). Don't open it or enter any passwords." else "It looks safe."
    EventKind.OVERLAY -> "Another app drew a window on top of a sensitive app. That is how screen-overlay malware steals passwords. Check which app did it and remove it if you don't trust it."
    EventKind.RADAR, EventKind.PERMISSION -> "Vigil found an app or device that could be used to track or spy on you. Open Threat Radar to see it and turn off its permissions or uninstall it."
    EventKind.NETWORK -> "Vigil saw a risk on your Wi-Fi or mobile network. Avoid logging in to accounts on this network, or turn on the VPN."
    EventKind.IDENTITY -> "Your details may have appeared in a data breach. Change that password and turn on 2-step verification."
    EventKind.DEEPFAKE -> "The voice on this call may be AI-generated or cloned. Hang up and call the person back on a number you already know."
    EventKind.HONEYPOT -> "A decoy that Vigil planted was touched, which suggests an app is snooping on your data."
    EventKind.RANSOMWARE -> "Vigil saw behavior that looks like ransomware (mass file changes). Disconnect from the internet and review recent apps."
    else -> "Details recorded by Vigil."
}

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

internal fun looksLikePhone(s: String) = s.count { it.isDigit() } >= 7 && s.all { it.isDigit() || it in "+-() ." }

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
    val full = buildString {
        appendLine(e.title)
        if (e.source.isNotBlank()) appendLine("From: ${e.source}")
        appendLine(DateFormat.getDateTimeInstance(DateFormat.MEDIUM, DateFormat.SHORT).format(Date(e.ts)))
        if (e.detail.isNotBlank()) { appendLine(); appendLine(shownDetail(e)) }
    }
    AlertDialog(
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

                Text("What this means", fontWeight = FontWeight.SemiBold)
                Text(plainMeaning(e), style = MaterialTheme.typography.bodyMedium)

                if (e.detail.isNotBlank()) {
                    Text("Why Vigil flagged it", fontWeight = FontWeight.SemiBold)
                    e.detail.lines().filter { it.isNotBlank() }.take(20).forEach { Text("• " + shownDetail(e, it), style = MaterialTheme.typography.bodySmall) }
                }
                if (e.score > 0f) Text("Risk score: ${(e.score * 100).toInt()}%", style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)

                Spacer(Modifier.height(4.dp))
                if (e.severity >= Severity.MEDIUM && e.isThreat) Button({ EventNav.request.value = app.vigil.security.proof.ProofStore.route(e); onClose() }, Modifier.fillMaxWidth()) { Text("Show me the proof") }
                routeFor(e)?.let { (route, label) ->
                    OutlinedButton({ openEvent(e); onClose() }, Modifier.fillMaxWidth()) { Text(label) }
                }
                if (looksLikePhone(e.source)) OutlinedButton({
                    if (blocked) NumberIntel.unblock(e.source) else NumberIntel.block(e.source); blocked = !blocked
                }, Modifier.fillMaxWidth()) { Text(if (blocked) "Unblock this number" else "Block this number") }
                if (looksLikePhone(e.source) && blocked) {
                    Text("Vigil now rejects every call from this number. Android only lets your phone's own Messages app block texts, so add it there too.",
                        style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    TextButton({
                        (ctx.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager).setPrimaryClip(ClipData.newPlainText("Number", e.source))
                        runCatching { ctx.startActivity(ctx.getSystemService(android.telecom.TelecomManager::class.java).createManageBlockedNumbersIntent().addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)) }
                    }) { Text("Block texts too (number copied)") }
                }
                FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                    OutlinedButton({
                        (ctx.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager).setPrimaryClip(ClipData.newPlainText("Vigil alert", tr(full))); copied = true
                    }) { Text(if (copied) "Copied" else "Copy") }
                    OutlinedButton({
                        runCatching {
                            ctx.startActivity(Intent.createChooser(Intent(Intent.ACTION_SEND).setType("text/plain")
                                .putExtra(Intent.EXTRA_TEXT, tr("Vigil alert:\n$full")), tr("Share alert")).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
                        }
                    }) { Text("Share") }
                }
            }
        }
    )
}
