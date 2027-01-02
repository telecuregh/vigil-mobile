@file:OptIn(androidx.compose.foundation.layout.ExperimentalLayoutApi::class)

package app.vigil.security.ui.screens

import android.content.Context
import android.content.Intent
import android.net.Uri
import androidx.compose.foundation.layout.*
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.semantics.clearAndSetSemantics
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import app.vigil.security.core.EventKind
import app.vigil.security.core.Prefs
import app.vigil.security.core.SecurityEvent
import app.vigil.security.core.Severity
import app.vigil.security.i18n.Icon
import app.vigil.security.i18n.Text
import app.vigil.security.i18n.raw
import app.vigil.security.i18n.tr
import app.vigil.security.proof.CaseFile
import app.vigil.security.proof.Decision
import app.vigil.security.proof.RiskScore
import app.vigil.security.ui.EventNav
import app.vigil.security.ui.SectionCard
import app.vigil.security.ui.announced
import app.vigil.security.ui.asHeading
import app.vigil.security.ui.theme.color

/** The answer first: a number, what to do, and why. Color never stands alone; the word and the icon say the same. */
@Composable
fun RiskCardView(c: CaseFile, showActionScore: Boolean = true) {
    val k = remember(c) { RiskScore.card(c) }
    val tone = when (k.decision) { Decision.BLOCK -> Severity.CRITICAL.color(); Decision.VERIFY -> Severity.HIGH.color(); Decision.WARN -> Severity.MEDIUM.color(); Decision.ALLOW -> Severity.INFO.color() }
    val word = when (k.decision) { Decision.BLOCK -> "Do not act on this"; Decision.VERIFY -> "Verify first"; Decision.WARN -> "Take care"; Decision.ALLOW -> "Nothing found against it" }
    val icon = when (k.decision) { Decision.BLOCK -> Icons.Outlined.Block; Decision.VERIFY -> Icons.Outlined.Search; Decision.WARN -> Icons.Outlined.Warning; Decision.ALLOW -> Icons.Outlined.Check }
    SectionCard {
        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(12.dp)) {
            Icon(icon, contentDescription = null, tint = tone, modifier = Modifier.size(32.dp))
            Text(word, Modifier.weight(1f).asHeading().announced(k.decision >= Decision.VERIFY), style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.Bold, color = tone)
        }
        if (k.decision == Decision.ALLOW) Text("This does not guarantee safety.", style = MaterialTheme.typography.bodySmall)
        else {
            Part(c.basis?.let { tr(it.label) } ?: "Main reason", k.saw)
        }
        Part("Safe next step", k.next, strong = true)
        var details by remember(c) { mutableStateOf(false) }
        if (showActionScore || k.decision != Decision.ALLOW) TextButton({ details = !details }) {
            Text(if (details) "Hide assessment" else "How ShieldLark assessed this")
        }
        if (details && showActionScore) {
            Text("A higher score calls for more caution.", style = MaterialTheme.typography.bodySmall)
            val said = tr("Risk score") + " ${k.score} " + tr("of 100")
            Column(Modifier.fillMaxWidth().clearAndSetSemantics { contentDescription = said }) {
                Text(raw(said), style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold)
                LinearProgressIndicator({ k.score / 100f }, Modifier.fillMaxWidth().padding(top = 6.dp).height(8.dp), color = tone, trackColor = MaterialTheme.colorScheme.outlineVariant, drawStopIndicator = {})
            }
        }
        if (details && k.decision != Decision.ALLOW) {
            c.basis?.takeIf { it.guidance != k.next }?.let { Part("What this means", tr(it.guidance)) }
            if (k.why.isNotBlank()) Part("Why it is risky", k.why)
            if (k.wants.isNotBlank()) Part("Possible request", k.wants)
        }
    }
}

@Composable
private fun Part(label: String, text: String, strong: Boolean = false) = Column(Modifier.fillMaxWidth()) {
    Text(label, style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
    Text(text, style = MaterialTheme.typography.bodyLarge, fontWeight = if (strong) FontWeight.SemiBold else null)
}

private fun Context.open(i: Intent): Boolean = runCatching { startActivity(i.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)) }.isSuccess

/** One tap each. Every button opens the right place; the call, the report and the delete are the person's own tap there. */
@Composable
fun QuickActions(e: SecurityEvent, c: CaseFile) {
    val ctx = LocalContext.current
    var pick by remember { mutableStateOf(false) }
    var failed by remember { mutableStateOf("") }
    val people = remember { Prefs.sosContacts.sorted() }
    fun dial(n: String) { failed = if (ctx.open(Intent(Intent.ACTION_DIAL, Uri.fromParts("tel", n, null)))) "" else "No app on this phone can open that." }
    SectionCard("What you can do now") {
        FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            Button({ when (people.size) { 0 -> EventNav.request.value = "sos"; 1 -> dial(people[0]); else -> pick = !pick } }) { Text(if (people.isEmpty()) "Add someone you trust" else "Call someone you trust") }
            if (e.kind == EventKind.SMS && c.text.isNotBlank()) OutlinedButton({
                failed = if (ctx.open(Intent(Intent.ACTION_SENDTO, Uri.fromParts("smsto", "7726", null)).putExtra("sms_body", c.text.take(1_000)))) "" else "No app on this phone can open that."
            }) { Text("Report the text to your carrier") }
            OutlinedButton({ failed = if (ctx.open(Intent(Intent.ACTION_VIEW, Uri.parse("https://reportfraud.ftc.gov/")))) "" else "No app on this phone can open that." }) { Text("Report to the FTC") }
            if (e.kind == EventKind.SMS && e.source.any(Char::isDigit) && e.source.none(Char::isLetter)) OutlinedButton({
                failed = if (ctx.open(Intent(Intent.ACTION_SENDTO, Uri.fromParts("smsto", e.source, null)))) "" else "No app on this phone can open that."
            }) { Text("Open the text to delete it") }
            OutlinedButton({ EventNav.request.value = "codeword" }) { Text("Family code word") }
        }
        if (pick) people.forEach { n -> TextButton({ dial(n) }) { Text(raw(n)) } }
        if (e.kind == EventKind.SMS) Text("The carrier report opens in your texting app with the words filled in. Nothing is sent until you tap Send. Only your texting app can delete a text.", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        if (failed.isNotEmpty()) Text(failed, Modifier.announced(), color = MaterialTheme.colorScheme.error)
    }
}
