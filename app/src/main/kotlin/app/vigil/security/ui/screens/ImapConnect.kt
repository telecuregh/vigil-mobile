@file:OptIn(androidx.compose.foundation.layout.ExperimentalLayoutApi::class)

package app.vigil.security.ui.screens

import app.vigil.security.i18n.raw
import androidx.compose.foundation.layout.*
import androidx.compose.material3.*
import app.vigil.security.i18n.Text
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import app.vigil.security.email.ImapMail
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import app.vigil.security.ui.announced

/** Connect any mailbox with an app password (no Google/Microsoft approval needed). */
@Composable
fun ImapConnectCard(offer: String = "", onChanged: () -> Unit) {
    val ctx = LocalContext.current
    val scope = rememberCoroutineScope()
    var accounts by remember { mutableStateOf(ImapMail.accounts(ctx)) }
    var email by remember { mutableStateOf("") }
    var pass by remember { mutableStateOf("") }
    var host by remember { mutableStateOf("") }
    var busy by remember { mutableStateOf(false) }
    var error by remember { mutableStateOf<String?>(null) }
    var open by remember { mutableStateOf(false) }
    // Google would not let this account in the other way: the form opens with its address filled in.
    LaunchedEffect(offer) { if (offer.isNotBlank()) { email = offer; open = true } }

    Column(Modifier.fillMaxWidth(), verticalArrangement = Arrangement.spacedBy(6.dp)) {
        Text("Any email (app password)", fontWeight = androidx.compose.ui.text.font.FontWeight.Medium)
        accounts.forEach { a ->
            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = androidx.compose.ui.Alignment.CenterVertically) {
                Column(Modifier.weight(1f)) {
                    Text(raw(a.email), style = MaterialTheme.typography.bodyMedium)
                    if (app.vigil.security.email.MailSignIn.isLapsed(ctx, a.email)) Text(SIGN_IN_ENDED, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.error)
                }
                TextButton({ ImapMail.remove(ctx, a.email); scope.launch(Dispatchers.IO) { app.vigil.security.email.memory.MailStore.get(ctx).forget(a.email) }; accounts = ImapMail.accounts(ctx); onChanged() }) { Text("Disconnect") }
            }
        }
        if (!open) {
            OutlinedButton({ open = true }, Modifier.fillMaxWidth()) { Text(if (accounts.isEmpty()) "Connect with an app password" else "Add another mailbox") }
        } else {
            OutlinedTextField(email, { email = it; error = null }, label = { Text("Email address") }, singleLine = true, modifier = Modifier.fillMaxWidth())
            OutlinedTextField(pass, { pass = it; error = null }, label = { Text("App password") }, singleLine = true,
                visualTransformation = PasswordVisualTransformation(), modifier = Modifier.fillMaxWidth())
            if (email.contains('@') && ImapMail.hostFor(email).let { it.startsWith("imap.") && !listOf("gmail", "yahoo", "me.com", "aol").any { k -> it.contains(k) } })
                OutlinedTextField(host, { host = it }, label = { Text("Mail server (optional)") }, placeholder = { Text(raw(ImapMail.hostFor(email))) }, singleLine = true, modifier = Modifier.fillMaxWidth())
            if (email.contains('@')) {
                Text(ImapMail.helpFor(email), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                fun open(u: String) = runCatching {
                    ctx.startActivity(android.content.Intent(android.content.Intent.ACTION_VIEW, android.net.Uri.parse(u)).addFlags(android.content.Intent.FLAG_ACTIVITY_NEW_TASK))
                }
                FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                    ImapMail.twoStepUrl(email)?.let { u -> OutlinedButton({ open(u) }) { Text("Turn on 2-Step") } }
                    ImapMail.appPasswordUrl(email)?.let { u -> Button({ open(u) }) { Text("Get app password") } }
                }
            }
            error?.let { Text(it, modifier = Modifier.announced(), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.error) }
            Button({
                busy = true; error = null
                scope.launch {
                    val r = withContext(Dispatchers.IO) { ImapMail.connect(ctx, email, pass, host) }
                    busy = false
                    if (r == null) { pass = ""; email = ""; host = ""; open = false; accounts = ImapMail.accounts(ctx); onChanged() } else error = r
                }
            }, Modifier.fillMaxWidth(), enabled = !busy && email.contains('@') && pass.length >= 6) { Text(if (busy) "Checking..." else "Connect") }
            Text("Read-only. Mail is scanned on your phone and never uploaded. The password is stored encrypted on this device.", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
    }
}
