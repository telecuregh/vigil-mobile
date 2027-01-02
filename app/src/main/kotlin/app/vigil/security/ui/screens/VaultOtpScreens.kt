@file:OptIn(ExperimentalMaterial3Api::class)

package app.vigil.security.ui.screens

import app.vigil.security.i18n.tr
import app.vigil.security.i18n.raw
import androidx.activity.compose.BackHandler
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.aspectRatio
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.QrCodeScanner
import androidx.compose.material.icons.outlined.QrCode2
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.Checkbox
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.HorizontalDivider
import app.vigil.security.i18n.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.ListItem
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import app.vigil.security.i18n.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.FilterQuality
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import androidx.compose.ui.window.SecureFlagPolicy
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.LifecycleEventEffect
import app.vigil.security.vault.OtpLogin
import app.vigil.security.vault.OtpMigration
import app.vigil.security.vault.OtpQr
import app.vigil.security.vault.OtpScan
import app.vigil.security.vault.OtpUri
import app.vigil.security.vault.TotpManager
import kotlinx.coroutines.delay
import app.vigil.security.ui.roomyLines
import androidx.compose.ui.semantics.Role
import androidx.compose.foundation.layout.heightIn
import app.vigil.security.ui.toggleRow
import app.vigil.security.ui.asHeading

// ════════════════════════════════════════════════════════════════════════════════
//  AUTHENTICATOR CODES IN THE VAULT: the pieces VaultScreen.kt puts on its screens.
//  Scanning, choosing accounts from a Google Authenticator export, and showing a
//  code as a QR for another phone. Parsing and decisions are in vault/Otp*.kt.
// ════════════════════════════════════════════════════════════════════════════════

/** How long a setup QR code stays on screen before it closes by itself. */
private const val QR_SHOW_MS = 60_000L

/**
 * The authenticator part of the login form: the key field, what Vigil makes of it, and the scan button.
 * The field uses the password keyboard so the keyboard app does not learn or suggest the key; the text itself stays
 * readable, as it was, so a key typed by hand can be checked against the site.
 */
@Composable
internal fun VaultOtpField(fields: MutableMap<String, String>, onScan: () -> Unit) {
    val raw = fields[OtpLogin.FIELD].orEmpty()
    val entry = remember(raw) { if (raw.isBlank()) null else TotpManager.parseAny(raw) }
    val problem = remember(raw) { OtpScan.fieldProblem(raw) }

    OutlinedTextField(
        value = raw, onValueChange = { fields[OtpLogin.FIELD] = it },
        label = { Text("Authenticator setup key") },
        modifier = Modifier.fillMaxWidth().padding(vertical = 4.dp),
        singleLine = true, isError = problem != null,
        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password, autoCorrectEnabled = false),
        trailingIcon = { IconButton(onClick = onScan) { Icon(Icons.Filled.QrCodeScanner, "Scan QR code") } },
        supportingText = {
            Text(
                when {
                    problem != null -> problem
                    entry != null -> {
                        val who = listOf(entry.issuer, entry.account).filter { it.isNotBlank() }.joinToString(", ")
                        OtpScan.describe(entry) + if (who.isEmpty()) "" else " ($who)"
                    }
                    else -> "For sites that ask for a 6-digit code from an authenticator app. Scan the site's QR code, or paste its setup key."
                }
            )
        }
    )
    OutlinedButton(onClick = onScan, modifier = Modifier.fillMaxWidth()) {
        Icon(Icons.Filled.QrCodeScanner, null, Modifier.size(18.dp)); Spacer(Modifier.width(8.dp)); Text("Scan QR code")
    }
    Text(
        "The key is kept in your encrypted vault. It leaves this phone only if you turn on vault sync, and then only encrypted.",
        style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant,
        modifier = Modifier.padding(top = 4.dp)
    )
}

/** A plain message with one button, for a scan Vigil could not use. */
@Composable
internal fun VaultOtpNotice(title: String, message: String, onDismiss: () -> Unit) {
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(title) },
        text = { Text(message) },
        confirmButton = { TextButton(onClick = onDismiss) { Text("OK") } }
    )
}

/**
 * A scanned code fits one or more logins that are already in the vault. The person picks one, or makes a new login.
 * Nothing is saved until they choose; a login that already has a code asks once more before the old one is replaced.
 */
@Composable
internal fun VaultOtpAttachDialog(
    entry: TotpManager.TotpEntry,
    matches: List<OtpLogin.Match>,
    onAttach: (OtpLogin.Ref) -> Unit,
    onCreateNew: () -> Unit,
    onDismiss: () -> Unit,
) {
    var replace by remember { mutableStateOf<OtpLogin.Ref?>(null) }
    val codeName = listOf(entry.issuer, entry.account).filter { it.isNotBlank() }.joinToString(", ").ifEmpty { "this code" }

    val toReplace = replace
    if (toReplace != null) {
        AlertDialog(
            onDismissRequest = { replace = null },
            title = { Text("Replace the code?") },
            text = { Text("\"${toReplace.title}\" already has an authenticator code. If you replace it, ShieldLark stops making the old codes. Only do this if the site gave you this new QR code.") },
            confirmButton = { TextButton(onClick = { replace = null; onAttach(toReplace) }) { Text("Replace", color = MaterialTheme.colorScheme.error) } },
            dismissButton = { TextButton(onClick = { replace = null }) { Text("Cancel") } }
        )
        return
    }

    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("Add the code to a login?") },
        text = {
            Column(Modifier.verticalScroll(rememberScrollState())) {
                Text("You scanned the code for $codeName. You already have a login for this site.", style = MaterialTheme.typography.bodyMedium)
                Spacer(Modifier.height(8.dp))
                matches.forEach { m ->
                    val who = m.login.username.ifBlank { m.login.email }
                    ListItem(
                        headlineContent = { Text(raw(m.login.title), maxLines = roomyLines(1), overflow = TextOverflow.Ellipsis) },
                        supportingContent = {
                            Column {
                                if (who.isNotBlank()) Text(raw(who), maxLines = roomyLines(1), overflow = TextOverflow.Ellipsis)
                                if (m.login.hasCode) Text("Has a code already", color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.labelSmall)
                            }
                        },
                        modifier = Modifier.clickable(role = Role.Button) { if (m.login.hasCode) replace = m.login else onAttach(m.login) }
                    )
                    HorizontalDivider()
                }
                ListItem(
                    headlineContent = { Text("Create a new login", color = MaterialTheme.colorScheme.primary, fontWeight = FontWeight.Medium) },
                    supportingContent = { Text("Keep this code on its own") },
                    modifier = Modifier.clickable(role = Role.Button, onClick = onCreateNew)
                )
            }
        },
        confirmButton = {},
        dismissButton = { TextButton(onClick = onDismiss) { Text("Cancel") } }
    )
}

/**
 * The accounts found in a Google Authenticator export. The person ticks the ones to bring in; each becomes a login
 * with its code. Accounts Vigil can not generate codes for are listed with the reason and can not be ticked.
 * [alreadySaved] tells which accounts have their key in the vault already, so they start unticked.
 */
@Composable
internal fun VaultOtpImportScreen(
    session: OtpMigration.Session,
    alreadySaved: (OtpMigration.Account) -> Boolean,
    busy: Boolean,
    onScanNext: () -> Unit,
    onImport: (List<OtpMigration.Account>) -> Unit,
    onClose: () -> Unit,
) {
    val saved = remember(session) { session.accounts.filter(alreadySaved).mapTo(HashSet()) { it.key } }
    // Accounts start ticked, unless they can not be imported or their key is in the vault already.
    fun tickedByDefault(accounts: List<OtpMigration.Account>): Set<String> =
        accounts.filter { it.status == OtpMigration.Status.OK && it.key !in saved }.mapTo(HashSet()) { it.key }
    var selected by remember { mutableStateOf(tickedByDefault(session.accounts)) }
    var offered by remember { mutableStateOf<Set<String>>(session.accounts.mapTo(HashSet()) { it.key }) }
    var confirmLeave by remember { mutableStateOf(false) }

    // The same for accounts that arrive later, from the next QR code of a split export. Earlier choices are kept.
    LaunchedEffect(session) {
        val fresh = session.accounts.filter { it.key !in offered }
        if (fresh.isNotEmpty()) {
            selected = selected + tickedByDefault(fresh)
            offered = offered + fresh.map { it.key }
        }
    }

    val chosen = session.accounts.filter { it.key in selected && it.status == OtpMigration.Status.OK }
    fun leave() {
        if (busy) return
        if (chosen.isNotEmpty()) confirmLeave = true else onClose()
    }
    BackHandler { leave() }

    Scaffold(
        topBar = {
            TopAppBar(
                colors = app.vigil.security.ui.securityBarColors(),
                title = { Text("Import from Google Authenticator", modifier = Modifier.asHeading(), maxLines = roomyLines(1), overflow = TextOverflow.Ellipsis) },
                navigationIcon = { IconButton(onClick = { leave() }) { Icon(Icons.Filled.Close, "Close") } }
            )
        },
        bottomBar = {
            Surface(tonalElevation = 3.dp) {
                Button(
                    onClick = { onImport(chosen) },
                    enabled = chosen.isNotEmpty() && !busy,
                    // No navigation-bar padding: this screen sits above the app's own bottom bar, like the rest of the vault.
                    modifier = Modifier.fillMaxWidth().padding(16.dp).heightIn(min = 52.dp)
                ) {
                    if (busy) CircularProgressIndicator(Modifier.size(20.dp), strokeWidth = 2.dp)
                    else Text(
                        when (chosen.size) { 0 -> "Choose accounts to import"; 1 -> "Import 1 account"; else -> "Import ${chosen.size} accounts" },
                        fontWeight = FontWeight.SemiBold
                    )
                }
            }
        }
    ) { padding ->
        LazyColumn(Modifier.fillMaxSize().padding(padding)) {
            item {
                Column(Modifier.padding(horizontal = 16.dp, vertical = 8.dp)) {
                    Text(
                        "Choose the accounts to bring into ShieldLark. Each one becomes a login with its authenticator code. " +
                            "The keys go into your encrypted vault. They leave this phone only if you turn on vault sync, and then only encrypted.",
                        style = MaterialTheme.typography.bodyMedium
                    )
                    session.progress()?.let { line ->
                        Spacer(Modifier.height(12.dp))
                        Text(line, style = MaterialTheme.typography.bodyMedium, color = if (session.partsMissing > 0) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.onSurfaceVariant)
                    }
                    if (session.partsMissing > 0) {
                        Spacer(Modifier.height(8.dp))
                        OutlinedButton(onClick = onScanNext, enabled = !busy) {
                            Icon(Icons.Filled.QrCodeScanner, null, Modifier.size(18.dp)); Spacer(Modifier.width(8.dp)); Text("Scan the next QR code")
                        }
                    }
                }
                HorizontalDivider()
            }
            items(session.accounts, key = { it.key }) { a ->
                val importable = a.status == OtpMigration.Status.OK
                val checked = importable && a.key in selected
                val kind = remember(a.key) { a.toEntry()?.let { OtpScan.describe(it) } }
                fun toggle() { selected = if (a.key in selected) selected - a.key else selected + a.key }
                ListItem(
                    headlineContent = { Text(raw(a.title), maxLines = roomyLines(1), overflow = TextOverflow.Ellipsis, fontWeight = FontWeight.Medium) },
                    supportingContent = {
                        Column {
                            if (a.issuer.isNotBlank() && a.name.isNotBlank()) Text(raw(a.name), maxLines = roomyLines(1), overflow = TextOverflow.Ellipsis)
                            val refusal = a.refusal
                            when {
                                refusal != null -> Text(refusal, color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.labelSmall)
                                a.key in saved -> Text("Already in your vault. Tick it to add it again as a separate login.", style = MaterialTheme.typography.labelSmall)
                                kind != null -> Text(kind, style = MaterialTheme.typography.labelSmall)
                            }
                        }
                    },
                    leadingContent = { Checkbox(checked = checked, onCheckedChange = null, enabled = importable && !busy) },
                    modifier = Modifier.toggleRow(checked, enabled = importable && !busy, role = Role.Checkbox) { toggle() }
                )
            }
            item {
                HorizontalDivider()
                Text(
                    "Your codes also stay in Google Authenticator. Check that the codes work in ShieldLark before you remove them there.",
                    style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant,
                    modifier = Modifier.padding(16.dp)
                )
            }
        }
    }

    if (confirmLeave) {
        AlertDialog(
            onDismissRequest = { confirmLeave = false },
            title = { Text("Leave without importing?") },
            text = { Text("The accounts you scanned are not saved yet. If you leave now, you will need to scan the QR code again.") },
            confirmButton = { TextButton(onClick = { confirmLeave = false; onClose() }) { Text("Leave") } },
            dismissButton = { TextButton(onClick = { confirmLeave = false }) { Text("Stay") } }
        )
    }
}

/**
 * "Show setup QR code" for a login that has an authenticator code: the way to move the code to another phone.
 *
 * The QR code is the secret, so it is treated like one: it is shown only after a warning, in a window that blocks
 * screenshots and screen recording (the vault's own window does too, see OverlayGuard), it closes when Vigil is no
 * longer in front, after [QR_SHOW_MS], and when the vault locks (this whole screen goes away then), and the picture
 * is blanked when it closes.
 */
@Composable
internal fun VaultOtpShowQr(entry: TotpManager.TotpEntry, title: String, username: String) {
    var warn by remember { mutableStateOf(false) }
    var show by remember { mutableStateOf(false) }

    TextButton(onClick = { warn = true }) {
        Icon(Icons.Outlined.QrCode2, null, Modifier.size(18.dp)); Spacer(Modifier.width(8.dp)); Text("Show setup QR code")
    }

    if (warn) {
        AlertDialog(
            onDismissRequest = { warn = false },
            title = { Text("Show the setup QR code?") },
            text = {
                Text(
                    "Anyone who sees or photographs this QR code can make your sign-in codes for this account. " +
                        "Show it only to add the code to another phone of yours, and make sure nobody else can see the screen."
                )
            },
            confirmButton = { TextButton(onClick = { warn = false; show = true }) { Text("Show QR code") } },
            dismissButton = { TextButton(onClick = { warn = false }) { Text("Cancel") } }
        )
    }

    if (show) {
        val export = remember(entry, title, username) { OtpLogin.forExport(entry, title, username) }
        val bitmap = remember(export) { OtpQr.bitmap(OtpUri.build(export)) }
        val image = remember(bitmap) { bitmap?.asImageBitmap() }
        DisposableEffect(bitmap) { onDispose { OtpQr.wipe(bitmap) } }
        // Leaving the app, the recent-apps screen, an incoming call: the code goes away.
        LifecycleEventEffect(Lifecycle.Event.ON_PAUSE) { show = false }
        LaunchedEffect(Unit) { delay(QR_SHOW_MS); show = false }

        Dialog(onDismissRequest = { show = false }, properties = DialogProperties(securePolicy = SecureFlagPolicy.SecureOn)) {
            Card(shape = RoundedCornerShape(28.dp)) {
                Column(Modifier.padding(24.dp), horizontalAlignment = Alignment.CenterHorizontally) {
                    Text(raw(export.issuer), style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.Bold, maxLines = roomyLines(1), overflow = TextOverflow.Ellipsis)
                    if (export.account.isNotBlank() && export.account != export.issuer) {
                        Text(raw(export.account), style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant, maxLines = roomyLines(1), overflow = TextOverflow.Ellipsis)
                    }
                    Spacer(Modifier.height(16.dp))
                    if (image != null) {
                        // Always black on white, whatever the theme: scanners need the contrast.
                        Box(Modifier.fillMaxWidth().aspectRatio(1f).background(Color.White, RoundedCornerShape(12.dp)).padding(4.dp)) {
                            Image(image, contentDescription = tr("Setup QR code"), modifier = Modifier.fillMaxSize(), filterQuality = FilterQuality.None)
                        }
                    } else {
                        Text("The QR code could not be drawn. You can copy the setup key from the login's edit screen instead.", color = MaterialTheme.colorScheme.error)
                    }
                    Spacer(Modifier.height(16.dp))
                    Text(
                        "Scan this with the authenticator app on your other phone. It closes after one minute or when you leave ShieldLark.",
                        style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant, textAlign = TextAlign.Center
                    )
                    Spacer(Modifier.height(8.dp))
                    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.End) {
                        TextButton(onClick = { show = false }) { Text("Done") }
                    }
                }
            }
        }
    }
}
