@file:OptIn(ExperimentalMaterial3Api::class, androidx.compose.foundation.layout.ExperimentalLayoutApi::class)

package app.vigil.security.ui.screens

import app.vigil.security.i18n.tr
import app.vigil.security.i18n.raw
import android.content.Context
import android.widget.Toast
import android.content.ContextWrapper
import android.app.Activity
import android.os.Build
import androidx.activity.result.contract.ActivityResultContracts
import androidx.activity.compose.BackHandler
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.compose.ui.input.pointer.PointerEventPass
import androidx.compose.ui.input.pointer.pointerInput
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import androidx.biometric.BiometricPrompt
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.core.*
import androidx.compose.foundation.*
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.*
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.*
import androidx.compose.material.icons.outlined.*
import androidx.compose.material3.*
import app.vigil.security.i18n.Icon
import app.vigil.security.i18n.Text
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.*
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import androidx.fragment.app.FragmentActivity
import androidx.core.content.ContextCompat
import app.vigil.security.core.Prefs
import app.vigil.security.vault.*
import app.vigil.security.vault.PasswordGenerator.Strength
import com.journeyapps.barcodescanner.ScanContract
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import java.text.SimpleDateFormat
import java.util.*
import app.vigil.security.ui.theme.readable
import app.vigil.security.ui.toggleRow
import app.vigil.security.ui.choiceRow
import androidx.compose.ui.semantics.*
import app.vigil.security.ui.roomyLines
import app.vigil.security.ui.expands
import app.vigil.security.ui.spoken
import app.vigil.security.ui.picture
import app.vigil.security.ui.decorative
import app.vigil.security.ui.asHeading
import app.vigil.security.ui.announced

// ════════════════════════════════════════════════════════════════════════════════
//  VAULT SCREEN — entry point composable
// ════════════════════════════════════════════════════════════════════════════════

/** Unwraps ContextWrappers to find the hosting activity (LocalContext is often a ThemedContext wrapper). */
private fun Context.findFragmentActivity(): FragmentActivity? {
    var c: Context? = this
    while (c is ContextWrapper) { if (c is FragmentActivity) return c; c = c.baseContext }
    return null
}

private fun copySensitive(ctx: Context, label: String, value: String) = app.vigil.security.vault.VaultClipboard.copy(ctx, label, value)

/** Every vault key a TOTP secret may have been stored under (older builds used different names). */
private fun totpRaw(item: VaultItem): String? =
    listOf("totp", "totp_secret", "totp secret").firstNotNullOfOrNull { k -> item.fields[k]?.takeIf { it.isNotBlank() } }

/** Where the result of the QR scanner goes: a new code from the home screen, the login being edited, or the next part of an export. */
private enum class ScanFor { HOME, EDIT, IMPORT }

private const val SCAN_PROMPT = "Scan the QR code the site shows for its authenticator app"
private const val SCAN_NEXT_PROMPT = "Scan the next QR code from Google Authenticator"

/** The parts of a login that decide whether a scanned code belongs to it (see OtpLogin.matches). */
private fun VaultItem.otpRef() = OtpLogin.Ref(
    id = id, title = title, username = fields["username"].orEmpty(), email = fields["email"].orEmpty(),
    url = fields["url"].orEmpty(), hasCode = totpRaw(this) != null
)

/** The login that already holds this authenticator key, if there is one. */
private fun loginWithKey(items: List<VaultItem>, secret: ByteArray): VaultItem? = items.firstOrNull { item ->
    item.type == ItemType.LOGIN && !item.decoy && totpRaw(item)?.let { TotpManager.parseAny(it)?.secret?.contentEquals(secret) } == true
}

/**
 * The text a search looks through. A passkey is found by its site and user name only: its private key, credential id
 * and user handle are long random strings that would match almost any short search, and they are never shown.
 */
private fun searchable(item: VaultItem): Collection<String> =
    if (item.type == ItemType.PASSKEY) listOfNotNull(item.fields["rpId"], item.fields["rpName"], item.fields["userName"], item.fields["userDisplayName"])
    else item.fields.filterKeys { it !in app.vigil.security.vault.docs.DocItems.SETTINGS }.values

/** The site a passkey signs in to, as a person would name it. */
private fun passkeySite(item: VaultItem): String =
    item.fields["rpName"].orEmpty().ifBlank { item.fields["rpId"].orEmpty() }.ifBlank { item.title }

/** [hacked]: open on the list of hacked companies (from its notice or a link), once the vault is unlocked. */
@Composable
fun VaultScreen(hacked: Boolean = false) {
    val restricted by app.vigil.security.behavioral.TrustManager.restrictions.collectAsState()
    if (restricted?.canAccessVault == false) { app.vigil.security.ui.TrustedUserBlocked("the vault", restricted!!.name); return }
    val unlocked by VaultStore.unlocked.collectAsState()
    // exists() is a file check, so re-evaluate whenever the lock state flips (create / restore / lock).
    val exists = remember(unlocked) { VaultStore.exists() }

    val scan = app.vigil.security.vault.docs.docScanGate(unlocked)
    VaultBackupHost()

    // Any touch counts as activity for the auto-lock timer.
    Box(Modifier.fillMaxSize().pointerInput(Unit) {
        awaitPointerEventScope {
            while (true) { awaitPointerEvent(PointerEventPass.Initial); VaultStore.touch() }
        }
    }) {
        when {
            !exists -> { var setUp by remember { mutableStateOf(!hacked) }; if (setUp) VaultSetupScreen() else app.vigil.security.breachlist.HackedSitesNoVault { setUp = true } }
            !unlocked -> { app.vigil.security.looking.LookingMemory.locked(); Column(if (scan?.hasWork == true) Modifier.verticalScroll(rememberScrollState()) else Modifier) { app.vigil.security.vault.docs.DocScanWaiting(); VaultUnlockScreen() } }
            scan != null -> app.vigil.security.vault.docs.DocScanHost(scan)
            else -> app.vigil.security.looking.LookGuard(onLock = { VaultStore.lock() }) { VaultHomeScreen(hacked) }
        }
    }
}

// ════════════════════════════════════════════════════════════════════════════════
//  SETUP — first-time master password creation
// ════════════════════════════════════════════════════════════════════════════════

@Composable
private fun VaultSetupScreen() {
    val ctx = LocalContext.current
    var password by remember { mutableStateOf("") }
    var confirm by remember { mutableStateOf("") }
    var visible by remember { mutableStateOf(false) }
    val strength = remember(password) { PasswordGenerator.measureStrength(password) }
    var error by remember { mutableStateOf<String?>(null) }
    var working by remember { mutableStateOf(false) }
    val scope = rememberCoroutineScope()

    Column(
        modifier = Modifier.fillMaxSize().padding(24.dp).verticalScroll(rememberScrollState()),
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.Center
    ) {
        Icon(Icons.Filled.Lock, null, modifier = Modifier.size(64.dp), tint = MaterialTheme.colorScheme.primary)
        Spacer(Modifier.height(16.dp))
        Text("Create Your Vault", modifier = Modifier.asHeading(), style = MaterialTheme.typography.headlineMedium, fontWeight = FontWeight.Bold)
        Spacer(Modifier.height(8.dp))
        Text("Your vault encrypts passwords with a master key that never leaves this device.",
            style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
        Spacer(Modifier.height(32.dp))

        OutlinedTextField(
            value = password, onValueChange = { password = it; error = null },
            label = { Text("Master password") },
            visualTransformation = if (visible) VisualTransformation.None else PasswordVisualTransformation(),
            trailingIcon = {
                IconButton(onClick = { visible = !visible }) {
                    Icon(if (visible) Icons.Filled.VisibilityOff else Icons.Filled.Visibility, if (visible) "Hide password" else "Show password")
                }
            },
            keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password),
            modifier = Modifier.fillMaxWidth(), singleLine = true
        )
        Spacer(Modifier.height(8.dp))
        StrengthBar(strength)
        Spacer(Modifier.height(16.dp))

        OutlinedTextField(
            value = confirm, onValueChange = { confirm = it; error = null },
            label = { Text("Confirm master password") },
            visualTransformation = PasswordVisualTransformation(),
            keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password),
            modifier = Modifier.fillMaxWidth(), singleLine = true
        )

        error?.let {
            Spacer(Modifier.height(8.dp))
            Text(it, color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodySmall)
        }

        Spacer(Modifier.height(24.dp))

        Button(
            onClick = {
                when (val problem = PasswordGenerator.masterPasswordProblem(password, confirm)) {
                    is String -> error = problem
                    else -> {
                        working = true
                        val pw = password.toCharArray()
                        scope.launch {
                            // scrypt takes a second or more: never on the main thread.
                            val err = withContext(Dispatchers.Default) {
                                runCatching { VaultStore.create(pw) }.exceptionOrNull()?.message
                            }
                            pw.fill('\u0000')
                            working = false
                            if (err != null) error = "Could not create the vault: $err" else PasswordGenerator.initHistory(ctx)
                        }
                    }
                }
            },
            modifier = Modifier.fillMaxWidth().heightIn(min = 52.dp),
            enabled = password.isNotBlank() && confirm.isNotBlank() && !working
        ) {
            if (working) CircularProgressIndicator(Modifier.size(20.dp), strokeWidth = 2.dp)
            else { Icon(Icons.Filled.Lock, null, modifier = Modifier.size(20.dp)); Spacer(Modifier.width(8.dp)); Text("Create Vault", fontWeight = FontWeight.SemiBold) }
        }
        Spacer(Modifier.height(12.dp))
        TextButton(onClick = { VaultBackupJob.wantImport = true }, enabled = !working) {
            Icon(Icons.Outlined.FileUpload, null, Modifier.size(18.dp)); Spacer(Modifier.width(8.dp)); Text("Restore from encrypted backup")
        }
    }
}

// ════════════════════════════════════════════════════════════════════════════════
//  UNLOCK — master password + biometric
// ════════════════════════════════════════════════════════════════════════════════

@Composable
private fun VaultUnlockScreen() {
    var password by remember { mutableStateOf("") }
    var visible by remember { mutableStateOf(false) }
    var error by remember { mutableStateOf<String?>(null) }
    var loading by remember { mutableStateOf(false) }
    val ctx = LocalContext.current
    val scope = rememberCoroutineScope()

    Column(
        modifier = Modifier.fillMaxSize().padding(24.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.Center
    ) {
        Icon(Icons.Filled.LockOpen, null, modifier = Modifier.size(56.dp), tint = MaterialTheme.colorScheme.primary)
        Spacer(Modifier.height(16.dp))
        Text("Unlock Vault", modifier = Modifier.asHeading(), style = MaterialTheme.typography.headlineMedium, fontWeight = FontWeight.Bold)
        Spacer(Modifier.height(32.dp))

        OutlinedTextField(
            value = password, onValueChange = { password = it; error = null },
            label = { Text("Master password") },
            visualTransformation = if (visible) VisualTransformation.None else PasswordVisualTransformation(),
            trailingIcon = {
                IconButton(onClick = { visible = !visible }) {
                    Icon(if (visible) Icons.Filled.VisibilityOff else Icons.Filled.Visibility, if (visible) "Hide password" else "Show password")
                }
            },
            isError = error != null,
            supportingText = error?.let { { Text(it) } },
            keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password),
            modifier = Modifier.fillMaxWidth(), singleLine = true
        )

        Spacer(Modifier.height(16.dp))

        Button(
            onClick = {
                loading = true; error = null
                val pw = password.toCharArray()
                scope.launch {
                    val ok = withContext(Dispatchers.Default) { runCatching { VaultStore.unlock(pw) }.getOrDefault(false) }
                    pw.fill('\u0000')
                    loading = false
                    if (!ok) error = VaultStore.lastError ?: "Wrong password"
                }
            },
            modifier = Modifier.fillMaxWidth().heightIn(min = 52.dp),
            enabled = password.isNotBlank() && !loading
        ) {
            if (loading) CircularProgressIndicator(Modifier.size(20.dp), strokeWidth = 2.dp)
            else { Icon(Icons.Filled.LockOpen, null, Modifier.size(20.dp)); Spacer(Modifier.width(8.dp)); Text("Unlock") }
        }

        if (VaultStore.biometricEnrolled()) {
            Spacer(Modifier.height(12.dp))
            OutlinedButton(
                onClick = {
                    val activity = ctx.findFragmentActivity()
                    if (activity == null) { error = "Biometric prompt unavailable here. Use your password."; return@OutlinedButton }
                    val cipher = runCatching { VaultStore.biometricDecryptCipher() }.getOrElse {
                        // Typically KeyPermanentlyInvalidatedException after a fingerprint/lock-screen change.
                        VaultStore.disableBiometric()
                        error = "Biometric unlock is no longer valid (your biometrics or lock screen changed). Unlock with your password, then re-enable it in Vault settings."
                        return@OutlinedButton
                    }
                    val prompt = BiometricPrompt(activity, ContextCompat.getMainExecutor(activity), object : BiometricPrompt.AuthenticationCallback() {
                        override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                            val c = result.cryptoObject?.cipher
                            val ok = c != null && runCatching { VaultStore.unlockWithBiometric(c) }.getOrDefault(false)
                            if (!ok) error = VaultStore.lastError ?: "Biometric unlock failed. Use your password."
                        }
                        override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                            if (errorCode != BiometricPrompt.ERROR_USER_CANCELED && errorCode != BiometricPrompt.ERROR_NEGATIVE_BUTTON && errorCode != BiometricPrompt.ERROR_CANCELED)
                                error = "Biometric error: $errString"
                        }
                    })
                    runCatching {
                        prompt.authenticate(
                            BiometricPrompt.PromptInfo.Builder()
                                .setTitle(tr("Unlock Vault"))
                                .setSubtitle(tr("Use biometrics to unlock your password vault"))
                                .setNegativeButtonText(tr("Use password"))
                                .build(),
                            BiometricPrompt.CryptoObject(cipher)
                        )
                    }.onFailure { error = "Could not start biometric prompt: ${it.message}" }
                },
                modifier = Modifier.fillMaxWidth().heightIn(min = 52.dp)
            ) {
                Icon(Icons.Filled.Fingerprint, null, Modifier.size(20.dp)); Spacer(Modifier.width(8.dp)); Text("Use Biometrics")
            }
        }
    }
}

// ════════════════════════════════════════════════════════════════════════════════
//  VAULT HOME — search, tabs, items list
// ════════════════════════════════════════════════════════════════════════════════

@Composable
private fun VaultHomeScreen(hacked: Boolean = false) {
    var clients by remember { mutableStateOf(false) }
    if (clients) {
        app.vigil.security.workspace.ClientScreen { clients = false }
        return
    }
    LaunchedEffect(Unit) { app.vigil.security.vault.VaultSyncManager.vaultOpened() }
    val allItems by VaultStore.items.collectAsState()
    var searchQuery by remember { mutableStateOf("") }
    var selectedTab by remember { mutableIntStateOf(0) }
    var showAddDialog by remember { mutableStateOf(false) }
    var showGenerator by remember { mutableStateOf(false) }
    var showHealthDashboard by remember { mutableStateOf(false) }
    var showSettings by remember { mutableStateOf(false) }
    var showHacked by androidx.compose.runtime.saveable.rememberSaveable { mutableStateOf(hacked) }
    var detailItem by remember { mutableStateOf<VaultItem?>(null) }
    var editItem by remember { mutableStateOf<VaultItem?>(null) }
    var selectedItems by remember { mutableStateOf(setOf<String>()) }
    var selectMode by remember { mutableStateOf(false) }
    var confirmBulkDelete by remember { mutableStateOf(false) }
    val ctx = LocalContext.current
    val scope = rememberCoroutineScope()

    app.vigil.security.vault.docs.OpenPointedItem(allItems, busy = editItem != null) { showSettings = false; showHealthDashboard = false; detailItem = it }

    // ── Authenticator codes by QR ──
    var scanFor by remember { mutableStateOf(ScanFor.HOME) }
    var editScan by remember { mutableStateOf<String?>(null) }                          // scanned text on its way to the edit form
    var notice by remember { mutableStateOf<Pair<String, String>?>(null) }              // title and message of a scan that was not used
    var attach by remember { mutableStateOf<Pair<TotpManager.TotpEntry, List<OtpLogin.Match>>?>(null) }
    var importSession by remember { mutableStateOf<OtpMigration.Session?>(null) }
    var importing by remember { mutableStateOf(false) }

    /** A scanned code becomes a login of its own, and its screen opens so the first code can be typed into the site. */
    fun createFromCode(entry: TotpManager.TotpEntry) {
        val filled = OtpLogin.newLogin(entry)
        val item = VaultItem(type = ItemType.LOGIN, title = filled.title, fields = filled.fields)
        if (VaultStore.upsert(item)) {
            detailItem = item
            Toast.makeText(ctx, tr("Authenticator code added"), Toast.LENGTH_SHORT).show()
        } else notice = "Not saved" to (VaultStore.lastError ?: "The code could not be saved.")
    }

    fun attachCode(entry: TotpManager.TotpEntry, loginId: String) {
        val live = VaultStore.items.value.firstOrNull { it.id == loginId }
        if (live == null) { notice = "Not saved" to "That login is no longer in the vault."; return }
        if (VaultStore.change(loginId) { it.copy(fields = OtpLogin.fill(it.title, it.fields, entry).fields) }) {
            detailItem = live
            Toast.makeText(ctx, tr("Authenticator code added to ${live.title}"), Toast.LENGTH_SHORT).show()
        } else notice = "Not saved" to (VaultStore.lastError ?: "The code could not be saved.")
    }

    fun offerCode(entry: TotpManager.TotpEntry) {
        val logins = allItems.filter { it.type == ItemType.LOGIN && !it.decoy }
        val holder = loginWithKey(logins, entry.secret)
        if (holder != null) {
            notice = "Already in your vault" to "This authenticator code is already saved in \"${holder.title}\". Nothing was added."
            return
        }
        val matches = OtpLogin.matches(logins.map { it.otpRef() }, entry.issuer, entry.account)
        if (matches.isEmpty()) createFromCode(entry) else attach = entry to matches
    }

    fun handleScan(text: String, target: ScanFor) {
        when (val r = OtpScan.read(text)) {
            is OtpScan.Result.Code ->
                if (target == ScanFor.IMPORT && importSession != null) notice = "Not part of the export" to
                    "That QR code is a single setup code, not the next part of the Google Authenticator export. Finish or close the import, then scan it from the vault's main screen."
                else offerCode(r.entry)
            is OtpScan.Result.Export -> {
                val step = (importSession ?: OtpMigration.Session()).plus(r.payload)
                importSession = step.session
                if (step.repeat) Toast.makeText(ctx, tr("You already scanned this QR code"), Toast.LENGTH_SHORT).show()
            }
            is OtpScan.Result.Refused -> notice = "Not added" to r.message
        }
    }

    // One scanner for the whole vault, registered here so the result still arrives if Android rebuilds the screen
    // while the camera is open. What was scanned is used only while the vault is unlocked, and never opened as a link.
    val scanner = rememberLauncherForActivityResult(ScanContract()) { result ->
        val target = scanFor
        scanFor = ScanFor.HOME
        val text = result.contents
        when {
            text == null -> if (OtpQr.cameraRefused(result)) notice = "Camera needed" to
                "ShieldLark needs the camera to scan a QR code. Allow Camera for ShieldLark in your phone's Settings, under Apps, and try again. You can also type the setup key into the login by hand."
            !VaultStore.unlocked.value -> Unit   // the vault locked itself while the camera was open: nothing is kept
            target == ScanFor.EDIT && editItem != null -> editScan = text
            else -> handleScan(text, if (target == ScanFor.EDIT) ScanFor.HOME else target)
        }
    }
    fun launchScan(target: ScanFor, prompt: String) {
        scanFor = target
        VaultStore.touch()   // scanning counts as using the vault: the auto-lock timer starts over
        try { scanner.launch(OtpQr.scanOptions(prompt)) }
        catch (e: Exception) { notice = "Scanner not available" to "The QR scanner could not be opened on this phone. You can type the setup key into the login by hand instead." }
    }

    fun importAccounts(accounts: List<OtpMigration.Account>) {
        if (importing) return
        importing = true
        scope.launch {
            var added = 0
            var failed = 0
            // Each save re-encrypts and writes the vault file: off the main thread for a long list.
            withContext(Dispatchers.Default) {
                for (account in accounts) {
                    val entry = account.toEntry() ?: continue
                    val filled = OtpLogin.newLogin(entry)
                    if (VaultStore.upsert(VaultItem(type = ItemType.LOGIN, title = filled.title, fields = filled.fields))) added++ else failed++
                }
            }
            importing = false
            importSession?.wipe()
            // The list is closed either way. After a partial save it would still show the saved ones as ticked,
            // and a second tap would add them twice; a fresh scan marks them "Already in your vault" instead.
            importSession = null
            if (failed == 0) Toast.makeText(ctx, tr(if (added == 1) "1 authenticator code added" else "$added authenticator codes added"), Toast.LENGTH_LONG).show()
            else notice = "Not everything was saved" to
                "$added added, $failed could not be saved (${VaultStore.lastError ?: "the vault could not be written"}). " +
                "Scan the export again to add the rest. The ones that were saved will be marked as already in your vault."
        }
    }

    val tabs = listOf("All", "Logins", "Cards", "IDs", "Notes", "Seeds", "Wi-Fi", "Passkeys", "Claims")
    val tabTypes = listOf(null, ItemType.LOGIN, ItemType.CARD, ItemType.IDENTITY, ItemType.NOTE, ItemType.SEED, ItemType.WIFI, ItemType.PASSKEY, ItemType.OTHER)

    val filteredItems = remember(allItems, searchQuery, selectedTab) {
        allItems
            .filter { !it.decoy }
            .filter { selectedTab != tabs.lastIndex || Claims.record(it) }
            .filter { tabTypes[selectedTab] == null || it.type == tabTypes[selectedTab] }
            .filter {
                searchQuery.isBlank() ||
                it.title.contains(searchQuery, true) ||
                searchable(it).any { v -> v.contains(searchQuery, true) } ||
                it.notes.contains(searchQuery, true)
            }
            .sortedWith(if (selectedTab == tabs.lastIndex)
                compareBy<VaultItem> { it.fields["claim_status"] == "Resolved" }.thenBy { it.fields["expiry"] ?: "9999" }
                else compareByDescending<VaultItem> { it.favorite }.thenByDescending { it.updated })
    }

    // Navigate between detail/edit/home
    when {
        showHealthDashboard -> HealthDashboardScreen(allItems) { showHealthDashboard = false }
        showSettings -> VaultSettingsScreen { showSettings = false }
        detailItem != null -> {
            // Always render the live copy from the store so favorite toggles / edits show immediately.
            val live = allItems.firstOrNull { it.id == detailItem!!.id }
            if (live == null) { LaunchedEffect(Unit) { detailItem = null } }
            // A passkey has its own read-only screen: it is never opened in the edit form.
            else if (live.type == ItemType.PASSKEY) PasskeyDetailScreen(live, onBack = { detailItem = null })
            else ItemDetailScreen(live, onBack = { detailItem = null }, onEdit = { editItem = it; detailItem = null })
        }
        editItem != null -> {
            val editing = editItem
            if (editing == null || editing.type == ItemType.PASSKEY) { LaunchedEffect(Unit) { editItem = null } }
            else {
            // Asked once, when the form opens: an item that sync removes meanwhile was still not a new one.
            val wasSaved = remember(editing) { allItems.any { it.id == editing.id } }
            ItemEditScreen(
                existingItem = editing,
                isNew = !wasSaved,
                scanned = editScan,
                onScanHandled = { editScan = null },
                onScan = { launchScan(ScanFor.EDIT, SCAN_PROMPT) },
                onSave = { item ->
                    // [editing] is the item as it was when the form opened. Sync may have changed it since, so only what the
                    // person changed is saved, on top of the item as it is now.
                    val result = VaultStore.saveForm(editing, item, isNew = !wasSaved)
                    if (result != VaultStore.FormResult.FAILED) { editItem = null; editScan = null }
                    when (result) {
                        VaultStore.FormResult.FAILED -> Toast.makeText(ctx, tr(VaultStore.lastError ?: "Could not save the item"), Toast.LENGTH_LONG).show()
                        VaultStore.FormResult.SAVED_BOTH -> notice = "Saved, with both versions" to "Another of your phones changed the same thing while you were editing. Yours is now in use. The other one is listed in the item under \"Also saved on another phone\"."
                        VaultStore.FormResult.PUT_BACK -> notice = "Saved again" to "This item was deleted on another of your phones while you were editing. What you typed was saved, so the item is back on all your phones."
                        VaultStore.FormResult.SAVED -> Unit
                    }
                },
                onCancel = { editItem = null; editScan = null }
            )
            }
        }
        showHacked -> app.vigil.security.breachlist.HackedSitesScreen(allItems, onBack = { showHacked = false }, onOpenItem = { detailItem = it })
        importSession != null -> {
            val session = importSession
            if (session != null) VaultOtpImportScreen(
                session = session,
                alreadySaved = { account -> loginWithKey(allItems, account.secret) != null },
                busy = importing,
                onScanNext = { launchScan(ScanFor.IMPORT, SCAN_NEXT_PROMPT) },
                onImport = { importAccounts(it) },
                onClose = { if (!importing) { session.wipe(); importSession = null } }
            )
        }
        else -> {
            BackHandler(enabled = selectMode) { selectMode = false; selectedItems = emptySet() }
            Scaffold(
                topBar = {
                    if (selectMode) {
                        TopAppBar(
                            colors = app.vigil.security.ui.securityBarColors(),
                            title = { Text("${selectedItems.size} selected") },
                            navigationIcon = { IconButton(onClick = { selectMode = false; selectedItems = emptySet() }) { Icon(Icons.Filled.Close, "Cancel") } },
                            actions = {
                                IconButton(onClick = { if (selectedItems.isNotEmpty()) confirmBulkDelete = true }) { Icon(Icons.Filled.Delete, "Delete selected") }
                            }
                        )
                    } else {
                        TopAppBar(
                            colors = app.vigil.security.ui.securityBarColors(),
                            title = { Text("Vault", modifier = Modifier.asHeading(), fontWeight = FontWeight.Bold) },
                            actions = {
                                IconButton(onClick = { showGenerator = true }) { Icon(Icons.Outlined.Password, "Generator") }
                                IconButton(onClick = { showHealthDashboard = true }) { Icon(Icons.Outlined.HealthAndSafety, "Health") }
                                IconButton(onClick = { showSettings = true }) { Icon(Icons.Outlined.Settings, "Settings") }
                                IconButton(onClick = { VaultStore.lock() }) { Icon(Icons.Outlined.LockOpen, "Lock") }
                            }
                        )
                    }
                },
                floatingActionButton = {
                    if (!selectMode) {
                        Column(horizontalAlignment = Alignment.End) {
                            SmallFloatingActionButton(onClick = { launchScan(ScanFor.HOME, SCAN_PROMPT) }) {
                                Icon(Icons.Filled.QrCodeScanner, "Scan a setup QR code")
                            }
                            Spacer(Modifier.height(12.dp))
                            FloatingActionButton(onClick = { showAddDialog = true }) {
                                Icon(Icons.Filled.Add, "Add item")
                            }
                        }
                    }
                }
            ) { padding ->
                Column(Modifier.padding(padding)) {
                    if (!selectMode) TextButton({ clients = true },Modifier.padding(horizontal = 12.dp)) { Text("Client workspaces") }
                    // Search bar
                    OutlinedTextField(
                        value = searchQuery, onValueChange = { searchQuery = it },
                        placeholder = { Text("Search vault…") },
                        leadingIcon = { Icon(Icons.Filled.Search, null) },
                        trailingIcon = {
                            if (searchQuery.isNotBlank()) IconButton(onClick = { searchQuery = "" }) { Icon(Icons.Filled.Clear, "Clear") }
                        },
                        modifier = Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 8.dp),
                        singleLine = true, shape = RoundedCornerShape(28.dp)
                    )

                    app.vigil.security.breachlist.HackedSitesCard(allItems) { showHacked = true }

                    // Category tabs
                    ScrollableTabRow(selectedTabIndex = selectedTab, edgePadding = 16.dp) {
                        tabs.forEachIndexed { i, title ->
                            Tab(selected = selectedTab == i, onClick = { selectedTab = i }, text = { Text(title) })
                        }
                    }

                    // Item count
                    Text(
                        "${filteredItems.size} items",
                        modifier = Modifier.padding(horizontal = 16.dp, vertical = 8.dp),
                        style = MaterialTheme.typography.labelMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )

                    // Items list
                    LazyColumn(modifier = Modifier.fillMaxSize()) {
                        if (searchQuery.isBlank() && !selectMode && selectedTab in setOf(0, 2, 3)) item(key = "expiring") {
                            app.vigil.security.vault.docs.ExpiringSoonCard(if (tabTypes[selectedTab] == null) allItems else filteredItems) { detailItem = it }
                        }
                        if (selectedTab == tabs.lastIndex && !selectMode) item {
                            OutlinedButton({ editItem = Claims.create() }, Modifier.fillMaxWidth().padding(horizontal = 16.dp)) {
                                Text("Add warranty or claim")
                            }
                        }
                        items(filteredItems, key = { it.id }) { item ->
                            VaultItemRow(
                                item = item,
                                isSelected = item.id in selectedItems,
                                selectMode = selectMode,
                                onClick = {
                                    if (selectMode) {
                                        selectedItems = if (item.id in selectedItems) selectedItems - item.id else selectedItems + item.id
                                    } else detailItem = item
                                },
                                onLongClick = {
                                    selectMode = true; selectedItems = setOf(item.id)
                                }
                            )
                        }
                        if (filteredItems.isEmpty()) {
                            item {
                                Box(Modifier.fillMaxWidth().padding(48.dp), contentAlignment = Alignment.Center) {
                                    Text(
                                        when {
                                            allItems.none { !it.decoy } -> "Your vault is empty. Tap + to add your first item, or the QR button to scan an authenticator setup code."
                                            tabTypes[selectedTab] == ItemType.PASSKEY && searchQuery.isBlank() -> "No passkeys yet. A passkey appears here when you create one on a site and choose ShieldLark to save it."
                                            else -> "No items found"
                                        },
                                        color = MaterialTheme.colorScheme.onSurfaceVariant, textAlign = androidx.compose.ui.text.style.TextAlign.Center
                                    )
                                }
                            }
                        }
                    }
                }
            }

            // Dialogs
            if (showAddDialog) AddItemTypeDialog(
                onClaim = { showAddDialog = false; editItem = Claims.create() },
                onSelect = { type -> showAddDialog = false; editItem = VaultItem(type = type, title = "") },
                onScan = { showAddDialog = false; launchScan(ScanFor.HOME, SCAN_PROMPT) },
                onScanDocument = { showAddDialog = false; app.vigil.security.vault.docs.DocScan.start() },
                onDismiss = { showAddDialog = false }
            )
            if (showGenerator) GeneratorDialog(onDismiss = { showGenerator = false }, onUse = null)
            if (confirmBulkDelete) {
                val doomed = allItems.filter { it.id in selectedItems }
                val passkeys = doomed.count { it.type == ItemType.PASSKEY }
                val codes = doomed.count { it.type == ItemType.LOGIN && totpRaw(it) != null }
                AlertDialog(
                    onDismissRequest = { confirmBulkDelete = false },
                    title = { Text(if (doomed.size == 1) "Delete 1 item?" else "Delete ${doomed.size} items?") },
                    text = {
                        Text(buildString {
                            append(if (doomed.size == 1) "It will be permanently removed from your vault." else "They will be permanently removed from your vault.")
                            if (passkeys > 0) append(if (passkeys == 1) " One is a passkey: signing in to that site with this passkey will stop working." else " $passkeys are passkeys: signing in to those sites with these passkeys will stop working.")
                            if (codes > 0) append(if (codes == 1) " One has an authenticator code: make sure you can still sign in to that account without it." else " $codes have authenticator codes: make sure you can still sign in to those accounts without them.")
                        })
                    },
                    confirmButton = { TextButton(onClick = {
                        confirmBulkDelete = false
                        val failed = selectedItems.count { !VaultStore.delete(it) }
                        if (failed > 0) Toast.makeText(ctx, tr("Could not delete $failed item(s): ${VaultStore.lastError ?: "save failed"}"), Toast.LENGTH_LONG).show()
                        selectMode = false; selectedItems = emptySet()
                    }) { Text("Delete", color = MaterialTheme.colorScheme.error) } },
                    dismissButton = { TextButton(onClick = { confirmBulkDelete = false }) { Text("Cancel") } }
                )
            }
        }
    }

    // Shown over whichever screen is open: the answer to a scan.
    attach?.let { (entry, matches) ->
        VaultOtpAttachDialog(
            entry = entry, matches = matches,
            onAttach = { login -> attach = null; attachCode(entry, login.id) },
            onCreateNew = { attach = null; createFromCode(entry) },
            onDismiss = { attach = null }
        )
    }
    notice?.let { (title, message) -> VaultOtpNotice(title, message) { notice = null } }
}

// ════════════════════════════════════════════════════════════════════════════════
//  ITEM ROW
// ════════════════════════════════════════════════════════════════════════════════

@OptIn(ExperimentalFoundationApi::class)
@Composable
private fun VaultItemRow(item: VaultItem, isSelected: Boolean, selectMode: Boolean, onClick: () -> Unit, onLongClick: () -> Unit) {
    val icon = when (item.type) {
        ItemType.LOGIN -> Icons.Outlined.Language
        ItemType.CARD -> Icons.Outlined.CreditCard
        ItemType.IDENTITY -> Icons.Outlined.Badge
        ItemType.NOTE -> Icons.Outlined.StickyNote2
        ItemType.SEED -> Icons.Outlined.Key
        ItemType.WIFI -> Icons.Outlined.Wifi
        ItemType.PASSKEY -> Icons.Outlined.VpnKey
        ItemType.OTHER -> Icons.Outlined.Article
    }
    val subtitle = when (item.type) {
        ItemType.LOGIN -> item.fields["username"] ?: item.fields["email"] ?: ""
        ItemType.CARD -> "•••• ${item.fields["number"]?.takeLast(4) ?: ""}"
        ItemType.IDENTITY -> item.fields["full_name"] ?: ""
        ItemType.NOTE -> item.notes.take(50)
        ItemType.SEED -> tr("${item.fields["words"]?.split(" ")?.size ?: "?"} words")
        ItemType.WIFI -> item.fields["ssid"] ?: ""
        // Only the user name or the site: a passkey's key, credential id and user handle are never shown.
        ItemType.PASSKEY -> item.fields["userName"].orEmpty().ifBlank { item.fields["userDisplayName"].orEmpty() }.ifBlank { item.fields["rpId"].orEmpty() }
        ItemType.OTHER -> if (Claims.record(item)) Claims.summary(item.fields) else item.notes.take(50)
    }

    val bg = if (isSelected) MaterialTheme.colorScheme.primaryContainer else Color.Transparent

    ListItem(
        headlineContent = { Text(raw(item.title), maxLines = roomyLines(1), overflow = TextOverflow.Ellipsis, fontWeight = FontWeight.Medium) },
        supportingContent = { if (subtitle.isNotBlank()) Text(raw(subtitle), if (item.type == ItemType.NOTE || item.type == ItemType.OTHER) Modifier.spoken("Note hidden. Open it to read it.") else if (item.type == ItemType.CARD) Modifier.spoken("Card ending in ${item.fields["number"]?.takeLast(4) ?: ""}") else Modifier, maxLines = roomyLines(1), overflow = TextOverflow.Ellipsis) },
        leadingContent = {
            Box(Modifier.size(40.dp).clip(CircleShape).background(MaterialTheme.colorScheme.secondaryContainer), contentAlignment = Alignment.Center) {
                Icon(if (isSelected) Icons.Filled.Check else icon, null, tint = MaterialTheme.colorScheme.onSecondaryContainer, modifier = Modifier.size(20.dp))
            }
        },
        trailingContent = {
            Row(verticalAlignment = Alignment.CenterVertically) {
                if (!item.version?.others.isNullOrEmpty()) {
                    Icon(Icons.Outlined.ContentCopy, "Has another version", tint = MaterialTheme.colorScheme.tertiary, modifier = Modifier.size(16.dp))
                    Spacer(Modifier.width(4.dp))
                }
                if (item.favorite) Icon(Icons.Filled.Star, "Favorite", tint = Color(0xFFFFB300).readable(), modifier = Modifier.size(16.dp))
                // Authenticator code indicator
                if (item.type == ItemType.LOGIN && totpRaw(item) != null) {
                    Spacer(Modifier.width(4.dp))
                    Icon(Icons.Outlined.Timer, "Has an authenticator code", tint = MaterialTheme.colorScheme.primary, modifier = Modifier.size(16.dp))
                }
            }
        },
        modifier = Modifier
            .background(bg)
            .semantics { selected = isSelected }
            .combinedClickable(role = Role.Button, onClick = onClick, onLongClickLabel = tr("Select"), onLongClick = onLongClick)
    )
}

// ════════════════════════════════════════════════════════════════════════════════
//  ADD ITEM TYPE SELECTOR
// ════════════════════════════════════════════════════════════════════════════════

@Composable
private fun AddItemTypeDialog(onClaim: () -> Unit, onSelect: (ItemType) -> Unit, onScan: () -> Unit, onScanDocument: () -> Unit, onDismiss: () -> Unit) {
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("Add New Item") },
        text = {
            Column(Modifier.verticalScroll(rememberScrollState())) {
                ListItem(
                    headlineContent = { Text("Warranty or claim") },
                    supportingContent = { Text("Track a purchase, its evidence and deadlines") },
                    modifier = Modifier.clickable(role = Role.Button, onClick = onClaim)
                )
                ListItem(
                    headlineContent = { Text("Scan a document") },
                    supportingContent = { Text("Photograph a passport, license, insurance card or contract straight into the vault, or add a photo or PDF you already have", style = MaterialTheme.typography.bodySmall) },
                    leadingContent = { Icon(Icons.Filled.DocumentScanner, null, tint = MaterialTheme.colorScheme.primary) },
                    modifier = Modifier.clickable(role = Role.Button, onClick = onScanDocument)
                )
                ListItem(
                    headlineContent = { Text("Scan a setup QR code") },
                    supportingContent = { Text("Add an authenticator code from a site's QR code, or import from Google Authenticator", style = MaterialTheme.typography.bodySmall) },
                    leadingContent = { Icon(Icons.Filled.QrCodeScanner, null, tint = MaterialTheme.colorScheme.primary) },
                    modifier = Modifier.clickable(role = Role.Button, onClick = onScan)
                )
                HorizontalDivider()
                data class TypeOption(val type: ItemType, val icon: androidx.compose.ui.graphics.vector.ImageVector, val desc: String)
                // Passkeys are not offered here: a passkey is made by the site, when it asks Vigil to save one.
                val options = listOf(
                    TypeOption(ItemType.LOGIN, Icons.Outlined.Language, "Website or app login"),
                    TypeOption(ItemType.CARD, Icons.Outlined.CreditCard, "Credit or debit card"),
                    TypeOption(ItemType.IDENTITY, Icons.Outlined.Badge, "ID, passport, or license"),
                    TypeOption(ItemType.NOTE, Icons.Outlined.StickyNote2, "Encrypted secure note"),
                    TypeOption(ItemType.SEED, Icons.Outlined.Key, "Crypto seed phrase"),
                    TypeOption(ItemType.WIFI, Icons.Outlined.Wifi, "Wi-Fi network password"),
                )
                options.forEach { opt ->
                    ListItem(
                        headlineContent = { Text(opt.type.label) },
                        supportingContent = { Text(opt.desc, style = MaterialTheme.typography.bodySmall) },
                        leadingContent = { Icon(opt.icon, null, tint = MaterialTheme.colorScheme.primary) },
                        modifier = Modifier.clickable(role = Role.Button) { onSelect(opt.type) }
                    )
                }
            }
        },
        confirmButton = {},
        dismissButton = { TextButton(onClick = onDismiss) { Text("Cancel") } }
    )
}

// ════════════════════════════════════════════════════════════════════════════════
//  ITEM DETAIL VIEW
// ════════════════════════════════════════════════════════════════════════════════

@Composable
private fun ItemDetailScreen(item: VaultItem, onBack: () -> Unit, onEdit: (VaultItem) -> Unit, readOnly: Boolean = false) {
    val ctx = LocalContext.current
    var showDeleteConfirm by remember { mutableStateOf(false) }
    val totpRawValue = totpRaw(item)
    val totpEntry = remember(totpRawValue) { totpRawValue?.let { TotpManager.parseAny(it) } }

    fun copyToClipboard(label: String, value: String) = copySensitive(ctx, label, value)

    BackHandler(onBack = onBack)
    Scaffold(
        topBar = {
            TopAppBar(
                colors = app.vigil.security.ui.securityBarColors(),
                title = { Text(raw(item.title), maxLines = roomyLines(1), overflow = TextOverflow.Ellipsis) },
                navigationIcon = { IconButton(onClick = onBack) { Icon(Icons.Filled.ArrowBack, "Back") } },
                actions = {
                    if (!readOnly) {
                    IconButton(onClick = {
                        if (!VaultStore.change(item.id) { it.copy(favorite = !item.favorite) })
                            Toast.makeText(ctx, tr(VaultStore.lastError ?: "Could not save"), Toast.LENGTH_SHORT).show()
                    }) {
                        Icon(if (item.favorite) Icons.Filled.Star else Icons.Outlined.StarBorder,
                            "Favorite", tint = if (item.favorite) Color(0xFFFFD878) else LocalContentColor.current) // a11y-on: #061637 icon
                    }
                    IconButton(onClick = { onEdit(item) }) { Icon(Icons.Outlined.Edit, "Edit") }
                    IconButton(onClick = { showDeleteConfirm = true }) { Icon(Icons.Outlined.Delete, "Delete") }
                    }
                }
            )
        }
    ) { padding ->
        Column(Modifier.padding(padding).verticalScroll(rememberScrollState()).padding(16.dp)) {
            // Type chip
            AssistChip(onClick = {}, label = { Text(item.type.label) },
                leadingIcon = { Icon(Icons.Outlined.Category, null, Modifier.size(16.dp)) })
            Spacer(Modifier.height(16.dp))

            // Fields
            when (item.type) {
                ItemType.LOGIN -> {
                    item.fields["url"]?.takeIf { it.isNotBlank() }?.let { FieldRow("Website", it, onCopy = { copyToClipboard("URL", it) }) }
                    item.fields["username"]?.takeIf { it.isNotBlank() }?.let { FieldRow("Username", it, onCopy = { copyToClipboard("Username", it) }) }
                    item.fields["email"]?.takeIf { it.isNotBlank() }?.let { FieldRow("Email", it, onCopy = { copyToClipboard("Email", it) }) }
                    item.fields["password"]?.takeIf { it.isNotBlank() }?.let { PasswordFieldRow("Password", it, onCopy = { copyToClipboard("Password", it) }) }
                    // TOTP
                    if (totpEntry != null) {
                        TotpFieldRow(totpEntry, ctx)
                        VaultOtpShowQr(totpEntry, item.title, item.fields["username"]?.takeIf { it.isNotBlank() } ?: item.fields["email"].orEmpty())
                    }
                    else if (totpRawValue != null) Text((OtpScan.fieldProblem(totpRawValue) ?: "The saved authenticator key is not valid.") + " Edit the item to fix it.",
                        style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.error)
                }
                ItemType.CARD -> {
                    item.fields["cardholder"]?.takeIf { it.isNotBlank() }?.let { FieldRow("Cardholder", it, onCopy = { copyToClipboard("Name", it) }) }
                    item.fields["number"]?.takeIf { it.isNotBlank() }?.let { PasswordFieldRow("Card number", it, onCopy = { copyToClipboard("Card", it) }) }
                    Row(Modifier.fillMaxWidth()) {
                        item.fields["expiry"]?.takeIf { it.isNotBlank() }?.let { Box(Modifier.weight(1f)) { FieldRow("Expiry", it) } }
                        item.fields["cvv"]?.takeIf { it.isNotBlank() }?.let { Box(Modifier.weight(1f)) { PasswordFieldRow("CVV", it, onCopy = { copyToClipboard("CVV", it) }) } }
                    }
                    item.fields["zip"]?.takeIf { it.isNotBlank() }?.let { FieldRow("ZIP", it) }
                }
                ItemType.IDENTITY -> {
                    item.fields["full_name"]?.takeIf { it.isNotBlank() }?.let { FieldRow("Full name", it, onCopy = { copyToClipboard("Name", it) }) }
                    item.fields["dob"]?.takeIf { it.isNotBlank() }?.let { FieldRow("Date of birth", it) }
                    item.fields["id_number"]?.takeIf { it.isNotBlank() }?.let { PasswordFieldRow("ID number", it, onCopy = { copyToClipboard("ID", it) }) }
                    item.fields["issuer"]?.takeIf { it.isNotBlank() }?.let { FieldRow("Issuer", it) }
                    item.fields["expiry"]?.takeIf { it.isNotBlank() }?.let { FieldRow("Expiry", app.vigil.security.vault.docs.shownExpiry(item)) }
                    item.fields["address"]?.takeIf { it.isNotBlank() }?.let { FieldRow("Address", it) }
                }
                ItemType.SEED -> {
                    item.fields["words"]?.takeIf { it.isNotBlank() }?.let { PasswordFieldRow("Seed phrase", it, onCopy = { copyToClipboard("Seed", it) }) }
                    item.fields["derivation_path"]?.takeIf { it.isNotBlank() }?.let { FieldRow("Derivation path", it) }
                }
                ItemType.WIFI -> {
                    item.fields["ssid"]?.takeIf { it.isNotBlank() }?.let { FieldRow("SSID", it, onCopy = { copyToClipboard("SSID", it) }) }
                    item.fields["password"]?.takeIf { it.isNotBlank() }?.let { PasswordFieldRow("Password", it, onCopy = { copyToClipboard("Password", it) }) }
                    item.fields["security"]?.takeIf { it.isNotBlank() }?.let { FieldRow("Security", it) }
                }
                ItemType.NOTE, ItemType.OTHER -> if (Claims.record(item)) {
                    Text(Claims.summary(item.fields), fontWeight = FontWeight.Bold)
                    for ((key, label) in Claims.labels + Claims.dates) {
                        item.fields[key]?.takeIf { it.isNotBlank() }?.let { FieldRow(label, it) }
                    }
                    Text("Attach your receipt, warranty terms, photos and correspondence below.")
                } else item.fields["expiry"]?.takeIf { it.isNotBlank() }?.let { FieldRow("End or expiry date", app.vigil.security.vault.docs.shownExpiry(item)) }
                else -> {}
            }
            if (!readOnly) app.vigil.security.vault.docs.ExpirySection(item)

            if (!readOnly) OtherVersions(item, onCopy = ::copyToClipboard)

            // Notes
            if (item.notes.isNotBlank()) {
                Spacer(Modifier.height(16.dp))
                Text("Notes", style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
                Spacer(Modifier.height(4.dp))
                Text(raw(item.notes), style = MaterialTheme.typography.bodyMedium)
            }

            // Attached files (photos of documents, PDFs ...), encrypted with the vault key
            Spacer(Modifier.height(16.dp))
            if (!readOnly) AttachmentsSection(item)
            else if (item.attachments.isNotEmpty()) Text("Include attachments in your encrypted backup to recover them.")

            // Metadata
            Spacer(Modifier.height(24.dp))
            HorizontalDivider()
            Spacer(Modifier.height(8.dp))
            val df = SimpleDateFormat("MMM d, yyyy 'at' h:mm a", Locale.US)
            Text("Created: ${df.format(Date(item.created))}", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            Text("Updated: ${df.format(Date(item.updated))}", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
    }

    if (showDeleteConfirm) {
        AlertDialog(
            onDismissRequest = { showDeleteConfirm = false },
            title = { Text("Delete item?") },
            text = { Text("\"${item.title}\" will be permanently removed from your vault.") },
            confirmButton = { TextButton(onClick = {
                showDeleteConfirm = false
                if (VaultStore.delete(item.id)) onBack()
                else Toast.makeText(ctx, tr(VaultStore.lastError ?: "Could not delete"), Toast.LENGTH_LONG).show()
            }) { Text("Delete", color = MaterialTheme.colorScheme.error) } },
            dismissButton = { TextButton(onClick = { showDeleteConfirm = false }) { Text("Cancel") } }
        )
    }
}

/** Fields shown in the clear under "Also saved". Everything else could be a secret and is hidden until the person taps the eye. */
private val PLAIN_FIELDS = mapOf("title" to "Title", "username" to "Username", "email" to "Email", "url" to "Website", "cardholder" to "Cardholder", "full_name" to "Full name", "ssid" to "Network name", "security" to "Security", "issuer" to "Issuer")
private val HIDDEN_FIELDS = mapOf("notes" to "Notes", "password" to "Password", "totp_secret" to "Authenticator key", "number" to "Card number", "cvv" to "CVV", "expiry" to "Expiry", "zip" to "ZIP", "id_number" to "ID number", "dob" to "Date of birth", "address" to "Address", "words" to "Seed phrase", "derivation_path" to "Derivation path", "doc_kind" to "Document type", "remind" to "Reminder times")

/**
 * Two phones changed the same part of this item before they synced. The newest is in use; the others are listed here, on
 * every phone, until the person removes them.
 */
@Composable
private fun OtherVersions(item: VaultItem, onCopy: (String, String) -> Unit) {
    val others = remember(item) { app.vigil.security.vault.VaultVersions.others(item).asReversed() }
    if (others.isEmpty()) return
    val ctx = LocalContext.current
    var removing by remember { mutableStateOf<app.vigil.security.vault.VaultVersions.Other?>(null) }
    val df = remember { SimpleDateFormat("MMM d, yyyy 'at' h:mm a", Locale.US) }
    fun done(ok: Boolean) { if (!ok) Toast.makeText(ctx, tr(VaultStore.lastError ?: "Could not save"), Toast.LENGTH_LONG).show() }

    Spacer(Modifier.height(16.dp))
    Card(Modifier.fillMaxWidth()) {
        Column(Modifier.padding(16.dp)) {
            Text("Also saved on another phone", style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.Bold)
            Text("Two of your phones changed this item before they synced. The newest change is in use above. Check which one is right, then remove the rest.", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            others.forEach { other ->
                key(other) {
                    val plain = PLAIN_FIELDS[other.field]
                    val label = plain ?: HIDDEN_FIELDS[other.field] ?: other.field
                    if (plain != null) FieldRow(label, other.value, onCopy = { onCopy(label, other.value) })
                    else PasswordFieldRow(label, other.value, onCopy = { onCopy(label, other.value) })
                    Text("Saved ${df.format(Date(other.at))}", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    FlowRow {
                        TextButton({ done(VaultStore.useOther(item.id, other)) }) { Text("Use this one") }
                        TextButton({ removing = other }) { Text("Remove") }
                    }
                }
            }
        }
    }
    removing?.let { other ->
        AlertDialog(
            onDismissRequest = { removing = null },
            title = { Text("Remove this version?") },
            text = { Text("It will be gone from all your phones. The one in use stays.") },
            confirmButton = { TextButton(onClick = { removing = null; done(VaultStore.dropOther(item.id, other)) }) { Text("Remove", color = MaterialTheme.colorScheme.error) } },
            dismissButton = { TextButton(onClick = { removing = null }) { Text("Cancel") } }
        )
    }
}

// ════════════════════════════════════════════════════════════════════════════════
//  PASSKEY — read-only view
// ════════════════════════════════════════════════════════════════════════════════

/**
 * A passkey is shown, never edited: the site and Vigil made it together, and changing any part would break it.
 * Only the site, the user name and the two dates are read from the item. Its private key, credential id and user
 * handle are not displayed, not copied and not passed to any other composable. The one action is Delete.
 */
@Composable
private fun PasskeyDetailScreen(item: VaultItem, onBack: () -> Unit) {
    val ctx = LocalContext.current
    var showDeleteConfirm by remember { mutableStateOf(false) }
    val site = passkeySite(item)
    val rpId = item.fields["rpId"].orEmpty()
    val userName = item.fields["userName"].orEmpty().ifBlank { item.fields["userDisplayName"].orEmpty() }
    val displayName = item.fields["userDisplayName"].orEmpty()
    val df = remember { SimpleDateFormat("MMM d, yyyy 'at' h:mm a", Locale.US) }
    val created = item.fields["created"]?.toLongOrNull()?.takeIf { it > 0 } ?: item.created
    val lastUsed = item.fields["lastUsed"]?.toLongOrNull()?.takeIf { it > 0 }

    BackHandler(onBack = onBack)
    Scaffold(
        topBar = {
            TopAppBar(
                colors = app.vigil.security.ui.securityBarColors(),
                title = { Text(raw(site), maxLines = roomyLines(1), overflow = TextOverflow.Ellipsis) },
                navigationIcon = { IconButton(onClick = onBack) { Icon(Icons.Filled.ArrowBack, "Back") } },
                actions = { IconButton(onClick = { showDeleteConfirm = true }) { Icon(Icons.Outlined.Delete, "Delete passkey") } }
            )
        }
    ) { padding ->
        Column(Modifier.padding(padding).verticalScroll(rememberScrollState()).padding(16.dp)) {
            AssistChip(onClick = {}, label = { Text(item.type.label) },
                leadingIcon = { Icon(Icons.Outlined.VpnKey, null, Modifier.size(16.dp)) })
            Spacer(Modifier.height(16.dp))

            FieldRow("Site", if (rpId.isNotBlank() && !rpId.equals(site, ignoreCase = true)) "$site ($rpId)" else site)
            if (userName.isNotBlank()) FieldRow("User name", userName)
            if (displayName.isNotBlank() && displayName != userName) FieldRow("Name", displayName)
            FieldRow("Created", df.format(Date(created)))
            FieldRow("Last used", lastUsed?.let { df.format(Date(it)) } ?: "Not used yet")

            Spacer(Modifier.height(16.dp))
            Text(
                "A passkey signs you in to this site without a password. It is kept encrypted in your vault and can not be viewed, copied or edited.",
                style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant
            )
            Spacer(Modifier.height(24.dp))
            OutlinedButton(onClick = { showDeleteConfirm = true }, colors = ButtonDefaults.outlinedButtonColors(contentColor = MaterialTheme.colorScheme.error)) {
                Icon(Icons.Outlined.Delete, null, Modifier.size(18.dp)); Spacer(Modifier.width(8.dp)); Text("Delete passkey")
            }
        }
    }

    if (showDeleteConfirm) {
        AlertDialog(
            onDismissRequest = { showDeleteConfirm = false },
            title = { Text("Delete this passkey?") },
            text = {
                Text(
                    "Signing in to $site with this passkey will stop working. ShieldLark can not get it back. " +
                        "Make sure you have another way to sign in to this account first."
                )
            },
            confirmButton = { TextButton(onClick = {
                showDeleteConfirm = false
                if (VaultStore.delete(item.id)) onBack()
                else Toast.makeText(ctx, tr(VaultStore.lastError ?: "Could not delete"), Toast.LENGTH_LONG).show()
            }) { Text("Delete", color = MaterialTheme.colorScheme.error) } },
            dismissButton = { TextButton(onClick = { showDeleteConfirm = false }) { Text("Cancel") } }
        )
    }
}

@Composable
private fun FieldRow(label: String, value: String, onCopy: (() -> Unit)? = null) {
    Column(Modifier.fillMaxWidth().padding(vertical = 6.dp)) {
        Text(label, style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        Row(verticalAlignment = Alignment.CenterVertically) {
            Text(raw(value), style = MaterialTheme.typography.bodyLarge, modifier = Modifier.weight(1f))
            if (onCopy != null) IconButton(onClick = onCopy) { Icon(Icons.Outlined.ContentCopy, "Copy $label", Modifier.size(20.dp)) }
        }
    }
}

@Composable
private fun PasswordFieldRow(label: String, value: String, onCopy: (() -> Unit)? = null) {
    var visible by remember { mutableStateOf(false) }
    Column(Modifier.fillMaxWidth().padding(vertical = 6.dp)) {
        Text(label, style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        Row(verticalAlignment = Alignment.CenterVertically) {
            Text(
                if (visible) value else "•".repeat(value.length.coerceAtMost(20)),
                style = MaterialTheme.typography.bodyLarge.copy(fontFamily = if (visible) FontFamily.Monospace else FontFamily.Default),
                // Until the person reveals it, a screen reader says only that it is hidden (not even how long it is).
                modifier = if (visible) Modifier.weight(1f) else Modifier.weight(1f).spoken("Hidden")
            )
            IconButton(onClick = { visible = !visible }, modifier = Modifier.size(48.dp)) {
                Icon(if (visible) Icons.Filled.VisibilityOff else Icons.Filled.Visibility, if (visible) "Hide $label" else "Show $label", Modifier.size(20.dp))
            }
            if (onCopy != null) IconButton(onClick = onCopy) { Icon(Icons.Outlined.ContentCopy, "Copy $label", Modifier.size(20.dp)) }
        }
    }
}

@Composable
private fun TotpFieldRow(entry: TotpManager.TotpEntry, ctx: Context) {
    var code by remember(entry) { mutableStateOf(TotpManager.generateCode(entry)) }
    var remaining by remember(entry) { mutableIntStateOf(TotpManager.timeRemaining(entry.period)) }
    val period = entry.period.coerceAtLeast(1)

    LaunchedEffect(entry) {
        while (true) {
            val now = System.currentTimeMillis()
            code = TotpManager.generateCode(entry, now)
            remaining = TotpManager.timeRemaining(period)
            // Wake up right at the next period boundary (+ small slack) so the code never shows stale.
            val msToBoundary = period * 1000L - (now % (period * 1000L))
            delay(minOf(1000L, msToBoundary + 20L))
        }
    }

    Column(Modifier.fillMaxWidth().padding(vertical = 6.dp)) {
        Text("One-time code", style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        Row(verticalAlignment = Alignment.CenterVertically) {
            Text(
                // Grouped for reading aloud and typing: 123 456, or 1234 5678 for the eight-digit kind.
                when {
                    entry.steamGuard -> code
                    code.length == 6 -> code.chunked(3).joinToString(" ")
                    code.length == 8 -> code.chunked(4).joinToString(" ")
                    else -> code
                },
                style = MaterialTheme.typography.headlineMedium.copy(fontFamily = FontFamily.Monospace, letterSpacing = 4.sp),
                color = MaterialTheme.colorScheme.primary, modifier = Modifier.weight(1f)
            )
            Box(Modifier.sizeIn(minWidth = 32.dp, minHeight = 32.dp).picture("$remaining seconds left"), contentAlignment = Alignment.Center) {
                CircularProgressIndicator(
                    progress = { (remaining.toFloat() / period).coerceIn(0f, 1f) },
                    modifier = Modifier.size(28.dp), strokeWidth = 2.dp, strokeCap = StrokeCap.Round,
                    color = if (remaining <= 5) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.primary
                )
                Text("$remaining", style = MaterialTheme.typography.labelSmall)
            }
            Spacer(Modifier.width(4.dp))
            IconButton(onClick = { copySensitive(ctx, "Code", code) }) {
                Icon(Icons.Outlined.ContentCopy, "Copy one-time code", Modifier.size(20.dp))
            }
        }
    }
}

// ════════════════════════════════════════════════════════════════════════════════
//  ITEM EDIT / ADD FORM
// ════════════════════════════════════════════════════════════════════════════════

@Composable
private fun ItemEditScreen(
    existingItem: VaultItem?,
    isNew: Boolean,
    scanned: String?,
    onScanHandled: () -> Unit,
    onScan: () -> Unit,
    onSave: (VaultItem) -> Unit,
    onCancel: () -> Unit,
) {
    val ctx = LocalContext.current
    var title by remember { mutableStateOf(existingItem?.title ?: "") }
    var notes by remember { mutableStateOf(existingItem?.notes ?: "") }
    var favorite by remember { mutableStateOf(existingItem?.favorite ?: false) }
    val fields = remember { mutableStateMapOf<String, String>().also { it.putAll(existingItem?.fields ?: emptyMap()) } }
    val type = existingItem?.type ?: ItemType.LOGIN
    var showGenerator by remember { mutableStateOf(false) }
    var formError by remember { mutableStateOf<String?>(null) }
    var scanNotice by remember { mutableStateOf<String?>(null) }
    var replaceWith by remember { mutableStateOf<TotpManager.TotpEntry?>(null) }   // a scanned code waiting for "replace the current one?"
    LaunchedEffect(Unit) {
        // Items saved by older builds may keep the secret under another key: surface it in the editable field.
        if (existingItem != null && fields["totp_secret"].isNullOrBlank()) totpRaw(existingItem)?.let { fields["totp_secret"] = it }
    }

    /** Puts a scanned code into the form. Title, user name and website are only filled where the form is still empty. */
    fun useCode(entry: TotpManager.TotpEntry) {
        val filled = OtpLogin.fill(title, fields.toMap(), entry)
        title = filled.title
        fields.clear(); fields.putAll(filled.fields)
        formError = null
        Toast.makeText(ctx, tr("Authenticator code added. Tap Save to keep it."), Toast.LENGTH_LONG).show()
    }

    fun offerCode(entry: TotpManager.TotpEntry) {
        val current = fields["totp_secret"].orEmpty()
        val currentEntry = if (current.isBlank()) null else TotpManager.parseAny(current)
        when {
            current.isBlank() -> useCode(entry)
            currentEntry != null && currentEntry.secret.contentEquals(entry.secret) -> scanNotice = "This login already has this authenticator code. Nothing was changed."
            else -> replaceWith = entry
        }
    }

    // The scanner belongs to the vault's main screen; what it read for this form arrives here.
    LaunchedEffect(scanned) {
        val text = scanned ?: return@LaunchedEffect
        onScanHandled()
        if (type != ItemType.LOGIN) return@LaunchedEffect
        when (val r = OtpScan.read(text)) {
            is OtpScan.Result.Code -> offerCode(r.entry)
            is OtpScan.Result.Export -> {
                val accounts = r.payload.accounts
                val only = if (accounts.size == 1 && r.payload.partCount == 1) accounts[0].toEntry() else null
                if (only != null) offerCode(only)
                else scanNotice = "This QR code is a Google Authenticator export, which can hold several accounts. " +
                    "To choose which ones to import, go back to the vault's main screen and tap the QR button there."
            }
            is OtpScan.Result.Refused -> scanNotice = r.message
        }
    }

    BackHandler(onBack = onCancel)
    Scaffold(
        topBar = {
            TopAppBar(
                colors = app.vigil.security.ui.securityBarColors(),
                title = { Text(if (isNew) "Add ${type.label}" else "Edit ${type.label}") },
                navigationIcon = { IconButton(onClick = onCancel) { Icon(Icons.Filled.Close, "Cancel") } },
                actions = {
                    TextButton(onClick = {
                        if (title.isBlank()) return@TextButton
                        if (type == ItemType.LOGIN) {
                            val problem = OtpScan.fieldProblem(fields["totp_secret"].orEmpty())
                            if (problem != null) { formError = problem; return@TextButton }
                        }
                        val clean = fields.toMap().filterValues { it.isNotBlank() }.toMutableMap()
                        if (existingItem != null && Claims.record(existingItem)) {
                            val error = Claims.normalize(clean)
                            if (error != null) { formError = error; return@TextButton }
                        }
                        // Legacy keys written by older screens are folded into the one this form edits.
                        if (type == ItemType.LOGIN) { clean.remove("totp"); clean.remove("totp secret") }
                        // A date is saved in the one clear form, unless the person left it as it was.
                        if (type != ItemType.CARD) clean["expiry"]?.let { clean["expiry"] = app.vigil.security.vault.docs.DocDates.saved(it, existingItem?.fields?.get("expiry")) }
                        formError = null
                        onSave((existingItem ?: VaultItem(type = type, title = title)).copy(
                            // A title the person did not touch is left exactly as it was, so it does not count as a change.
                            title = if (title == existingItem?.title) title else title.trim(), fields = clean, notes = notes, favorite = favorite
                        ))
                    }, enabled = title.isNotBlank()) { Text("Save", fontWeight = FontWeight.Bold) }
                }
            )
        }
    ) { padding ->
        Column(Modifier.padding(padding).verticalScroll(rememberScrollState()).padding(16.dp)) {
            formError?.let { Text(it, modifier = Modifier.announced(), color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodySmall); Spacer(Modifier.height(8.dp)) }
            OutlinedTextField(value = title, onValueChange = { title = it }, label = { Text("Title") }, modifier = Modifier.fillMaxWidth(), singleLine = true)
            Spacer(Modifier.height(12.dp))

            // Dynamic fields by type
            when (type) {
                ItemType.LOGIN -> {
                    EditField(fields, "url", "Website URL", KeyboardType.Uri)
                    EditField(fields, "username", "Username")
                    EditField(fields, "email", "Email", KeyboardType.Email)
                    PasswordEditField(fields, "password", "Password", onGenerate = { showGenerator = true })
                    VaultOtpField(fields, onScan = onScan)
                }
                ItemType.CARD -> {
                    EditField(fields, "cardholder", "Cardholder name")
                    EditField(fields, "number", "Card number", KeyboardType.Number)
                    Row(Modifier.fillMaxWidth()) {
                        Box(Modifier.weight(1f).padding(end = 8.dp)) { EditField(fields, "expiry", "MM/YY") }
                        Box(Modifier.weight(1f)) { EditField(fields, "cvv", "CVV", KeyboardType.Number) }
                    }
                    EditField(fields, "zip", "ZIP code", KeyboardType.Number)
                }
                ItemType.IDENTITY -> {
                    EditField(fields, "full_name", "Full name")
                    EditField(fields, "dob", "Date of birth")
                    EditField(fields, "address", "Address")
                    EditField(fields, "id_number", "ID number")
                    EditField(fields, "issuer", "Issuing authority")
                    app.vigil.security.vault.docs.ExpiryField(fields["expiry"].orEmpty(), "Expiry date") { fields["expiry"] = it }
                    app.vigil.security.vault.docs.DocKindChips(fields)
                }
                ItemType.SEED -> {
                    OutlinedTextField(
                        value = fields["words"] ?: "", onValueChange = { fields["words"] = it },
                        label = { Text("Seed phrase") }, modifier = Modifier.fillMaxWidth().heightIn(min = 120.dp),
                        maxLines = 5
                    )
                    val wordCount = (fields["words"] ?: "").trim().split(Regex("\\s+")).filter { it.isNotBlank() }.size
                    Text("$wordCount words", style = MaterialTheme.typography.bodySmall,
                        color = if (wordCount in listOf(12, 15, 18, 21, 24)) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.error)
                    Spacer(Modifier.height(8.dp))
                    EditField(fields, "derivation_path", "Derivation path (e.g. m/44'/60'/0'/0)")
                }
                ItemType.WIFI -> {
                    EditField(fields, "ssid", "Network name (SSID)")
                    PasswordEditField(fields, "password", "Password", onGenerate = { showGenerator = true })
                    // Security type dropdown
                    var expanded by remember { mutableStateOf(false) }
                    val security = fields["security"] ?: "WPA2"
                    ExposedDropdownMenuBox(expanded = expanded, onExpandedChange = { expanded = it }) {
                        OutlinedTextField(value = security, onValueChange = {}, readOnly = true,
                            label = { Text("Security") }, modifier = Modifier.fillMaxWidth().menuAnchor(),
                            trailingIcon = { ExposedDropdownMenuDefaults.TrailingIcon(expanded) })
                        ExposedDropdownMenu(expanded = expanded, onDismissRequest = { expanded = false }) {
                            listOf("WPA3", "WPA2", "WPA", "WEP", "None").forEach { s ->
                                DropdownMenuItem(text = { Text(s) }, onClick = { fields["security"] = s; expanded = false })
                            }
                        }
                    }
                }
                // A passkey is never opened here (see PasskeyDetailScreen); the branch only keeps the list complete.
                ItemType.NOTE, ItemType.OTHER -> if (existingItem != null && Claims.record(existingItem)) {
                    Text("Warranty and claims", style = MaterialTheme.typography.titleMedium)
                    Text("Save first, then open the record to attach evidence. Your existing vault backup and sync settings apply.")
                    for ((key, label) in Claims.labels) EditField(fields, key, label)
                    for ((key, label) in Claims.dates) {
                        app.vigil.security.vault.docs.ExpiryField(fields[key].orEmpty(), label) { fields[key] = it }
                    }
                    Text("Only the claim deadline uses vault reminders. Clear that date to stop them.")
                    Text("Claim status", fontWeight = FontWeight.Bold)
                    Claims.statuses.forEach { status ->
                        Row(Modifier.fillMaxWidth().choiceRow(fields["claim_status"] == status) { fields["claim_status"] = status }, verticalAlignment = Alignment.CenterVertically) {
                            RadioButton(fields["claim_status"] == status, null, Modifier.padding(14.dp))
                            Text(status)
                        }
                    }
                } else app.vigil.security.vault.docs.ExpiryField(fields["expiry"].orEmpty(), "End or expiry date (optional)") { fields["expiry"] = it }
                ItemType.PASSKEY -> {}
            }

            Spacer(Modifier.height(12.dp))
            OutlinedTextField(
                value = notes, onValueChange = { notes = it },
                label = { Text("Notes") }, modifier = Modifier.fillMaxWidth().heightIn(min = 120.dp), maxLines = 6
            )

            Spacer(Modifier.height(12.dp))
            Row(Modifier.toggleRow(favorite, role = Role.Checkbox) { favorite = it }, verticalAlignment = Alignment.CenterVertically) {
                Checkbox(checked = favorite, onCheckedChange = null, modifier = Modifier.padding(14.dp))
                Text("Favorite")
            }
        }
    }

    if (showGenerator) {
        GeneratorDialog(
            onDismiss = { showGenerator = false },
            onUse = { generated -> fields["password"] = generated; showGenerator = false }
        )
    }
    scanNotice?.let { message -> VaultOtpNotice("Not added", message) { scanNotice = null } }
    replaceWith?.let { entry ->
        AlertDialog(
            onDismissRequest = { replaceWith = null },
            title = { Text("Replace the authenticator code?") },
            text = { Text("This login already has an authenticator code. If you replace it and save, ShieldLark stops making the old codes. Only do this if the site gave you this new QR code.") },
            confirmButton = { TextButton(onClick = { replaceWith = null; useCode(entry) }) { Text("Replace", color = MaterialTheme.colorScheme.error) } },
            dismissButton = { TextButton(onClick = { replaceWith = null }) { Text("Keep the current one") } }
        )
    }
}

@Composable
private fun EditField(fields: MutableMap<String, String>, key: String, label: String, keyboardType: KeyboardType = KeyboardType.Text) {
    OutlinedTextField(
        value = fields[key] ?: "", onValueChange = { fields[key] = it },
        label = { Text(label) }, modifier = Modifier.fillMaxWidth().padding(vertical = 4.dp),
        singleLine = true, keyboardOptions = KeyboardOptions(keyboardType = keyboardType)
    )
}

@Composable
private fun PasswordEditField(fields: MutableMap<String, String>, key: String, label: String, onGenerate: () -> Unit) {
    var visible by remember { mutableStateOf(false) }
    OutlinedTextField(
        value = fields[key] ?: "", onValueChange = { fields[key] = it },
        label = { Text(label) }, modifier = Modifier.fillMaxWidth().padding(vertical = 4.dp),
        singleLine = true,
        visualTransformation = if (visible) VisualTransformation.None else PasswordVisualTransformation(),
        trailingIcon = {
            Row {
                IconButton(onClick = { visible = !visible }) { Icon(if (visible) Icons.Filled.VisibilityOff else Icons.Filled.Visibility, if (visible) "Hide password" else "Show password") }
                IconButton(onClick = onGenerate) { Icon(Icons.Outlined.Casino, "Generate") }
            }
        }
    )
    val pw = fields[key] ?: ""
    if (pw.isNotBlank()) {
        val s = remember(pw) { PasswordGenerator.measureStrength(pw) }
        StrengthBar(s)
    }
}

// ════════════════════════════════════════════════════════════════════════════════
//  PASSWORD GENERATOR DIALOG
// ════════════════════════════════════════════════════════════════════════════════

@Composable
fun GeneratorDialog(onDismiss: () -> Unit, onUse: ((String) -> Unit)?) {
    var mode by remember { mutableIntStateOf(0) } // 0=random, 1=passphrase, 2=PIN, 3=pronounceable
    var length by remember { mutableFloatStateOf(16f) }
    var uppercase by remember { mutableStateOf(true) }
    var lowercase by remember { mutableStateOf(true) }
    var digits by remember { mutableStateOf(true) }
    var symbols by remember { mutableStateOf(true) }
    var excludeAmbiguous by remember { mutableStateOf(false) }
    var wordCount by remember { mutableFloatStateOf(5f) }
    var separator by remember { mutableStateOf("-") }
    var capitalize by remember { mutableStateOf(true) }
    var includeNumber by remember { mutableStateOf(true) }
    var pinLength by remember { mutableFloatStateOf(6f) }
    var generated by remember { mutableStateOf("") }
    val strength = remember(generated) { PasswordGenerator.measureStrength(generated) }
    val ctx = LocalContext.current

    fun generate() {
        generated = when (mode) {
            0 -> PasswordGenerator.generatePassword(PasswordGenerator.CharOptions(length.toInt(), uppercase, lowercase, digits, symbols, excludeAmbiguous))
            1 -> PasswordGenerator.generatePassphrase(PasswordGenerator.PassphraseOptions(wordCount.toInt(), separator, capitalize, includeNumber))
            2 -> PasswordGenerator.generatePin(pinLength.toInt())
            3 -> PasswordGenerator.generatePronounceable(length.toInt())
            else -> ""
        }
    }

    LaunchedEffect(Unit) { generate() }

    Dialog(onDismissRequest = onDismiss, properties = DialogProperties(usePlatformDefaultWidth = false)) {
        Card(Modifier.fillMaxWidth(0.95f).padding(16.dp), shape = RoundedCornerShape(28.dp)) {
            Column(Modifier.padding(24.dp).verticalScroll(rememberScrollState())) {
                Text("Password Generator", modifier = Modifier.asHeading(), style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.Bold)
                Spacer(Modifier.height(16.dp))

                // Generated password display
                Surface(tonalElevation = 2.dp, shape = RoundedCornerShape(12.dp), modifier = Modifier.fillMaxWidth()) {
                    Column(Modifier.padding(16.dp)) {
                        Text(
                            generated.ifBlank { "—" },
                            style = MaterialTheme.typography.bodyLarge.copy(fontFamily = FontFamily.Monospace, fontSize = 18.sp),
                            modifier = Modifier.fillMaxWidth()
                        )
                        Spacer(Modifier.height(8.dp))
                        StrengthBar(strength)
                        Text("Crack time: ${strength.crackTime}", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    }
                }
                Spacer(Modifier.height(12.dp))

                // Action buttons
                FlowRow(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceEvenly, verticalArrangement = Arrangement.spacedBy(4.dp)) {
                    OutlinedButton(onClick = { generate() }) { Icon(Icons.Filled.Refresh, null, Modifier.size(16.dp)); Spacer(Modifier.width(4.dp)); Text("Regenerate") }
                    OutlinedButton(onClick = {
                        if (generated.isNotBlank()) {
                            copySensitive(ctx, "Password", generated)
                            PasswordGenerator.addToHistory(generated, listOf("random", "passphrase", "pin", "pronounceable").getOrElse(mode) { "random" })
                        }
                    }) { Icon(Icons.Outlined.ContentCopy, null, Modifier.size(16.dp)); Spacer(Modifier.width(4.dp)); Text("Copy") }
                }
                Spacer(Modifier.height(16.dp))

                // Mode tabs
                val modes = listOf("Random", "Passphrase", "PIN", "Readable")
                SingleChoiceSegmentedButtonRow(Modifier.fillMaxWidth()) {
                    modes.forEachIndexed { i, label ->
                        SegmentedButton(selected = mode == i, onClick = { mode = i; generate() }, shape = SegmentedButtonDefaults.itemShape(i, modes.size)) { Text(label, maxLines = roomyLines(1), fontSize = 12.sp) }
                    }
                }
                Spacer(Modifier.height(12.dp))

                // Mode-specific options
                when (mode) {
                    0, 3 -> {
                        Text("Length: ${length.toInt()}", style = MaterialTheme.typography.labelMedium)
                        Slider(value = length, onValueChange = { length = it; generate() }, modifier = Modifier.spoken("Length", "${length.toInt()}"), valueRange = 8f..64f, steps = 55)
                        if (mode == 0) {
                            FlowRow(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalArrangement = Arrangement.spacedBy(4.dp)) {
                                FilterChip(selected = uppercase, onClick = { uppercase = !uppercase; generate() }, label = { Text("A-Z") })
                                FilterChip(selected = lowercase, onClick = { lowercase = !lowercase; generate() }, label = { Text("a-z") })
                                FilterChip(selected = digits, onClick = { digits = !digits; generate() }, label = { Text("0-9") })
                                FilterChip(selected = symbols, onClick = { symbols = !symbols; generate() }, label = { Text("!@#") })
                            }
                            Row(modifier = Modifier.toggleRow(excludeAmbiguous, role = Role.Checkbox) { excludeAmbiguous = it; generate() }, verticalAlignment = Alignment.CenterVertically) {
                                Checkbox(checked = excludeAmbiguous, onCheckedChange = null, modifier = Modifier.padding(14.dp))
                                Text("Exclude ambiguous (0O1lI)", style = MaterialTheme.typography.bodySmall)
                            }
                        }
                    }
                    1 -> {
                        Text("Words: ${wordCount.toInt()}", style = MaterialTheme.typography.labelMedium)
                        Slider(value = wordCount, onValueChange = { wordCount = it; generate() }, modifier = Modifier.spoken("Words", "${wordCount.toInt()}"), valueRange = 3f..10f, steps = 6)
                        OutlinedTextField(value = separator, onValueChange = { separator = it; generate() }, label = { Text("Separator") }, modifier = Modifier.fillMaxWidth(), singleLine = true)
                        Row(modifier = Modifier.toggleRow(capitalize, role = Role.Checkbox) { capitalize = it; generate() }, verticalAlignment = Alignment.CenterVertically) {
                            Checkbox(checked = capitalize, onCheckedChange = null, modifier = Modifier.padding(14.dp))
                            Text("Capitalize words", style = MaterialTheme.typography.bodySmall)
                        }
                        Row(modifier = Modifier.toggleRow(includeNumber, role = Role.Checkbox) { includeNumber = it; generate() }, verticalAlignment = Alignment.CenterVertically) {
                            Checkbox(checked = includeNumber, onCheckedChange = null, modifier = Modifier.padding(14.dp))
                            Text("Include a number", style = MaterialTheme.typography.bodySmall)
                        }
                    }
                    2 -> {
                        Text("Digits: ${pinLength.toInt()}", style = MaterialTheme.typography.labelMedium)
                        Slider(value = pinLength, onValueChange = { pinLength = it; generate() }, modifier = Modifier.spoken("Digits", "${pinLength.toInt()}"), valueRange = 4f..12f, steps = 7)
                    }
                }

                Spacer(Modifier.height(16.dp))
                FlowRow(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.End, verticalArrangement = Arrangement.spacedBy(4.dp)) {
                    TextButton(onClick = onDismiss) { Text("Cancel") }
                    if (onUse != null) {
                        Spacer(Modifier.width(8.dp))
                        Button(onClick = {
                            if (generated.isNotBlank()) {
                                PasswordGenerator.addToHistory(generated, listOf("random", "passphrase", "pin", "pronounceable").getOrElse(mode) { "random" })
                                onUse(generated)
                            }
                        }) { Text("Use Password") }
                    }
                }
            }
        }
    }
}

// ════════════════════════════════════════════════════════════════════════════════
//  STRENGTH BAR
// ════════════════════════════════════════════════════════════════════════════════

@Composable
fun StrengthBar(result: PasswordGenerator.StrengthResult) {
    val color = when (result.strength) {
        Strength.VERY_WEAK -> Color(0xFFE53935).readable()
        Strength.WEAK -> Color(0xFFFF9800).readable()
        Strength.FAIR -> Color(0xFFFFC107).readable()
        Strength.STRONG -> Color(0xFF66BB6A).readable()
        Strength.VERY_STRONG -> Color(0xFF2E7D32).readable()
    }
    val progress = (result.strength.score + 1f) / 5f

    Column {
        LinearProgressIndicator(
            progress = { progress }, modifier = Modifier.fillMaxWidth().height(4.dp).clip(RoundedCornerShape(2.dp)).decorative(),   // the word below says it
            color = color, trackColor = MaterialTheme.colorScheme.outlineVariant
        )
        Spacer(Modifier.height(2.dp))
        Text(result.strength.label, Modifier.spoken("Password strength: ${result.strength.label}"), style = MaterialTheme.typography.labelSmall, color = color)
    }
}

// ════════════════════════════════════════════════════════════════════════════════
//  HEALTH DASHBOARD
// ════════════════════════════════════════════════════════════════════════════════

@Composable
private fun HealthDashboardScreen(items: List<VaultItem>, onBack: () -> Unit) {
    var report by remember { mutableStateOf<PasswordHealth.HealthReport?>(null) }
    var loading by remember { mutableStateOf(true) }
    val scope = rememberCoroutineScope()

    LaunchedEffect(items) {
        loading = true
        // Offline checks are instant; the breach lookup (HIBP k-anonymity) needs the network and runs off the main thread.
        report = runCatching { PasswordHealth.auditOnline(items) }.getOrElse { runCatching { PasswordHealth.audit(items) }.getOrNull() }
        loading = false
    }

    BackHandler(onBack = onBack)
    Scaffold(
        topBar = { TopAppBar(colors = app.vigil.security.ui.securityBarColors(), title = { Text("Password Health", modifier = Modifier.asHeading()) }, navigationIcon = { IconButton(onClick = onBack) { Icon(Icons.Filled.ArrowBack, "Back") } }) }
    ) { padding ->
        if (loading) {
            Box(Modifier.fillMaxSize().padding(padding), contentAlignment = Alignment.Center) {
                Column(horizontalAlignment = Alignment.CenterHorizontally) {
                    CircularProgressIndicator()
                    Spacer(Modifier.height(16.dp))
                    Text("Auditing passwords…", color = MaterialTheme.colorScheme.onSurfaceVariant)
                }
            }
        } else {
            val r = report ?: return@Scaffold
            LazyColumn(Modifier.padding(padding).padding(16.dp)) {
                // Score card
                item {
                    Card(Modifier.fillMaxWidth(), colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.primaryContainer)) {
                        Column(Modifier.padding(24.dp), horizontalAlignment = Alignment.CenterHorizontally) {
                            val scoreColor = when {
                                r.overallScore >= 80 -> Color(0xFF2E7D32).readable()
                                r.overallScore >= 50 -> Color(0xFFFFC107).readable()
                                else -> Color(0xFFE53935).readable()
                            }
                            Box(Modifier.sizeIn(minWidth = 100.dp, minHeight = 100.dp).picture("Password health, ${r.overallScore} out of 100"), contentAlignment = Alignment.Center) {
                                CircularProgressIndicator(
                                    progress = { r.overallScore / 100f }, modifier = Modifier.size(100.dp),
                                    strokeWidth = 8.dp, strokeCap = StrokeCap.Round, color = scoreColor,
                                    trackColor = MaterialTheme.colorScheme.surfaceVariant
                                )
                                Text("${r.overallScore}", style = MaterialTheme.typography.headlineLarge, fontWeight = FontWeight.Bold, color = scoreColor)
                            }
                            Spacer(Modifier.height(8.dp))
                            Text(
                                when {
                                    r.overallScore >= 90 -> "Excellent"
                                    r.overallScore >= 70 -> "Good"
                                    r.overallScore >= 50 -> "Needs work"
                                    else -> "At risk"
                                },
                                style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold
                            )
                            Text("${r.entries.size} passwords checked", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                            Text(
                                when {
                                    r.breachChecked == 0 && r.breachCheckFailed == 0 -> "No breach lookups were made."
                                    r.breachCheckFailed > 0 -> "Breach check: ${r.breachCheckFailed} of ${r.breachChecked + r.breachCheckFailed} lookups failed (offline?). Those passwords are NOT confirmed safe."
                                    else -> "Breach check: ${r.breachChecked} password(s) checked against Have I Been Pwned (only a 5-character hash prefix was sent)."
                                },
                                style = MaterialTheme.typography.labelSmall,
                                color = if (r.breachCheckFailed > 0) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        }
                    }
                    Spacer(Modifier.height(16.dp))
                }

                // Summary chips
                item {
                    FlowRow(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceEvenly, verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        SummaryChip("Breached", r.breachedCount, Color(0xFFE53935).readable())
                        SummaryChip("Reused", r.reusedCount, Color(0xFFFF9800).readable())
                        SummaryChip("Weak", r.weakCount, Color(0xFFFFC107).readable())
                        SummaryChip("Old", r.oldCount, Color(0xFF90A4AE).readable())
                    }
                    Spacer(Modifier.height(16.dp))
                }

                // Issues — flatten entries with problems into a displayable list
                val entriesWithIssues = r.entries.filter { it.issues.isNotEmpty() }
                if (entriesWithIssues.isNotEmpty()) {
                    item { Text("Issues", modifier = Modifier.asHeading(), style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold) }
                    items(entriesWithIssues) { entry ->
                        val worstIssue = entry.issues.first()
                        val issueColor = when (worstIssue) {
                            PasswordHealth.HealthIssue.BREACHED -> Color(0xFFE53935).readable()
                            PasswordHealth.HealthIssue.REUSED, PasswordHealth.HealthIssue.WEAK -> Color(0xFFFF9800).readable()
                            else -> Color(0xFF42A5F5).readable()
                        }
                        val issueIcon = when (worstIssue) {
                            PasswordHealth.HealthIssue.BREACHED -> Icons.Filled.Warning
                            PasswordHealth.HealthIssue.REUSED -> Icons.Filled.FileCopy
                            PasswordHealth.HealthIssue.WEAK, PasswordHealth.HealthIssue.SHORT,
                            PasswordHealth.HealthIssue.NO_SPECIAL, PasswordHealth.HealthIssue.NO_NUMBERS,
                            PasswordHealth.HealthIssue.COMMON_PATTERN -> Icons.Filled.SecurityUpdateWarning
                            PasswordHealth.HealthIssue.OLD -> Icons.Filled.Schedule
                        }
                        val itemTitle = items.find { it.id == entry.entryId }?.title ?: entry.entryId
                        val description = entry.issues.joinToString(", ") { it.name.lowercase().replace('_', ' ') }
                        ListItem(
                            headlineContent = { Text(raw(itemTitle), fontWeight = FontWeight.Medium) },
                            supportingContent = { Text(description, style = MaterialTheme.typography.bodySmall) },
                            leadingContent = { Icon(issueIcon, null, tint = issueColor) },
                            modifier = Modifier.padding(vertical = 2.dp)
                        )
                    }
                } else {
                    item {
                        Box(Modifier.fillMaxWidth().padding(32.dp), contentAlignment = Alignment.Center) {
                            Column(horizontalAlignment = Alignment.CenterHorizontally) {
                                Icon(Icons.Filled.CheckCircle, null, tint = Color(0xFF2E7D32).readable(), modifier = Modifier.size(48.dp))
                                Spacer(Modifier.height(8.dp))
                                Text(if (r.entries.isEmpty()) "No passwords to audit yet" else if (r.breachCheckFailed > 0) "No issues found in the checks that ran" else "No issues found", style = MaterialTheme.typography.bodyLarge)
                            }
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun SummaryChip(label: String, count: Int, color: Color) {
    Surface(shape = RoundedCornerShape(12.dp), tonalElevation = 1.dp, modifier = Modifier.widthIn(min = 76.dp)) {
        Column(Modifier.padding(8.dp), horizontalAlignment = Alignment.CenterHorizontally) {
            Text("$count", style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.Bold, color = color)
            Text(label, style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
    }
}

// ════════════════════════════════════════════════════════════════════════════════
//  VAULT SETTINGS
// ════════════════════════════════════════════════════════════════════════════════

/**
 * LEAD: the two functions below are the only places in this file that name the other builders' screens.
 * `PasskeySettingsHost` opens app.vigil.security.passkey.PasskeySettingsScreen(onBack) and `VaultSyncHost` opens
 * app.vigil.security.ui.screens.VaultSyncScreen(onBack). They are reached from the "Passkeys" and
 * "Sync between my devices" rows of VaultSettingsScreen. The system Back button is handled here so it returns to
 * the vault settings even if the hosted screen does not handle it itself (a handler of its own, composed later, wins).
 */
@Composable
private fun PasskeySettingsHost(onBack: () -> Unit) {
    BackHandler(onBack = onBack)
    app.vigil.security.passkey.PasskeySettingsScreen(onBack)
}

@Composable
private fun VaultSyncHost(onBack: () -> Unit) {
    BackHandler(onBack = onBack)
    VaultSyncScreen(onBack)
}

private enum class SettingsPage { MAIN, PASSKEYS, SYNC }

@Composable
private fun VaultSettingsScreen(onBack: () -> Unit) {
    var page by remember { mutableStateOf(SettingsPage.MAIN) }
    when (page) {
        SettingsPage.PASSKEYS -> { PasskeySettingsHost(onBack = { page = SettingsPage.MAIN }); return }
        SettingsPage.SYNC -> { VaultSyncHost(onBack = { page = SettingsPage.MAIN }); return }
        SettingsPage.MAIN -> Unit
    }
    BackHandler(onBack = onBack)
    var showChangePassword by remember { mutableStateOf(false) }
    var autoLock by remember { mutableIntStateOf(Prefs.vaultAutoLockSec) }
    var biometricEnabled by remember { mutableStateOf(VaultStore.biometricEnrolled()) }
    val ctx = LocalContext.current
    val scope = rememberCoroutineScope()
    val owner = app.vigil.security.guardian.rememberOwnerCheck()

    var showCsvImport by remember { mutableStateOf(false) }
    if (showCsvImport) { app.vigil.security.vault.VaultImportScreen(onBack = { showCsvImport = false }); return }
    Scaffold(
        topBar = { TopAppBar(colors = app.vigil.security.ui.securityBarColors(), title = { Text("Vault Settings", modifier = Modifier.asHeading()) }, navigationIcon = { IconButton(onClick = onBack) { Icon(Icons.Filled.ArrowBack, "Back") } }) }
    ) { padding ->
        Column(Modifier.padding(padding).verticalScroll(rememberScrollState()).padding(16.dp)) {
            // Change master password
            ListItem(
                headlineContent = { Text("Change master password") },
                supportingContent = { Text("Re-encrypts the entire vault") },
                leadingContent = { Icon(Icons.Outlined.Password, null) },
                modifier = Modifier.clickable(role = Role.Button) { showChangePassword = true }
            )
            HorizontalDivider()

            // Auto-lock timeout
            ListItem(
                headlineContent = { Text("Auto-lock timeout") },
                supportingContent = {
                    Text(when (autoLock) { 0 -> "Never"; 30 -> "30 seconds"; 60 -> "1 minute"; 120 -> "2 minutes"; 300 -> "5 minutes"; 600 -> "10 minutes"; else -> "$autoLock seconds" })
                },
                leadingContent = { Icon(Icons.Outlined.Timer, null) }
            )
            FlowRow(Modifier.fillMaxWidth().padding(horizontal = 16.dp), horizontalArrangement = Arrangement.SpaceEvenly, verticalArrangement = Arrangement.spacedBy(4.dp)) {
                listOf(30 to "30s", 60 to "1m", 120 to "2m", 300 to "5m", 600 to "10m", 0 to "Off").forEach { (sec, label) ->
                    FilterChip(selected = autoLock == sec, onClick = { autoLock = sec; Prefs.vaultAutoLockSec = sec }, label = { Text(label) })
                }
            }
            Spacer(Modifier.height(8.dp))
            HorizontalDivider()

            app.vigil.security.vault.docs.RemindersSwitch()
            HorizontalDivider()

            // Biometric toggle
            ListItem(
                headlineContent = { Text("Biometric unlock") },
                supportingContent = { Text("Use fingerprint or face to unlock") },
                leadingContent = { Icon(Icons.Outlined.Fingerprint, null) },
                trailingContent = {
                    Switch(checked = biometricEnabled, modifier = Modifier.spoken("Biometric unlock"), onCheckedChange = { enabled ->
                        if (enabled) {
                            val activity = ctx.findFragmentActivity()
                            if (activity == null) { Toast.makeText(ctx, tr("Biometric prompt unavailable here"), Toast.LENGTH_SHORT).show(); return@Switch }
                            val cipher = runCatching { VaultStore.biometricEncryptCipher() }.getOrElse {
                                Toast.makeText(ctx, tr("Biometrics are not set up on this device (enroll a fingerprint or face in system settings first)."), Toast.LENGTH_LONG).show()
                                return@Switch
                            }
                            val prompt = BiometricPrompt(activity, ContextCompat.getMainExecutor(activity), object : BiometricPrompt.AuthenticationCallback() {
                                override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                                    val c = result.cryptoObject?.cipher
                                    val ok = c != null && runCatching { VaultStore.enrollBiometric(c) }.isSuccess
                                    biometricEnabled = ok && VaultStore.biometricEnrolled()
                                    if (!ok) Toast.makeText(ctx, tr("Could not enable biometric unlock"), Toast.LENGTH_LONG).show()
                                }
                                override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                                    if (errorCode != BiometricPrompt.ERROR_USER_CANCELED && errorCode != BiometricPrompt.ERROR_NEGATIVE_BUTTON && errorCode != BiometricPrompt.ERROR_CANCELED)
                                        Toast.makeText(ctx, tr("Biometric error: $errString"), Toast.LENGTH_LONG).show()
                                }
                            })
                            runCatching {
                                prompt.authenticate(
                                    BiometricPrompt.PromptInfo.Builder().setTitle(tr("Enable Biometric Unlock")).setSubtitle(tr("Verify your identity")).setNegativeButtonText(tr("Cancel")).build(),
                                    BiometricPrompt.CryptoObject(cipher)
                                )
                            }.onFailure { Toast.makeText(ctx, tr("Could not start biometric prompt"), Toast.LENGTH_LONG).show() }
                        } else {
                            VaultStore.disableBiometric(); biometricEnabled = false
                        }
                    })
                }
            )
            HorizontalDivider()

            // Passkeys (the passkey builder's screen)
            ListItem(
                headlineContent = { Text("Passkeys") },
                supportingContent = { Text("Sign in to sites without a password, with passkeys kept in this vault") },
                leadingContent = { Icon(Icons.Outlined.VpnKey, null) },
                trailingContent = { Icon(Icons.Filled.ChevronRight, null) },
                modifier = Modifier.clickable(role = Role.Button) { page = SettingsPage.PASSKEYS }
            )
            HorizontalDivider()

            // Sync (the sync builder's screen)
            ListItem(
                headlineContent = { Text("Sync between my devices") },
                supportingContent = { Text("Keep your vault the same on your own phones and tablets") },
                leadingContent = { Icon(Icons.Outlined.Sync, null) },
                trailingContent = { Icon(Icons.Filled.ChevronRight, null) },
                modifier = Modifier.clickable(role = Role.Button) { page = SettingsPage.SYNC }
            )
            HorizontalDivider()

            // Export
            ListItem(
                headlineContent = { Text("Export encrypted backup") },
                supportingContent = { Text("Save an encrypted copy of your vault, with or without the attached files") },
                leadingContent = { Icon(Icons.Outlined.FileDownload, null) },
                modifier = Modifier.clickable(role = Role.Button) {
                    owner.run("Save a vault backup?", "save a vault backup") { VaultBackupJob.begin(ctx) }
                }
            )
            HorizontalDivider()

            // Import
            ListItem(
                headlineContent = { Text("Import encrypted backup") },
                supportingContent = { Text("Merge items from a ShieldLark backup; existing items are never overwritten") },
                leadingContent = { Icon(Icons.Outlined.FileUpload, null) },
                modifier = Modifier.clickable(role = Role.Button) {
                    VaultBackupJob.wantImport = true
                }
            )
            HorizontalDivider()
            ListItem(
                headlineContent = { Text("Import from another password manager") },
                supportingContent = { Text("Reads a CSV file on this phone, then helps you delete it") },
                leadingContent = { Icon(Icons.Outlined.FileUpload, null) },
                modifier = Modifier.clickable(role = Role.Button) { showCsvImport = true }
            )
            HorizontalDivider()

            // Clear password history
            ListItem(
                headlineContent = { Text("Clear generator history") },
                supportingContent = { Text("Delete all previously generated passwords") },
                leadingContent = { Icon(Icons.Outlined.DeleteSweep, null) },
                modifier = Modifier.clickable(role = Role.Button) {
                    PasswordGenerator.clearHistory()
                    Toast.makeText(ctx, tr("History cleared"), Toast.LENGTH_SHORT).show()
                }
            )
        }
    }

    if (showChangePassword) {
        ChangePasswordDialog(onDismiss = { showChangePassword = false })
    }
}

@Composable
private fun ChangePasswordDialog(onDismiss: () -> Unit) {
    var current by remember { mutableStateOf("") }
    var newPw by remember { mutableStateOf("") }
    var confirm by remember { mutableStateOf("") }
    var error by remember { mutableStateOf<String?>(null) }
    var working by remember { mutableStateOf(false) }
    /** Attached files that cannot be opened. The person was shown their names and may go on without them. */
    var damaged by remember { mutableStateOf(emptySet<String>()) }
    val scope = rememberCoroutineScope()
    val ctx = LocalContext.current

    AlertDialog(
        onDismissRequest = { if (!working) onDismiss() },
        title = { Text("Change Master Password") },
        text = {
            Column {
                OutlinedTextField(value = current, onValueChange = { current = it; error = null }, label = { Text("Current password") },
                    visualTransformation = PasswordVisualTransformation(), singleLine = true, modifier = Modifier.fillMaxWidth())
                Spacer(Modifier.height(8.dp))
                OutlinedTextField(value = newPw, onValueChange = { newPw = it; error = null }, label = { Text("New password") },
                    visualTransformation = PasswordVisualTransformation(), singleLine = true, modifier = Modifier.fillMaxWidth())
                if (newPw.isNotBlank()) StrengthBar(PasswordGenerator.measureStrength(newPw))
                Spacer(Modifier.height(8.dp))
                OutlinedTextField(value = confirm, onValueChange = { confirm = it; error = null }, label = { Text("Confirm new password") },
                    visualTransformation = PasswordVisualTransformation(), singleLine = true, modifier = Modifier.fillMaxWidth())
                error?.let { Text(it, modifier = Modifier.announced(), color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodySmall) }
                if (working) { Spacer(Modifier.height(8.dp)); LinearProgressIndicator(Modifier.fillMaxWidth()) }
            }
        },
        confirmButton = {
            TextButton(enabled = !working, onClick = {
                when (val problem = PasswordGenerator.masterPasswordProblem(newPw, confirm)) {
                    is String -> error = problem
                    else -> {
                        working = true
                        val cur = current.toCharArray(); val np = newPw.toCharArray()
                        scope.launch {
                            val result: String? = withContext(Dispatchers.Default) {
                                runCatching {
                                    if (!VaultStore.verifyPassword(cur)) "Current password is wrong"
                                    else { VaultStore.changePassword(np, damaged); null }
                                }.getOrElse {
                                    if (it is app.vigil.security.vault.AttachmentRekey.Unreadable) {
                                        damaged = damaged + it.ids
                                        tr("These attached files are damaged and cannot be opened:") + " " + it.ids.joinToString { id -> VaultStore.attachmentName(id) } + ". " + tr("Everything else is fine. Tap Change without them to go on.")
                                    } else "Could not change the password: ${it.message}"
                                }
                            }
                            cur.fill('\u0000'); np.fill('\u0000')
                            working = false
                            if (result != null) error = result
                            else {
                                Toast.makeText(ctx, tr("Master password changed"), Toast.LENGTH_SHORT).show()
                                onDismiss()
                            }
                        }
                    }
                }
            }) { Text(if (damaged.isEmpty()) "Change" else "Change without them") }
        },
        dismissButton = { TextButton(enabled = !working, onClick = onDismiss) { Text("Cancel") } }
    )
}

private const val MAX_ATTACHMENT_BYTES = 10 * 1024 * 1024

/**
 * Files kept with a vault item. They are encrypted with the vault key like everything else, decrypted only in memory to
 * show a picture, and written out only when the person chooses "Save a copy" and picks where it goes.
 */
@Composable
private fun AttachmentsSection(item: VaultItem) {
    val ctx = LocalContext.current
    val scope = rememberCoroutineScope()
    var busy by remember { mutableStateOf(false) }
    var preview by remember { mutableStateOf<String?>(null) }
    var saveAsk by remember { mutableStateOf<String?>(null) }
    var outside by remember { mutableStateOf(false) }
    var exportId by remember { mutableStateOf<String?>(null) }
    fun toast(m: String) = Toast.makeText(ctx, tr(m), Toast.LENGTH_LONG).show()

    val pick = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        if (uri == null) return@rememberLauncherForActivityResult
        busy = true
        scope.launch {
            val r = withContext(Dispatchers.IO) {
                runCatching {
                    val name = ctx.contentResolver.query(uri, arrayOf(android.provider.OpenableColumns.DISPLAY_NAME), null, null, null)?.use { c -> if (c.moveToFirst()) c.getString(0) else null } ?: "file"
                    val bytes = ctx.contentResolver.openInputStream(uri)?.use { input ->
                        val out = java.io.ByteArrayOutputStream(); val buf = ByteArray(64 * 1024); var total = 0
                        while (true) { val n = input.read(buf); if (n < 0) break; total += n; if (total > MAX_ATTACHMENT_BYTES) error("Files up to 10 MB can be attached."); out.write(buf, 0, n) }
                        out.toByteArray()
                    } ?: error("Could not open the file.")
                    VaultStore.addAttachment(bytes, name.take(80))
                }
            }
            busy = false
            r.onSuccess { id ->
                if (!VaultStore.change(item.id) { it.copy(attachments = it.attachments + id) }) { runCatching { VaultStore.removeAttachment(id) }; toast(VaultStore.lastError ?: "Could not save") } else outside = true
            }.onFailure { toast(it.message ?: "Could not attach the file") }
        }
    }
    val save = rememberLauncherForActivityResult(ActivityResultContracts.CreateDocument("application/octet-stream")) { uri ->
        val id = exportId; exportId = null
        if (uri == null || id == null) return@rememberLauncherForActivityResult
        scope.launch {
            val ok = withContext(Dispatchers.IO) { runCatching { ctx.contentResolver.openOutputStream(uri)?.use { it.write(VaultStore.readAttachment(id)) } != null }.getOrDefault(false) }
            toast(if (ok) "Saved a decrypted copy" else "Could not save the copy")
        }
    }

    Text("Files", style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
    item.attachments.sortedBy { VaultStore.attachmentName(it).lowercase() }.forEach { id ->
        val name = VaultStore.attachmentName(id)
        val isImage = app.vigil.security.vault.docs.DocViewer.isPicture(name)
        Row(verticalAlignment = Alignment.CenterVertically) {
            Icon(if (isImage) Icons.Outlined.Image else Icons.Outlined.Description, null, Modifier.size(18.dp))
            Spacer(Modifier.width(8.dp))
            Text(raw(name), Modifier.weight(1f), style = MaterialTheme.typography.bodyMedium, maxLines = roomyLines(1), overflow = TextOverflow.Ellipsis)
            if (app.vigil.security.vault.docs.DocViewer.canShow(name)) TextButton({ preview = id }) { Text("View") }
            TextButton({ saveAsk = id }) { Text("Save a copy") }
            TextButton({
                if (VaultStore.change(item.id) { it.copy(attachments = it.attachments - id) }) runCatching { VaultStore.removeAttachment(id) }
                else toast(VaultStore.lastError ?: "Could not remove")
            }) { Text("Remove") }
        }
    }
    OutlinedButton({ app.vigil.security.vault.docs.DocScan.start(item.id) }, enabled = !busy) {
        Icon(Icons.Outlined.DocumentScanner, null, Modifier.size(18.dp)); Spacer(Modifier.width(6.dp)); Text("Scan a document")
    }
    OutlinedButton({ pick.launch(arrayOf("*/*")) }, enabled = !busy) {
        Icon(Icons.Outlined.AttachFile, null, Modifier.size(18.dp)); Spacer(Modifier.width(6.dp)); Text(if (busy) "Encrypting…" else "Attach a file")
    }
    Text("Up to 10 MB each. Files are encrypted in the vault. A vault backup holds them only if you choose the backup with files.", style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)

    preview?.let { id -> app.vigil.security.vault.docs.DocViewer.Show(id) { preview = null } }
    saveAsk?.let { id ->
        AlertDialog(onDismissRequest = { saveAsk = null }, title = { Text("Save a copy outside the vault?") },
            text = { Text("The copy is not encrypted. Other apps, and anyone who gets hold of the phone unlocked, may be able to open it, and it can end up in a cloud backup. Use this to open the file in another app, and delete the copy afterwards.") },
            confirmButton = { TextButton({ saveAsk = null; exportId = id; runCatching { save.launch(VaultStore.attachmentName(id)) }.onFailure { toast("No file picker available") } }) { Text("Save a copy") } },
            dismissButton = { TextButton({ saveAsk = null }) { Text("Cancel") } })
    }
    if (outside) AlertDialog(onDismissRequest = { outside = false }, title = { Text("Saved") }, text = { Text(app.vigil.security.vault.docs.DocScan.OUTSIDE.text) }, confirmButton = { TextButton({ outside = false }) { Text("OK") } })
}

/** Local recovery never grants a subscription or enables editing, sync or autofill. */
@Composable
internal fun VaultRecovery() {
    val restricted by app.vigil.security.behavioral.TrustManager.restrictions.collectAsState()
    if (restricted?.canAccessVault == false) {
        app.vigil.security.ui.TrustedUserBlocked("the vault", restricted!!.name)
        return
    }
    val unlocked by VaultStore.unlocked.collectAsState()
    val ctx = LocalContext.current
    val owner = app.vigil.security.guardian.rememberOwnerCheck()
    if (!unlocked) {
        app.vigil.security.looking.LookingMemory.locked()
        Column {
            Text("Offline recovery · Unlock to view saved items or export a backup.", Modifier.padding(16.dp))
            VaultUnlockScreen()
        }
        return
    }
    VaultBackupHost()
    app.vigil.security.looking.LookGuard(onLock = { VaultStore.lock() }) {
        val entries by VaultStore.items.collectAsState()
        val visible = entries.filterNot { it.decoy || it.type == ItemType.PASSKEY }
        var chosen by remember { mutableStateOf<String?>(null) }
        val item = visible.firstOrNull { it.id == chosen }
        if (item != null) ItemDetailScreen(item, onBack = { chosen = null }, onEdit = {}, readOnly = true)
        else Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(16.dp)) {
            Text("Vault recovery · Read only", style = MaterialTheme.typography.titleLarge)
            Text("Verify your plan online to resume editing. Passkeys are excluded from this view.")
            Button({
                owner.run("Save a vault backup?", "save a vault backup") {
                    if (VaultStore.unlocked.value) app.vigil.security.vault.VaultBackupJob.begin(ctx)
                }
            }) { Text("Export encrypted backup") }
            OutlinedButton({ VaultStore.lock() }) { Text("Lock vault") }
            for (entry in visible) TextButton({ chosen = entry.id }) { Text(raw(entry.title)) }
        }
    }
}
