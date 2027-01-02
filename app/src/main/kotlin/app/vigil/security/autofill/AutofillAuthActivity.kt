package app.vigil.security.autofill

import app.vigil.security.i18n.tr
import app.vigil.security.i18n.raw
import android.app.Activity
import android.content.Context
import android.content.Intent
import android.os.Bundle
import android.os.Parcelable
import android.view.autofill.AutofillManager
import android.widget.Toast
import androidx.activity.compose.setContent
import androidx.biometric.BiometricPrompt
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.selection.selectableGroup
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import app.vigil.security.i18n.Text
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.unit.dp
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import app.vigil.security.autofill.AutofillContext.username
import app.vigil.security.autofill.AutofillPolicy.Ask
import app.vigil.security.autofill.AutofillPolicy.SavePlan
import app.vigil.security.autofill.AutofillPolicy.Target
import app.vigil.security.core.EventKind
import app.vigil.security.core.EventLog
import app.vigil.security.core.Severity
import app.vigil.security.overlay.OverlayGuard
import app.vigil.security.ui.theme.VigilTheme
import app.vigil.security.vault.AutofillHelper
import app.vigil.security.vault.ItemType
import app.vigil.security.vault.VaultItem
import app.vigil.security.vault.VaultStore
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import app.vigil.security.ui.announced

/**
 * The screens autofill needs: unlock the vault, choose a card, confirm a login that needs a yes, and save a typed login.
 *
 * Android launches this through the app being filled and hands the result back the same way, so two things matter here.
 * The screen being filled is read only from what Vigil itself put in the intent (that app can add to the intent but not
 * replace it), and who the app is gets checked again from its installed certificate. Whatever is returned is therefore
 * something that app was entitled to receive.
 */
class AutofillAuthActivity : FragmentActivity() {
    companion object {
        const val MODE_UNLOCK = "unlock"
        const val MODE_CARD = "card"
        const val MODE_LOGIN = "login"
        const val MODE_SAVE = "save"
        const val EXTRA_SCREEN = "vigil.screen"
        const val EXTRA_ITEM = "vigil.item"
        const val EXTRA_STATE = "vigil.state"
        const val EXTRA_TOKEN = "vigil.token"
        private const val EXTRA_MODE = "vigil.mode"

        fun intent(ctx: Context, mode: String): Intent = Intent(ctx, AutofillAuthActivity::class.java).putExtra(EXTRA_MODE, mode)
    }

    private var token: String? = null

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        OverlayGuard.harden(this)
        // Android 12 and later need an intent with extras even when nothing is returned.
        setResult(Activity.RESULT_CANCELED, Intent().putExtras(Bundle.EMPTY))
        if (!AutofillContext.allowed() || !AutofillContext.vaultReady(this)) return finish()

        val mode = intent.getStringExtra(EXTRA_MODE)
        token = intent.getStringExtra(EXTRA_TOKEN)
        val typed = if (mode == MODE_SAVE) PendingSaves.get(token) else null
        if (mode == MODE_SAVE && typed == null) { say("This login was kept for a few minutes only and is gone. Sign in again to save it."); return finish() }
        val screen = typed?.screen ?: AutofillScreen.fromBundle(intent.getBundleExtra(EXTRA_SCREEN)) ?: return finish()
        // The result goes to whoever started this activity; it must be the app the boxes belong to.
        if (typed == null && callingPackage != null && callingPackage != screen.packageName) return finish()
        val target = AutofillContext.target(this, screen)
        if (target is Target.Unknown) return finish()
        val place = AutofillContext.placeName(this, target)

        setContent {
            VigilTheme {
                Surface(Modifier.fillMaxSize()) {
                    val unlocked by VaultStore.unlocked.collectAsState()
                    val items by VaultStore.items.collectAsState()
                    Column(Modifier.fillMaxSize().safeDrawingPadding().verticalScroll(rememberScrollState()).padding(24.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
                        if (!unlocked) UnlockVault(when (mode) {
                            MODE_SAVE -> "To save this login for $place"
                            MODE_CARD -> "To choose a card for $place"
                            else -> "To fill a login for $place"
                        }, target)
                        else when (mode) {
                            MODE_UNLOCK -> Unlocked(screen, target, place)
                            MODE_CARD -> ChooseCard(screen, target, place, items.filter { it.type == ItemType.CARD && !it.decoy })
                            MODE_LOGIN -> ConfirmLogin(screen, target, place, items.firstOrNull { it.id == intent.getStringExtra(EXTRA_ITEM) })
                            MODE_SAVE -> typed?.let { Save(it, target, place) }
                            else -> LaunchedEffect(Unit) { finish() }
                        }
                    }
                }
            }
        }
    }

    override fun onDestroy() {
        if (isFinishing) token?.let(PendingSaves::drop)
        super.onDestroy()
    }

    private fun say(text: String) = Toast.makeText(applicationContext, tr(text), Toast.LENGTH_LONG).show()

    private fun giveBack(result: Parcelable?) {
        if (result != null) setResult(Activity.RESULT_OK, Intent().putExtra(AutofillManager.EXTRA_AUTHENTICATION_RESULT, result))
        finish()
    }

    // ── Screens ────────────────────────────────────────────────────────────────

    /** The app's own name can be anything, so its package name is shown with it wherever something is handed over. */
    @Composable
    private fun Asking(target: Target) {
        val line = when (target) {
            is Target.Site -> "Website: ${target.host}"
            is Target.App -> "App: ${AutofillContext.appLabel(this, target.packageName)} (${target.packageName})" + (target.claimedHost?.let { "\nThe app says it is showing $it. ShieldLark can't confirm that." } ?: "")
            is Target.Unknown -> ""
        }
        Text(line, style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
    }

    @Composable
    private fun Title(text: String) = Text(text, style = MaterialTheme.typography.headlineSmall, fontWeight = FontWeight.Bold)

    @Composable
    private fun Buttons(yes: String, enabled: Boolean = true, no: String = "Cancel", onYes: () -> Unit) {
        Button(onClick = onYes, enabled = enabled, modifier = Modifier.fillMaxWidth().heightIn(min = 52.dp)) { Text(yes) }
        OutlinedButton(onClick = { finish() }, modifier = Modifier.fillMaxWidth().heightIn(min = 52.dp)) { Text(no) }
    }

    @Composable
    private fun Choice(selected: Boolean, title: String, detail: String, onClick: () -> Unit) {
        Row(Modifier.fillMaxWidth().selectable(selected, role = Role.RadioButton, onClick = onClick).padding(vertical = 8.dp), verticalAlignment = Alignment.CenterVertically) {
            RadioButton(selected, onClick = null)
            Spacer(Modifier.width(12.dp))
            Column { Text(raw(title), style = MaterialTheme.typography.titleMedium); if (detail.isNotBlank()) Text(detail, style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant) }
        }
    }

    @Composable
    private fun Unlocked(screen: AutofillScreen, target: Target, place: String) {
        val response = remember { AutofillHelper.buildFillResponse(this, screen, target, true, VaultStore.items.value, intent.getBundleExtra(EXTRA_STATE)) }
        val found = remember { AutofillPolicy.matches(target, AutofillContext.logins(VaultStore.items.value), AutofillContext.suffixes(this)).isNotEmpty() }
        if (found) LaunchedEffect(Unit) { giveBack(response) }
        else {
            Title("No login saved for $place")
            Asking(target)
            Text("Sign in as usual. Android will then offer to save the login in ShieldLark.")
            Button(onClick = { giveBack(response) }, modifier = Modifier.fillMaxWidth().heightIn(min = 52.dp)) { Text("OK") }
        }
    }

    @Composable
    private fun ChooseCard(screen: AutofillScreen, target: Target, place: String, cards: List<VaultItem>) {
        var picked by remember { mutableStateOf<String?>(null) }
        Title("Give a card to $place?")
        Asking(target)
        if (target is Target.Site && !target.encrypted) Warning("This page is not encrypted, or the browser did not say that it is. Others on the network could read the card. Don't use a card here.")
        if (cards.isEmpty()) {
            Text("There is no card in your vault.")
            OutlinedButton(onClick = { finish() }, modifier = Modifier.fillMaxWidth().heightIn(min = 52.dp)) { Text("Close") }
            return
        }
        Column(Modifier.selectableGroup()) {
            cards.forEach { c -> Choice(picked == c.id, c.title, c.fields["number"]?.filter { it.isDigit() }?.takeLast(4)?.takeIf { it.length == 4 }?.let { "•••• $it" }.orEmpty()) { picked = c.id } }
        }
        val card = cards.firstOrNull { it.id == picked }
        val parts = card?.let { AutofillHelper.cardParts(screen, it) }.orEmpty()
        if (card != null) Text(if (parts.isEmpty()) "This card has nothing saved that fits this form." else "$place will receive: ${parts.joinToString(", ")}.")
        Buttons("Give this card to $place", enabled = parts.isNotEmpty()) {
            card?.let { c -> AutofillHelper.cardDataset(this, screen, c, place) }?.let {
                EventLog.add(EventKind.VAULT, Severity.INFO, "Card filled", place)
                giveBack(it)
            }
        }
    }

    @Composable
    private fun ConfirmLogin(screen: AutofillScreen, target: Target, place: String, item: VaultItem?) {
        // Decided again here: the vault or the app may have changed since the suggestion was shown.
        val match = remember(item) { item?.let { i -> AutofillPolicy.matches(target, AutofillContext.logins(listOf(i)), AutofillContext.suffixes(this)).firstOrNull() } }
        if (item == null || match == null) { LaunchedEffect(Unit) { say("That login can't be used here."); finish() }; return }
        Title("Fill \"${item.title}\" here?")
        Asking(target)
        val saved = item.fields["url"]?.let(SiteHosts::hostOf)
        when (match.ask) {
            Ask.NOT_ENCRYPTED -> Warning("This page is not encrypted, or the browser did not say that it is. Others on the network could read your password.")
            Ask.APP_NOT_CONFIRMED -> Warning("ShieldLark has this app's name on record but never saw the app itself, so it can't tell the real app from a copy. Continue only if you installed it from its official store page. ShieldLark will then remember it.")
            Ask.OTHER_SITE_IN_APP -> Warning("The app shows a web page that ShieldLark can't match to this login" + (if (saved != null) ", which was saved for $saved." else ".") + " Continue only if you expected to sign in here.")
            Ask.NOTHING -> Unit
        }
        Buttons("Fill this login") {
            if (match.ask == Ask.APP_NOT_CONFIRMED && !AutofillSaver.link(this, item.id, target)) say(VaultStore.lastError ?: "ShieldLark could not remember this app.")
            giveBack(AutofillHelper.loginDataset(this, screen, item, place))
        }
    }

    @Composable
    private fun Save(typed: TypedLogin, target: Target, place: String) {
        val plan = remember { AutofillSaver.plan(this, typed, target) }
        var error by remember { mutableStateOf<String?>(null) }
        fun done(ok: Boolean, text: String) { if (ok) { say(text); finish() } else error = VaultStore.lastError ?: "ShieldLark could not save this login." }
        fun item(id: String) = VaultStore.items.value.firstOrNull { it.id == id }
        when (plan) {
            SavePlan.AlreadySaved -> LaunchedEffect(Unit) { say("This login is already in your vault."); finish() }
            SavePlan.New -> {
                Title("Save this login?")
                Asking(target)
                Text(if (typed.username.isBlank()) "No user name was found. You can add it in the vault later." else "User name: ${typed.username}")
                Buttons("Save", no = "Not now") { done(AutofillSaver.saveNew(this, typed, target), "Saved to your ShieldLark vault.") }
            }
            is SavePlan.Update -> {
                Title("Update your password for $place?")
                Asking(target)
                Text("User name: ${typed.username}\nThe password saved in \"${item(plan.id)?.title.orEmpty()}\" will be replaced by the one you just typed.")
                Buttons("Update password", no = "Not now") { done(AutofillSaver.updatePassword(this, plan.id, typed, target), "Password updated.") }
            }
            is SavePlan.Link -> {
                Title("Use a saved login in this app?")
                Asking(target)
                Text("You just signed in here with the login saved as \"${item(plan.id)?.title.orEmpty()}\". ShieldLark can offer it in this app from now on.")
                Buttons("Yes, use it here", no = "Not now") { done(AutofillSaver.link(this, plan.id, target), "ShieldLark will offer this login here.") }
            }
            is SavePlan.Choose -> {
                var picked by remember { mutableStateOf<String?>(null) }
                Title("Which login is this for $place?")
                Asking(target)
                Text("ShieldLark could not see the user name. Choose the login whose password you just typed.")
                Column(Modifier.selectableGroup()) {
                    plan.ids.mapNotNull(::item).forEach { i -> Choice(picked == i.id, i.title, i.username()) { picked = i.id } }
                    Choice(picked == "", "A new login", "") { picked = "" }
                }
                Buttons(if (picked == "") "Save as new" else "Update password", enabled = picked != null, no = "Not now") {
                    val id = picked
                    if (id.isNullOrEmpty()) done(AutofillSaver.saveNew(this, typed, target), "Saved to your ShieldLark vault.")
                    else done(AutofillSaver.updatePassword(this, id, typed, target), "Password updated.")
                }
            }
        }
        error?.let { Text(it, modifier = Modifier.announced(), color = MaterialTheme.colorScheme.error) }
    }

    @Composable
    private fun Warning(text: String) = Text(text, color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodyLarge)

    /** The same two ways in as the vault screen: the master password, or the fingerprint or face set up for the vault. */
    @Composable
    private fun UnlockVault(why: String, target: Target) {
        val scope = rememberCoroutineScope()
        var password by remember { mutableStateOf("") }
        var visible by remember { mutableStateOf(false) }
        var working by remember { mutableStateOf(false) }
        var error by remember { mutableStateOf<String?>(null) }
        val enrolled = remember { VaultStore.biometricEnrolled() }

        fun withPassword() {
            if (password.isBlank() || working) return
            working = true; error = null
            val pw = password.toCharArray()
            scope.launch {
                val ok = withContext(Dispatchers.Default) { runCatching { VaultStore.unlock(pw) }.getOrDefault(false) }
                pw.fill('\u0000'); working = false
                if (ok) password = "" else error = VaultStore.lastError ?: "Wrong password"
            }
        }
        fun withBiometric() {
            error = null
            val cipher = runCatching { VaultStore.biometricDecryptCipher() }.getOrElse {
                error = "Your fingerprint or face can't open the vault right now. Use your master password."
                return
            }
            val prompt = BiometricPrompt(this, ContextCompat.getMainExecutor(this), object : BiometricPrompt.AuthenticationCallback() {
                override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                    val c = result.cryptoObject?.cipher
                    if (c == null || !runCatching { VaultStore.unlockWithBiometric(c) }.getOrDefault(false)) error = VaultStore.lastError ?: "That did not open the vault. Use your master password."
                }
                override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                    if (errorCode != BiometricPrompt.ERROR_USER_CANCELED && errorCode != BiometricPrompt.ERROR_NEGATIVE_BUTTON && errorCode != BiometricPrompt.ERROR_CANCELED) error = errString.toString()
                }
            })
            runCatching {
                prompt.authenticate(BiometricPrompt.PromptInfo.Builder().setTitle(tr("Unlock ShieldLark")).setSubtitle(tr(why)).setNegativeButtonText(tr("Use password")).build(), BiometricPrompt.CryptoObject(cipher))
            }.onFailure { error = "The fingerprint or face prompt could not be shown. Use your master password." }
        }
        LaunchedEffect(Unit) { if (enrolled) withBiometric() }

        Title("Unlock ShieldLark")
        Text(why)
        Asking(target)
        OutlinedTextField(password, { password = it; error = null }, Modifier.fillMaxWidth(), label = { Text("Master password") }, singleLine = true, isError = error != null,
            supportingText = error?.let { { Text(it) } }, keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password),
            visualTransformation = if (visible) VisualTransformation.None else PasswordVisualTransformation(),
            trailingIcon = { TextButton({ visible = !visible }) { Text(if (visible) "Hide" else "Show") } })
        Button(onClick = { withPassword() }, enabled = password.isNotBlank() && !working, modifier = Modifier.fillMaxWidth().heightIn(min = 52.dp)) { Text(if (working) "Unlocking…" else "Unlock") }
        if (enrolled) OutlinedButton(onClick = { withBiometric() }, modifier = Modifier.fillMaxWidth().heightIn(min = 52.dp)) { Text("Use fingerprint or face") }
        TextButton(onClick = { finish() }, modifier = Modifier.fillMaxWidth()) { Text("Cancel") }
    }
}
