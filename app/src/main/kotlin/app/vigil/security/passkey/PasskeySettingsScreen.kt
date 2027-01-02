package app.vigil.security.passkey

import app.vigil.security.i18n.raw
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.credentials.CredentialManager
import android.net.Uri
import android.os.Build
import android.provider.Settings
import androidx.annotation.RequiresApi
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ExperimentalMaterial3Api
import app.vigil.security.i18n.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Scaffold
import app.vigil.security.i18n.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import app.vigil.security.behavioral.TrustManager
import app.vigil.security.license.Licensing
import app.vigil.security.ui.Bullet
import app.vigil.security.ui.EventNav
import app.vigil.security.ui.SectionCard
import app.vigil.security.ui.TrustedUserBlocked
import app.vigil.security.ui.screens.rememberOnResume
import app.vigil.security.vault.VaultStore
import java.text.DateFormat
import java.util.Date
import app.vigil.security.ui.asHeading

/** What Android says about Vigil as a passkey provider on this phone. */
internal enum class ProviderStatus { ON, OFF, UNKNOWN }

/** The two things only Android 14 and newer can do: say whether Vigil is turned on, and open the page to turn it on. */
@RequiresApi(34)
internal object PasskeySystem {
    /**
     * Android's own answer. Its documentation says the question is dependable from Android 15 on and may fail on
     * some Android 14 phones, so on Android 14 only a "yes" is believed; anything else is reported as unknown
     * rather than as "off".
     */
    fun status(ctx: Context): ProviderStatus {
        val answer = try {
            ctx.getSystemService(CredentialManager::class.java)?.isEnabledCredentialProviderService(ComponentName(ctx, VigilCredentialProviderService::class.java))
        } catch (_: Exception) { null }
        return when {
            answer == true -> ProviderStatus.ON
            answer == false && Build.VERSION.SDK_INT >= 35 -> ProviderStatus.OFF
            else -> ProviderStatus.UNKNOWN
        }
    }

    /** Opens Android's page for turning this app on as a provider, or the Settings app when a phone lacks that page. */
    fun openSettings(ctx: Context): Boolean {
        val pages = listOf(Intent("android.settings.CREDENTIAL_PROVIDER", Uri.parse("package:" + ctx.packageName)), Intent(Settings.ACTION_SETTINGS))
        for (page in pages) {
            try { ctx.startActivity(page.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)); return true } catch (_: Exception) { }
        }
        return false
    }
}

private fun dateText(ts: Long): String = DateFormat.getDateInstance(DateFormat.MEDIUM).format(Date(ts))

/**
 * Passkeys: whether Vigil is turned on as a provider on this phone, the passkeys saved in the vault, and what a
 * passkey is. Every line comes from the phone or the vault; when there is nothing yet, it says so.
 */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun PasskeySettingsScreen(onBack: () -> Unit = {}) {
    val restricted by TrustManager.restrictions.collectAsState()
    restricted?.takeIf { !it.canAccessVault }?.let { TrustedUserBlocked("your passkeys", it.name); return }
    val ctx = LocalContext.current
    val license by Licensing.current.collectAsState()
    val unlocked by VaultStore.unlocked.collectAsState()
    val items by VaultStore.items.collectAsState()
    var tick by remember { mutableIntStateOf(0) }
    // Coming back from Android's settings is exactly when the "turned on" line needs a fresh look.
    rememberOnResume { tick++ }

    val supported = Build.VERSION.SDK_INT >= 34
    val allowed = remember(license, tick) { Passkeys.allowed() }
    val status = remember(tick) { if (Build.VERSION.SDK_INT >= 34) PasskeySystem.status(ctx) else null }
    val vaultExists = remember(unlocked, tick) { Passkeys.vaultExists() }
    val saved = remember(items, unlocked) { if (unlocked) Passkeys.saved() else emptyList() }
    var notice by remember { mutableStateOf<String?>(null) }
    var askDelete by remember { mutableStateOf<Passkeys.Saved?>(null) }

    // Keeps the "no passkeys, so no unlock prompt" shortcut honest whenever this screen sees the open vault.
    LaunchedEffect(items, unlocked) { if (unlocked) Passkeys.rememberCount(ctx) }

    askDelete?.let { target ->
        val site = target.item.fields[PasskeyFields.RP_ID].orEmpty().ifBlank { target.item.title }
        AlertDialog(
            onDismissRequest = { askDelete = null },
            title = { Text("Delete this passkey?") },
            text = { Text("Signing in to $site with this passkey will stop working. Make sure you have another way to sign in, such as a password or another passkey. This can't be undone.") },
            confirmButton = {
                TextButton({
                    askDelete = null
                    notice = if (Passkeys.delete(ctx, target)) null else "The passkey could not be deleted. " + (VaultStore.lastError ?: "Try again.")
                }) { Text("Delete", color = MaterialTheme.colorScheme.error) }
            },
            dismissButton = { TextButton({ askDelete = null }) { Text("Cancel") } },
        )
    }

    Scaffold(
        topBar = {
            TopAppBar(
                colors = app.vigil.security.ui.securityBarColors(),
                title = { Text("Passkeys", modifier = Modifier.asHeading(), fontWeight = FontWeight.Bold) },
                navigationIcon = { IconButton(onClick = onBack) { Icon(Icons.AutoMirrored.Filled.ArrowBack, contentDescription = "Back") } },
            )
        },
    ) { pad ->
        LazyColumn(
            Modifier.fillMaxSize().padding(pad),
            contentPadding = PaddingValues(start = 16.dp, end = 16.dp, top = 8.dp, bottom = 32.dp),
            verticalArrangement = Arrangement.spacedBy(14.dp),
        ) {
            if (!allowed) item("plan") {
                SectionCard("Your plan does not include the vault") {
                    Text("Passkeys are kept in ShieldLark's vault, and the vault is not part of your current plan. Until it is, ShieldLark does not save passkeys and does not offer itself to Android as a passkey provider.",
                        style = MaterialTheme.typography.bodyMedium)
                    Button(onClick = { EventNav.request.value = "license" }) { Text("See plans") }
                }
            }

            if (!supported) item("android") {
                SectionCard("Passkeys need Android 14 or newer") {
                    Text("This phone runs Android ${Build.VERSION.RELEASE}. Android only lets apps like ShieldLark provide passkeys from version 14 on, so ShieldLark can't create or use passkeys on this phone. Passwords still work with ShieldLark's autofill.",
                        style = MaterialTheme.typography.bodyMedium)
                    Text("Passkeys you saved on another phone stay safe in your vault and are listed below.", style = MaterialTheme.typography.bodyMedium)
                }
            }

            if (allowed && status != null) item("provider") {
                SectionCard(when (status) {
                    ProviderStatus.ON -> "ShieldLark is turned on for passkeys"
                    ProviderStatus.OFF -> "ShieldLark is not turned on yet"
                    ProviderStatus.UNKNOWN -> "Check that ShieldLark is turned on"
                }) {
                    Text(when (status) {
                        ProviderStatus.ON -> "Apps and websites on this phone can save passkeys in ShieldLark and sign in with them."
                        ProviderStatus.OFF -> "Android only asks the passkey providers you turn on. Tap the button, then switch on ShieldLark."
                        ProviderStatus.UNKNOWN -> "This version of Android does not reliably tell ShieldLark whether it is turned on. Tap the button and make sure the switch next to ShieldLark is on."
                    }, style = MaterialTheme.typography.bodyMedium)
                    Text("In Android's Settings this is under \"Passwords, passkeys and accounts\". On Samsung phones look in General management for \"Passwords, passkeys and autofill\".",
                        style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    OutlinedButton(onClick = {
                        notice = if (Build.VERSION.SDK_INT >= 34 && PasskeySystem.openSettings(ctx)) null
                        else "This phone would not open that page. Open the Settings app and search for \"passkeys\"."
                    }) { Text("Open Android settings") }
                }
            }

            notice?.let { n -> item("notice") { Text(n, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.error) } }

            if (allowed) {
                item("saved-title") {
                    Text(if (unlocked && saved.isNotEmpty()) "Saved passkeys (${saved.size})" else "Saved passkeys", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold)
                }
                when {
                    !vaultExists -> item("no-vault") {
                        Text("You have no vault yet. Create your vault first; passkeys are kept inside it.", style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    }
                    !unlocked -> item("locked") {
                        SectionCard("Your vault is locked") { VaultUnlockPanel("Unlock your vault to see your passkeys.", onUnlocked = {}) }
                    }
                    saved.isEmpty() -> item("none") {
                        Text("No passkeys yet. When a website or app offers to create a passkey, choose ShieldLark as the place to save it.",
                            style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    }
                    else -> items(saved, key = { it.item.id }) { entry -> PasskeyRow(entry, onDelete = { askDelete = entry }) }
                }
            }

            item("about") {
                SectionCard("What is a passkey?") {
                    Bullet("A passkey replaces a password. The website keeps a public key and the matching private key stays in your vault, so there is nothing to type or remember.")
                    Bullet("A passkey only works on the real website or app it was made for. A look-alike site gets nothing.")
                    Bullet("Each time, ShieldLark asks for your fingerprint, face, screen lock or master password before it uses a passkey.")
                    Bullet("The private keys are encrypted with your master password, like everything else in the vault. They leave this phone only inside your own encrypted backup or sync.")
                    Bullet("When an app (not a browser) asks for a passkey, ShieldLark first asks that app's website whether the app really belongs to it. The question says nothing about you.")
                    Bullet("ShieldLark handles passkeys here. Passwords are still filled in by ShieldLark's autofill.")
                }
            }
        }
    }
}

@Composable
private fun PasskeyRow(entry: Passkeys.Saved, onDelete: () -> Unit) {
    val passkey = entry.passkey
    SectionCard {
        Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.Top) {
            Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                Text(raw(entry.item.title.ifBlank { passkey?.rpId.orEmpty() }), style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold)
                if (passkey == null) {
                    Text("This version of ShieldLark can't use this passkey. Updating ShieldLark may help.", style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.error)
                } else {
                    if (passkey.rpId != entry.item.title) Text(raw(passkey.rpId), style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    Text(raw(passkey.accountLabel), style = MaterialTheme.typography.bodyMedium)
                    val created = if (passkey.created > 0) passkey.created else entry.item.created
                    Text("Created " + dateText(created), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    Text(if (passkey.lastUsed > 0) "Last used " + dateText(passkey.lastUsed) else "Not used yet", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                }
            }
            TextButton(onClick = onDelete) { Text("Delete", color = MaterialTheme.colorScheme.error) }
        }
    }
}
