package app.vigil.security.passkey

import app.vigil.security.i18n.tr
import app.vigil.security.i18n.raw
import android.content.Context
import android.content.ContextWrapper
import android.security.keystore.KeyPermanentlyInvalidatedException
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawingPadding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Fingerprint
import androidx.compose.material.icons.filled.Visibility
import androidx.compose.material.icons.filled.VisibilityOff
import androidx.compose.material.icons.outlined.Key
import androidx.compose.material3.Button
import androidx.compose.material3.CircularProgressIndicator
import app.vigil.security.i18n.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import app.vigil.security.i18n.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.unit.dp
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import app.vigil.security.vault.VaultStore
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import app.vigil.security.ui.asHeading
import app.vigil.security.ui.announced

/** Compose hands out themed context wrappers; the system's identity prompt needs the activity underneath. */
internal fun Context.fragmentActivity(): FragmentActivity? {
    var c: Context? = this
    while (c is ContextWrapper) { if (c is FragmentActivity) return c; c = c.baseContext }
    return null
}

/** The two ways Vigil asks "is it really you": unlocking the vault, and the phone's own screen lock. */
internal object PasskeyAuth {
    private const val SCREEN_LOCK = BiometricManager.Authenticators.BIOMETRIC_STRONG or BiometricManager.Authenticators.DEVICE_CREDENTIAL

    private fun cancelled(code: Int) =
        code == BiometricPrompt.ERROR_USER_CANCELED || code == BiometricPrompt.ERROR_NEGATIVE_BUTTON || code == BiometricPrompt.ERROR_CANCELED

    /** Whether the phone has a fingerprint, face or screen lock that the system prompt can check. */
    fun screenLockAvailable(ctx: Context): Boolean = BiometricManager.from(ctx).canAuthenticate(SCREEN_LOCK) == BiometricManager.BIOMETRIC_SUCCESS

    /**
     * Shows the phone's own prompt (fingerprint, face, or PIN, pattern or password). Used when the vault is already
     * open: an open vault says someone unlocked it a while ago, not that the person holding the phone now is that
     * someone. [onDone] gets true on success; on failure it gets a message, or null when the person just backed out.
     */
    fun screenLock(activity: FragmentActivity, title: String, subtitle: String, onDone: (Boolean, String?) -> Unit) {
        val prompt = BiometricPrompt(activity, ContextCompat.getMainExecutor(activity), object : BiometricPrompt.AuthenticationCallback() {
            override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) = onDone(true, null)
            override fun onAuthenticationError(errorCode: Int, errString: CharSequence) = onDone(false, if (cancelled(errorCode)) null else errString.toString())
        })
        try {
            prompt.authenticate(BiometricPrompt.PromptInfo.Builder().setTitle(tr(title)).setSubtitle(tr(subtitle)).setAllowedAuthenticators(SCREEN_LOCK).build())
        } catch (e: Exception) {
            onDone(false, "This phone could not show its screen lock prompt.")
        }
    }

    /**
     * Unlocks the vault with the fingerprint or face the person enrolled for it in Vault settings: the same path the
     * vault's own screen uses, where the biometric releases a Keystore key that unwraps the vault key.
     */
    fun biometricUnlock(activity: FragmentActivity, subtitle: String, onDone: (Boolean, String?) -> Unit) {
        val cipher = try {
            VaultStore.biometricDecryptCipher()
        } catch (e: KeyPermanentlyInvalidatedException) {
            // Android destroys the key when a fingerprint or face is added or the screen lock changes.
            VaultStore.disableBiometric()
            onDone(false, "Fingerprint and face unlock were switched off because your fingerprints, face or screen lock changed. Use your master password, then turn it on again in Vault settings.")
            return
        } catch (e: Exception) {
            onDone(false, "Fingerprint and face unlock are not available right now. Use your master password.")
            return
        }
        val prompt = BiometricPrompt(activity, ContextCompat.getMainExecutor(activity), object : BiometricPrompt.AuthenticationCallback() {
            override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                val c = result.cryptoObject?.cipher
                val ok = c != null && runCatching { VaultStore.unlockWithBiometric(c) }.getOrDefault(false)
                onDone(ok, if (ok) null else VaultStore.lastError ?: "That did not unlock the vault. Use your master password.")
            }
            override fun onAuthenticationError(errorCode: Int, errString: CharSequence) = onDone(false, if (cancelled(errorCode)) null else errString.toString())
        })
        try {
            prompt.authenticate(
                BiometricPrompt.PromptInfo.Builder().setTitle(tr("Unlock your vault")).setSubtitle(tr(subtitle)).setNegativeButtonText(tr("Use master password")).build(),
                BiometricPrompt.CryptoObject(cipher))
        } catch (e: Exception) {
            onDone(false, "This phone could not show its fingerprint or face prompt. Use your master password.")
        }
    }
}

/** The frame every passkey screen shares: who this is (Vigil), what is being asked, and a way out. */
@Composable
internal fun PasskeyFrame(title: String, onCancel: (() -> Unit)?, content: @Composable ColumnScope.() -> Unit) {
    Surface(Modifier.fillMaxSize(), color = MaterialTheme.colorScheme.background) {
        Column(
            Modifier.fillMaxSize().safeDrawingPadding().verticalScroll(rememberScrollState()).padding(24.dp),
            verticalArrangement = Arrangement.spacedBy(14.dp),
        ) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Icon(Icons.Outlined.Key, contentDescription = null, tint = MaterialTheme.colorScheme.primary)
                Spacer(Modifier.width(8.dp))
                Text("ShieldLark", modifier = Modifier.asHeading(), style = MaterialTheme.typography.titleMedium, color = MaterialTheme.colorScheme.primary)
            }
            Text(title, style = MaterialTheme.typography.headlineSmall, fontWeight = FontWeight.Bold)
            content()
            if (onCancel != null) TextButton(onClick = onCancel, modifier = Modifier.fillMaxWidth()) { Text("Cancel") }
        }
    }
}

@Composable
internal fun PasskeyDetail(label: String, value: String) {
    Column {
        Text(label, style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
        Text(raw(value), style = MaterialTheme.typography.bodyLarge)
    }
}

@Composable
internal fun PasskeyBusy(text: String) {
    Row(verticalAlignment = Alignment.CenterVertically) {
        CircularProgressIndicator(Modifier.size(20.dp), strokeWidth = 2.dp)
        Spacer(Modifier.width(12.dp))
        Text(text, style = MaterialTheme.typography.bodyMedium)
    }
}

/**
 * A master password box with one button. [check] runs off the main thread (deriving the key takes a moment) and
 * returns null when the password was right, or the message to show.
 */
@Composable
private fun MasterPasswordBox(button: String, check: (CharArray) -> String?, onRight: () -> Unit) {
    val scope = rememberCoroutineScope()
    var password by remember { mutableStateOf("") }
    var visible by remember { mutableStateOf(false) }
    var busy by remember { mutableStateOf(false) }
    var error by remember { mutableStateOf<String?>(null) }

    OutlinedTextField(
        value = password,
        onValueChange = { password = it; error = null },
        label = { Text("Master password") },
        singleLine = true,
        visualTransformation = if (visible) VisualTransformation.None else PasswordVisualTransformation(),
        trailingIcon = {
            IconButton(onClick = { visible = !visible }) {
                Icon(if (visible) Icons.Filled.VisibilityOff else Icons.Filled.Visibility, contentDescription = if (visible) "Hide password" else "Show password")
            }
        },
        isError = error != null,
        supportingText = error?.let { { Text(it) } },
        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password),
        modifier = Modifier.fillMaxWidth(),
    )
    Button(
        onClick = {
            busy = true; error = null
            val chars = password.toCharArray()
            scope.launch {
                val problem = withContext(Dispatchers.Default) { try { check(chars) } catch (e: Exception) { "The vault could not be opened. Try again." } }
                chars.fill('\u0000')
                busy = false
                if (problem == null) { password = ""; onRight() } else error = problem
            }
        },
        enabled = password.isNotEmpty() && !busy,
        modifier = Modifier.fillMaxWidth(),
    ) {
        if (busy) CircularProgressIndicator(Modifier.size(20.dp), strokeWidth = 2.dp) else Text(button)
    }
}

/**
 * Unlocks the vault the way the vault's own screen does: fingerprint or face when the person enrolled one for the
 * vault, otherwise (or if they prefer) the master password. Nothing is unlocked without one of the two.
 */
@Composable
internal fun VaultUnlockPanel(reason: String, onUnlocked: () -> Unit) {
    val ctx = LocalContext.current
    val activity = remember(ctx) { ctx.fragmentActivity() }
    val biometric = remember { activity != null && VaultStore.biometricEnrolled() }
    var biometricError by remember { mutableStateOf<String?>(null) }

    fun askBiometric() {
        val a = activity ?: return
        biometricError = null
        PasskeyAuth.biometricUnlock(a, reason) { ok, message -> if (ok) onUnlocked() else biometricError = message }
    }
    // Offer the quick way first; the password box stays on screen underneath for anyone who backs out of the prompt.
    LaunchedEffect(Unit) { if (biometric) askBiometric() }

    Text(reason, style = MaterialTheme.typography.bodyMedium)
    biometricError?.let { Text(it, modifier = Modifier.announced(), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.error) }
    MasterPasswordBox(
        button = "Unlock",
        check = { pw -> if (VaultStore.unlock(pw)) null else VaultStore.lastError ?: "Wrong password" },
        onRight = onUnlocked,
    )
    if (biometric && VaultStore.biometricEnrolled()) {
        OutlinedButton(onClick = { askBiometric() }, modifier = Modifier.fillMaxWidth()) {
            Icon(Icons.Filled.Fingerprint, contentDescription = null, modifier = Modifier.size(20.dp))
            Spacer(Modifier.width(8.dp))
            Text("Use fingerprint or face")
        }
    }
}

/**
 * Confirms who is holding the phone while the vault is already open. The phone's screen lock prompt is used when
 * there is one; a phone with no screen lock at all falls back on the master password.
 */
@Composable
internal fun VerifyPanel(reason: String, onVerified: () -> Unit) {
    val ctx = LocalContext.current
    val activity = remember(ctx) { ctx.fragmentActivity() }
    val screenLock = remember { activity != null && PasskeyAuth.screenLockAvailable(ctx) }
    var error by remember { mutableStateOf<String?>(null) }

    fun ask() {
        val a = activity ?: return
        error = null
        PasskeyAuth.screenLock(a, "Confirm it's you", reason) { ok, message -> if (ok) onVerified() else error = message }
    }
    LaunchedEffect(Unit) { if (screenLock) ask() }

    Text(reason, style = MaterialTheme.typography.bodyMedium)
    error?.let { Text(it, modifier = Modifier.announced(), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.error) }
    if (screenLock) {
        Button(onClick = { ask() }, modifier = Modifier.fillMaxWidth()) { Text("Confirm it's you") }
    } else {
        Text("This phone has no screen lock, so ShieldLark asks for your master password instead.", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        MasterPasswordBox(
            button = "Confirm",
            check = { pw -> if (VaultStore.verifyPassword(pw)) null else "Wrong password" },
            onRight = onVerified,
        )
    }
}
