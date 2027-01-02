package app.vigil.security.lock

import app.vigil.security.i18n.tr
import app.vigil.security.i18n.raw
import android.content.Intent
import android.content.pm.PackageManager
import android.graphics.drawable.Drawable
import android.os.Bundle
import androidx.activity.compose.setContent
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.foundation.layout.*
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material3.*
import app.vigil.security.i18n.Icon
import app.vigil.security.i18n.Text
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.asImageBitmap
import androidx.core.graphics.drawable.toBitmap
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import app.vigil.security.core.KeystoreCrypto
import app.vigil.security.overlay.OverlayGuard
import app.vigil.security.ui.theme.VigilTheme
import app.vigil.security.ui.announced

private const val ALIAS = "vigil_applock_key"

/**
 * Per-app lock (task #1), opened with a fingerprint or face, or with the phone's screen lock when no strong biometric is set up: drawn on top of a locked app the moment its window comes to
 * the foreground (see VigilAccessibilityService.checkAppLock). On success it just finishes,
 * revealing the already-running app underneath — Vigil never needs to touch that app's own state.
 */
class LockActivity : FragmentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        OverlayGuard.harden(this)
        val pkg = intent.getStringExtra("pkg") ?: return finish()
        if (!AppLockManager.isLocked(pkg)) return finish()
        setContent { VigilTheme { androidx.compose.material3.Surface(Modifier.fillMaxSize()) { LockScreen(pkg, onUnlocked = { AppLockManager.markUnlocked(pkg); finish() }, onCancelled = { goHome() }) } } }
        // Back must never close the lock screen and reveal the locked app. From Android 16 (target 36) the system's predictive
        // back no longer calls onBackPressed(), so the gesture is caught here instead.
        onBackPressedDispatcher.addCallback(this, object : androidx.activity.OnBackPressedCallback(true) {
            override fun handleOnBackPressed() = goHome()
        })
    }

    private fun goHome() {
        startActivity(Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_HOME).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
        finish()
    }

    @Deprecated("Android 16 uses the back callback registered in onCreate; kept for older Android versions.")
    @Suppress("DEPRECATION")
    override fun onBackPressed() { goHome() }
}

@Composable
private fun LockScreen(pkg: String, onUnlocked: () -> Unit, onCancelled: () -> Unit) {
    val ctx = androidx.compose.ui.platform.LocalContext.current
    val act = ctx as FragmentActivity
    var error by remember { mutableStateOf<String?>(null) }
    val pm = ctx.packageManager
    val label = remember { runCatching { pm.getApplicationLabel(pm.getApplicationInfo(pkg, 0)).toString() }.getOrDefault(pkg) }
    val icon: Drawable? = remember { runCatching { pm.getApplicationIcon(pkg) }.getOrNull() }

    val phoneSecure = { (ctx.getSystemService(android.content.Context.KEYGUARD_SERVICE) as android.app.KeyguardManager).isDeviceSecure }

    /** The phone's own PIN, pattern or password. There is no key to unlock here, so Android's yes or no is the whole check. */
    fun promptScreenLock() {
        val info = BiometricPrompt.PromptInfo.Builder().setTitle(tr("Unlock $label")).setSubtitle(tr("Use your phone's screen lock"))
            .setAllowedAuthenticators(
                if (LockMethodPolicy.screenLockAlonePossible(android.os.Build.VERSION.SDK_INT)) BiometricManager.Authenticators.DEVICE_CREDENTIAL
                else BiometricManager.Authenticators.BIOMETRIC_WEAK or BiometricManager.Authenticators.DEVICE_CREDENTIAL)
        runCatching {
            BiometricPrompt(act, ContextCompat.getMainExecutor(ctx), object : BiometricPrompt.AuthenticationCallback() {
                override fun onAuthenticationSucceeded(r: BiometricPrompt.AuthenticationResult) = onUnlocked()
                override fun onAuthenticationError(code: Int, s: CharSequence) { if (code == BiometricPrompt.ERROR_USER_CANCELED || code == BiometricPrompt.ERROR_CANCELED) onCancelled() else error = s.toString() }
            }).authenticate(info.build())
        }.onFailure { error = "Could not show your phone's screen lock: ${it.message}" }
    }

    fun prompt() {
        val canBio = BiometricManager.from(ctx).canAuthenticate(BiometricManager.Authenticators.BIOMETRIC_STRONG) == BiometricManager.BIOMETRIC_SUCCESS
        when (LockMethodPolicy.choose(canBio, phoneSecure())) {
            LockMethod.STRONG_BIOMETRIC -> Unit
            LockMethod.SCREEN_LOCK -> return promptScreenLock()
            LockMethod.NONE -> { error = "This phone has no screen lock, so ShieldLark can't check that it's you. Set a PIN or fingerprint in Android's settings, or unlock $label in ShieldLark's App Lock list."; return }
        }
        // A new fingerprint/face enrolment permanently invalidates the biometric-bound key: drop it and mint a fresh one once.
        val cipher = runCatching { KeystoreCrypto.encryptCipher(ALIAS, biometricBound = true) }.getOrElse {
            runCatching { KeystoreCrypto.delete(ALIAS) }
            runCatching { KeystoreCrypto.encryptCipher(ALIAS, biometricBound = true) }.getOrElse { e -> error = "App-lock key unavailable (${e.message ?: "keystore error"}). Try again, or remove $label from the locked list in Settings."; return }
        }
        val bp = BiometricPrompt(act, ContextCompat.getMainExecutor(ctx), object : BiometricPrompt.AuthenticationCallback() {
            override fun onAuthenticationSucceeded(r: BiometricPrompt.AuthenticationResult) = onUnlocked()
            override fun onAuthenticationError(code: Int, s: CharSequence) { if (code == BiometricPrompt.ERROR_NEGATIVE_BUTTON || code == BiometricPrompt.ERROR_USER_CANCELED || code == BiometricPrompt.ERROR_CANCELED) onCancelled() else if (LockMethodPolicy.afterError(code, phoneSecure()) == LockMethod.SCREEN_LOCK) promptScreenLock() else error = s.toString() }
            override fun onAuthenticationFailed() { error = "Not recognized — try again" }
        })
        runCatching { bp.authenticate(BiometricPrompt.PromptInfo.Builder().setTitle(tr("Unlock $label")).setSubtitle(tr("Protected by ShieldLark App Lock")).setNegativeButtonText(tr("Cancel")).setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG).build(), BiometricPrompt.CryptoObject(cipher)) }.onFailure { error = "Could not show the biometric prompt: ${it.message}" }
    }
    LaunchedEffect(Unit) { prompt() }

    Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(24.dp), horizontalAlignment = Alignment.CenterHorizontally, verticalArrangement = Arrangement.Center) {
        if (icon != null) androidx.compose.foundation.Image(icon.toBitmap().asImageBitmap(), null, Modifier.size(72.dp)) else Icon(Icons.Filled.Lock, null, Modifier.size(72.dp))
        Spacer(Modifier.height(16.dp))
        Text(raw(label), style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.Bold)
        Text("Locked by ShieldLark", style = MaterialTheme.typography.bodyMedium)
        Spacer(Modifier.height(24.dp))
        error?.let { Text(it, color = MaterialTheme.colorScheme.error, modifier = Modifier.padding(bottom = 12.dp).announced()) }
        Button(onClick = { error = null; prompt() }) { Text("Try again") }
        Spacer(Modifier.height(8.dp))
        OutlinedButton(onClick = onCancelled) { Text("Cancel") }
    }
}
