package app.vigil.security.guardian

import app.vigil.security.i18n.tr
import android.app.KeyguardManager
import android.content.Context
import android.content.ContextWrapper
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.MaterialTheme
import app.vigil.security.i18n.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import app.vigil.security.parental.ParentalLock
import app.vigil.security.parental.ParentalPinDialog
import kotlinx.coroutines.delay
import app.vigil.security.ui.announced

/**
 * The one door for switching a core protection off inside Vigil: it asks whether a caller is behind this, then asks for
 * the phone's screen lock, or for the parental PIN while parental controls are on ([ParentalLock]). Turning things on never goes through it, and the owner can always finish turning one off.
 *
 *     val gate = rememberProtectionGate()
 *     onCheckedChange = { gate.change(GateItem.CALLS, it) { v -> on = v; Prefs.callScreening = v } }
 */
class ProtectionGate internal constructor() {
    internal class Request(val item: GateItem, val off: () -> Unit)
    internal var request by mutableStateOf<Request?>(null)

    /** Runs [off] only after the owner confirmed. Nothing changes if they back out, so leave the switch as it is until then. */
    fun turnOff(item: GateItem, off: () -> Unit) { request = Request(item, off) }

    /** For a switch: on goes straight through, off goes through the gate. */
    fun change(item: GateItem, value: Boolean, apply: (Boolean) -> Unit) = if (value) apply(true) else turnOff(item) { apply(false) }
}

/** Call once per screen, outside any list. It also draws the gate's dialog. */
@Composable
fun rememberProtectionGate(): ProtectionGate {
    val gate = remember { ProtectionGate() }
    gate.request?.let { GateDialog(it) { gate.request = null } }
    return gate
}

@Composable
private fun GateDialog(r: ProtectionGate.Request, close: () -> Unit) {
    val ctx = LocalContext.current
    val inCall = remember(r) { PhoneReader.inCall(ctx) }
    val plan = remember(r) { GateRules.plan(r.item, inCall, hasScreenLock(ctx), Guardian.familyTold(), ParentalLock.active()) }
    var coached by remember(r) { mutableStateOf(false) }
    var error by remember(r) { mutableStateOf<String?>(null) }
    var askPin by remember(r) { mutableStateOf(false) }
    var wait by remember(r) { mutableIntStateOf(plan.waitSeconds) }
    LaunchedEffect(r) { while (wait > 0) { delay(1_000); wait-- } }

    fun off() { r.off(); Guardian.switchedOff(ctx, r.item, inCall); close() }
    fun confirm() {
        error = null
        if (plan.needsParentalPin) { askPin = true; return }
        if (!plan.needsLock) return off()
        askLock(ctx, "Turn off ${r.item.label}?") { result ->
            when (GateRules.afterLock(result)) {
                GateOutcome.TURN_OFF -> off()
                GateOutcome.KEEP_ON -> Unit
                GateOutcome.TRY_AGAIN -> error = "That didn't work. Try again in a moment, or use your PIN, pattern or password."
            }
        }
    }
    if (askPin) return ParentalPinDialog("turn off ${r.item.label}", onOk = { off() }, onCancel = close)
    fun timed(label: String) = if (wait > 0) "$label ($wait)" else label

    AlertDialog(
        onDismissRequest = close,
        title = { Text(if (coached) GateRules.COACHED_TITLE else plan.title) },
        text = {
            Column(Modifier.verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Text(if (coached) GateRules.COACHED_TEXT else plan.text, style = MaterialTheme.typography.bodyMedium)
                plan.familyNote?.let { Text(it, style = MaterialTheme.typography.bodySmall) }
                error?.let { Text(it, modifier = Modifier.announced(), color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodySmall) }
            }
        },
        confirmButton = { TextButton(close) { Text(plan.keepLabel, fontWeight = FontWeight.Bold) } },
        dismissButton = {
            Column {
                if (coached) TextButton({ confirm() }, enabled = wait == 0) { Text(timed(GateRules.COACHED_OFF)) }
                else {
                    TextButton({ coached = true }) { Text(plan.someoneLabel) }
                    TextButton({ confirm() }, enabled = wait == 0) { Text(timed(plan.offLabel)) }
                }
            }
        },
    )
}

/**
 * For what weakens a lock without switching a core protection off: App Lock, behavior checks, guest mode, a copy of the vault. Asks for
 * the fingerprint or screen lock, or the parental PIN while parental controls are on. A phone with neither goes straight on.
 *
 *     val owner = rememberOwnerCheck()
 *     onClick = { owner.run("Unlock this app?", "unlock this app") { ... } }
 */
class OwnerCheck internal constructor(private val ctx: Context) {
    internal class Request(val what: String, val refused: () -> Unit, val go: () -> Unit)
    internal var pin by mutableStateOf<Request?>(null)

    val possible: Boolean get() = ParentalLock.active() || hasScreenLock(ctx)

    /** Runs [go] after the owner proved it, or [refused]. [title] heads the lock prompt; [what] finishes "The parental PIN is needed to ...". */
    fun run(title: String, what: String, refused: () -> Unit = {}, go: () -> Unit) = when (GateRules.ownerProof(ParentalLock.active(), hasScreenLock(ctx))) {
        OwnerProof.PARENTAL_PIN -> pin = Request(what, refused, go)
        OwnerProof.SCREEN_LOCK -> askLock(ctx, title) { if (GateRules.afterLock(it) == GateOutcome.TURN_OFF) go() else refused() }
        OwnerProof.NONE -> go()
    }
}

/** Call once per screen, outside any list. It also draws the PIN dialog. */
@Composable
fun rememberOwnerCheck(): OwnerCheck {
    val ctx = LocalContext.current
    val check = remember(ctx) { OwnerCheck(ctx) }
    check.pin?.let { r -> ParentalPinDialog(r.what, onOk = { check.pin = null; r.go() }, onCancel = { check.pin = null; r.refused() }) }
    return check
}

private const val ALLOWED = BiometricManager.Authenticators.BIOMETRIC_WEAK or BiometricManager.Authenticators.DEVICE_CREDENTIAL

private fun hasScreenLock(ctx: Context) = runCatching { ctx.getSystemService(KeyguardManager::class.java).isDeviceSecure }.getOrDefault(false)

private fun askLock(ctx: Context, title: String, done: (LockResult) -> Unit) {
    var c: Context? = ctx
    while (c is ContextWrapper && c !is FragmentActivity) c = c.baseContext
    val act = c as? FragmentActivity ?: return done(LockResult.UNAVAILABLE)
    val cb = object : BiometricPrompt.AuthenticationCallback() {
        override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) = done(LockResult.VERIFIED)
        override fun onAuthenticationError(errorCode: Int, errString: CharSequence) = done(when (errorCode) {
            BiometricPrompt.ERROR_USER_CANCELED, BiometricPrompt.ERROR_NEGATIVE_BUTTON, BiometricPrompt.ERROR_CANCELED -> LockResult.CANCELED
            // The phone has no way to ask. Its owner must still be able to decide.
            BiometricPrompt.ERROR_NO_DEVICE_CREDENTIAL, BiometricPrompt.ERROR_HW_NOT_PRESENT -> LockResult.UNAVAILABLE
            else -> LockResult.FAILED
        })
    }
    runCatching {
        BiometricPrompt(act, ContextCompat.getMainExecutor(act), cb).authenticate(BiometricPrompt.PromptInfo.Builder()
            .setTitle(tr(title)).setSubtitle(tr("Confirm it's you")).setAllowedAuthenticators(ALLOWED).build())
    }.onFailure { done(LockResult.UNAVAILABLE) }
}
