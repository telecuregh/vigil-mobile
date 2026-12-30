package app.vigil.security.parental

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import app.vigil.security.i18n.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import app.vigil.security.ui.announced

/**
 * The one check in front of everything in Vigil that would weaken or remove it while parental controls are on. A child
 * usually knows the phone's screen lock, so only the parental PIN counts here.
 *
 *     val lock = rememberParentalLock()
 *     OutlinedButton({ lock.run("remove the license") { Licensing.deactivate() } }) { ... }
 *
 * Turning protection on, asking for help, SOS and calls never go through it. A parent who forgot the PIN gets back in on
 * the Parental Controls page, which stays open to everyone and is one tap away from the dialog.
 */
class ParentalLock internal constructor() {
    internal class Request(val what: String, val go: () -> Unit)
    internal var request by mutableStateOf<Request?>(null)

    /** Runs [go] at once when no parental controls are on, otherwise only after the PIN. [what] finishes "The PIN is needed to ...". */
    fun run(what: String, go: () -> Unit) { if (active()) request = Request(what, go) else go() }

    companion object {
        /** True while a parent's PIN is set and controls are on. */
        fun active(): Boolean = runCatching { ParentalPin.isSetup && ParentalWatch.controlsOn() }.getOrDefault(false)
    }
}

/** Call once per screen, outside any list. It also draws the PIN dialog. */
@Composable
fun rememberParentalLock(): ParentalLock {
    val lock = remember { ParentalLock() }
    lock.request?.let { r -> ParentalPinDialog(r.what, onOk = { lock.request = null; r.go() }, onCancel = { lock.request = null }) }
    return lock
}

/** Asks for the parental PIN. Wrong tries count toward the same lock as on the Parental Controls page. */
@Composable
fun ParentalPinDialog(what: String, onOk: () -> Unit, onCancel: () -> Unit, onForgot: (() -> Unit)? = null) {
    var pin by remember { mutableStateOf("") }
    var error by remember { mutableStateOf("") }
    AlertDialog(
        onDismissRequest = onCancel,
        title = { Text("Ask a parent") },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Text("Parental controls are on. The parental PIN is needed to $what.", style = MaterialTheme.typography.bodyMedium)
                OutlinedTextField(pin, { v -> pin = v.filter { it in '0'..'9' }.take(6) }, Modifier.fillMaxWidth(), label = { Text("6-digit parental PIN") }, singleLine = true,
                    visualTransformation = PasswordVisualTransformation(), keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.NumberPassword))
                if (error.isNotEmpty()) Text(error, modifier = Modifier.announced(), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.error)
            }
        },
        confirmButton = {
            Button(enabled = pin.length == 6, onClick = {
                when (val r = ParentalPin.verify(pin)) {
                    is ParentalPin.PinResult.SUCCESS, is ParentalPin.PinResult.NOT_SETUP -> onOk()
                    is ParentalPin.PinResult.WRONG -> error = "Wrong PIN. ${r.attemptsRemaining} tries left."
                    is ParentalPin.PinResult.LOCKED_OUT -> error = "Too many tries. Try again in ${(r.secondsRemaining + 59) / 60} min."
                }
                pin = ""
            }) { Text("Continue") }
        },
        dismissButton = {
            Column {
                TextButton({ onCancel(); if (onForgot != null) onForgot() else app.vigil.security.ui.EventNav.request.value = "parental" }) { Text("Forgot PIN?") }
                TextButton(onCancel) { Text("Cancel") }
            }
        },
    )
}
