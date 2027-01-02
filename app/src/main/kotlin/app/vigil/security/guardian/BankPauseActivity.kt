package app.vigil.security.guardian

import android.Manifest
import android.annotation.SuppressLint
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.telecom.TelecomManager
import android.view.WindowManager
import androidx.activity.ComponentActivity
import androidx.activity.OnBackPressedCallback
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawingPadding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import app.vigil.security.i18n.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import app.vigil.security.callerid.CallerId
import app.vigil.security.core.Prefs
import app.vigil.security.ui.Bullet
import app.vigil.security.ui.theme.VigilTheme
import app.vigil.security.ui.announced

/**
 * The pause itself: a full screen of Vigil's own, with Vigil's name on it. The bank app stays open behind it, unchanged,
 * and comes back when the person taps Continue. Every way out works at once; nothing here can block a call.
 */
class BankPauseActivity : ComponentActivity() {
    companion object {
        /** Set when the screen really appeared, so a refused start can fall back to a notification. */
        @Volatile internal var shown = false
        internal fun intent(ctx: Context, bank: String, d: PauseDecision.Show): Intent = Intent(ctx, BankPauseActivity::class.java)
            .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_EXCLUDE_FROM_RECENTS)
            .putExtra("bank", bank).putExtra("number", d.number).putExtra("hidden", d.hidden).putExtra("alert", d.alert).putExtra("strong", d.strong).putExtra("signs", d.signs.toTypedArray())
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        // A remote-control app must not see or cover this screen. Touches are never filtered: the buttons must always work.
        app.vigil.security.overlay.ObscuredGesture.attach(this) { true }
        window.setFlags(WindowManager.LayoutParams.FLAG_SECURE, WindowManager.LayoutParams.FLAG_SECURE)
        if (Build.VERSION.SDK_INT >= 31) runCatching { window.setHideOverlayWindows(true) }
        onBackPressedDispatcher.addCallback(this, object : OnBackPressedCallback(true) { override fun handleOnBackPressed() = goHome() })
        val number = intent.getStringExtra("number").orEmpty()
        val hidden = intent.getBooleanExtra("hidden", false)
        val alert = intent.getBooleanExtra("alert", false)
        val strong = intent.getBooleanExtra("strong", false)
        val signs = intent.getStringArrayExtra("signs").orEmpty().toList()
        val bank = appLabel(intent.getStringExtra("bank").orEmpty())
        val trusted = Prefs.sosContacts.firstOrNull { it.isNotBlank() }
        val trustedName = trusted?.let { runCatching { CallerId.contactName(this, it) }.getOrNull() ?: it }
        setContent {
            VigilTheme {
                val live by CallWatch.live.collectAsState()
                var note by remember { mutableStateOf<String?>(null) }
                PauseScreen(alert, strong, PauseRules.caller(number, hidden), signs, bank, trustedName, live, note,
                    onHangUp = { note = hangUp() }, onTrusted = { hangUp(); dial(trusted) }, onContinue = { finish() }, onHome = { goHome() })
            }
        }
    }

    /** There is only one such screen. Left with the Home gesture it stays alive, so a later call must replace what it says. */
    override fun onNewIntent(intent: Intent) { super.onNewIntent(intent); setIntent(intent); recreate() }

    override fun onResume() { super.onResume(); shown = true }

    /** Ends the call when Android lets Vigil do that; otherwise brings the call to the front so the person can. */
    @SuppressLint("MissingPermission")
    private fun hangUp(): String {
        val tm = getSystemService(TelecomManager::class.java)
        @Suppress("DEPRECATION")
        val ended = PhoneReader.has(this, Manifest.permission.ANSWER_PHONE_CALLS) && runCatching { tm.endCall() }.getOrDefault(false)
        if (ended) return "Call ended. If they call back, don't answer."
        runCatching { tm.showInCallScreen(false) }
        return "ShieldLark can't end this call for you. Hang up in your phone app."
    }

    private fun dial(number: String?) {
        runCatching { startActivity(Intent(Intent.ACTION_DIAL, number?.let { Uri.fromParts("tel", it, null) }).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)) }
    }

    private fun goHome() {
        runCatching { startActivity(Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_HOME).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)) }
        finish()
    }

    private fun appLabel(pkg: String) = runCatching { packageManager.getApplicationLabel(packageManager.getApplicationInfo(pkg, 0)).toString() }.getOrDefault("the app")
}

@Composable
private fun PauseScreen(
    alert: Boolean, strong: Boolean, caller: String, signs: List<String>, bank: String, trusted: String?, live: Boolean, note: String?,
    onHangUp: () -> Unit, onTrusted: () -> Unit, onContinue: () -> Unit, onHome: () -> Unit,
) {
    Surface(Modifier.fillMaxSize(), color = MaterialTheme.colorScheme.background) {
        Column(Modifier.fillMaxSize().safeDrawingPadding().verticalScroll(rememberScrollState()).padding(24.dp), verticalArrangement = Arrangement.spacedBy(16.dp)) {
            Text(if (alert) "ShieldLark warning" else "ShieldLark pause", style = MaterialTheme.typography.titleSmall, color = if (alert) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.primary)
            Text(PauseRules.title(alert, strong), style = MaterialTheme.typography.headlineMedium, fontWeight = FontWeight.Bold, modifier = Modifier.semantics { heading() })
            Text(if (live) "$caller." else "The call has ended.", style = MaterialTheme.typography.titleMedium)
            signs.forEach { Bullet(it, MaterialTheme.colorScheme.error) }
            Text(PauseRules.ADVICE, style = MaterialTheme.typography.bodyLarge)
            Text("If in doubt, hang up and call your bank using the number on the back of your card.", style = MaterialTheme.typography.bodyLarge)
            note?.let { Text(it, modifier = Modifier.announced(), style = MaterialTheme.typography.titleSmall, color = MaterialTheme.colorScheme.primary) }
            val big = Modifier.fillMaxWidth().heightIn(min = 56.dp)
            if (live) Button(onHangUp, big, colors = ButtonDefaults.buttonColors(containerColor = MaterialTheme.colorScheme.error, contentColor = MaterialTheme.colorScheme.onError)) { Text("Hang up") }
            OutlinedButton(onTrusted, big) { Text((if (live) "Hang up and call " else "Call ") + (trusted ?: "someone you trust")) }
            OutlinedButton(onContinue, big) { Text("Continue to $bank") }
            TextButton(onHome, big) { Text("Leave and go to the home screen") }
        }
    }
}
