package app.vigil.security.core

import android.app.AppOpsManager
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.provider.Settings
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.MaterialTheme
import app.vigil.security.i18n.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import app.vigil.security.edition.Edition
import app.vigil.security.ui.theme.VigilTheme

/** Opens Android's Accessibility settings straight at Vigil's own switch (not the long general list). */
object A11y {
    fun open(ctx: Context, service: Class<*> = app.vigil.security.overlay.VigilAccessibilityService::class.java) {
        // First say plainly what Accessibility lets Vigil see and get a yes (Google Play requires this, and it's only fair).
        if (!isEnabled(ctx, service) && !consented(ctx, service)) {
            val i = Intent(ctx, A11yConsentActivity::class.java).putExtra("svc", service.name).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            if (runCatching { ctx.startActivity(i); true }.getOrDefault(false)) return
        }
        continueTo(ctx, service)
    }

    private fun consents(ctx: Context) = ctx.getSharedPreferences("vigil_consents", Context.MODE_PRIVATE)
    fun consented(ctx: Context, service: Class<*>) = consents(ctx).getBoolean("a11y:" + service.name, false)
    internal fun consent(ctx: Context, service: Class<*>) { consents(ctx).edit().putBoolean("a11y:" + service.name, true).apply() }

    internal fun continueTo(ctx: Context, service: Class<*>) {
        // Android 13+ grays out Accessibility for apps installed outside an app store until the user allows it.
        if (!isEnabled(ctx, service) && restricted(ctx) != false) {
            val i = Intent(ctx, A11yHelpActivity::class.java).putExtra("svc", service.name).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            if (runCatching { ctx.startActivity(i); true }.getOrDefault(false)) return
        }
        openSettings(ctx, service)
    }

    internal fun openSettings(ctx: Context, service: Class<*>) {
        val cn = ComponentName(ctx, service).flattenToString()
        val tries = listOf(
            // Android 11+: the service's own page with its on/off switch
            Intent("android.settings.ACCESSIBILITY_DETAILS_SETTINGS").putExtra(Intent.EXTRA_COMPONENT_NAME, cn),
            // Older / other phones: the list, scrolled to and highlighting Vigil
            Intent(Settings.ACTION_ACCESSIBILITY_SETTINGS).putExtra(":settings:fragment_args_key", cn)
                .putExtra(":settings:show_fragment_args", Bundle().apply { putString(":settings:fragment_args_key", cn) }),
        )
        for (i in tries) if (runCatching { ctx.startActivity(i.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)); true }.getOrDefault(false)) return
    }

    internal fun openAppInfo(ctx: Context) {
        runCatching {
            ctx.startActivity(Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS, Uri.parse("package:${ctx.packageName}")).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
        }
    }

    fun isEnabled(ctx: Context, service: Class<*>): Boolean {
        val want = ComponentName(ctx, service)
        val list = Settings.Secure.getString(ctx.contentResolver, Settings.Secure.ENABLED_ACCESSIBILITY_SERVICES) ?: return false
        return list.split(':').any { ComponentName.unflattenFromString(it) == want }
    }

    /**
     * true = Android is blocking Vigil's Accessibility switch ("Restricted setting"), false = allowed,
     * null = cannot tell on this phone (treated as "show the help" when not installed from a store).
     */
    fun restricted(ctx: Context): Boolean? {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU) return false
        val fromStore = runCatching {
            ctx.packageManager.getInstallSourceInfo(ctx.packageName).installingPackageName
        }.getOrNull() in setOf("com.android.vending", "com.sec.android.app.samsungapps", "com.amazon.venezia")
        if (fromStore) return false
        val mode = runCatching {
            val ops = ctx.getSystemService(AppOpsManager::class.java)
            ops.unsafeCheckOpNoThrow("android:access_restricted_settings", ctx.applicationInfo.uid, ctx.packageName)
        }.getOrNull() ?: return null
        return mode == AppOpsManager.MODE_ERRORED || mode == AppOpsManager.MODE_IGNORED
    }
}

/** Walks the user through Android's "Allow restricted settings" step, then opens Vigil's Accessibility switch. */
class A11yHelpActivity : ComponentActivity() {
    private fun svc(): Class<*> = runCatching { Class.forName(intent.getStringExtra("svc") ?: "") }
        .getOrDefault(app.vigil.security.overlay.VigilAccessibilityService::class.java)

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val svc = svc()
        setContent {
            VigilTheme {
                var step by remember { mutableStateOf(0) }
                AlertDialog(
                    onDismissRequest = { finish() },
                    title = { Text("Turn on ShieldLark in Accessibility") },
                    text = {
                        Column(Modifier.verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                            Text("If ShieldLark looks grayed out or says \"Restricted setting\", that is Android protecting you: it does this for every app installed from outside the Play Store. It is not a virus warning about ShieldLark.",
                                style = MaterialTheme.typography.bodySmall)
                            Text("The \"full control\" warning Android shows is the same for every Accessibility app. ShieldLark uses it to read text on screen for scams, to block fake windows over your bank apps, and for the locks and phone control you turn on. The checks run on this phone. Screen text leaves it only if you turn on the separate advanced brain.",
                                style = MaterialTheme.typography.bodySmall)
                            Text("1. Tap OPEN ACCESSIBILITY, tap ShieldLark once (it will say Restricted), press OK, and come back here.",
                                fontWeight = if (step == 0) FontWeight.Bold else FontWeight.Normal, style = MaterialTheme.typography.bodyMedium)
                            Text("2. Tap OPEN APP INFO, then the ⋮ menu at the top right, then \"Allow restricted settings\". Confirm with your PIN or fingerprint.",
                                fontWeight = if (step == 1) FontWeight.Bold else FontWeight.Normal, style = MaterialTheme.typography.bodyMedium)
                            Text("3. Tap OPEN ACCESSIBILITY again and switch ShieldLark on.",
                                fontWeight = if (step == 2) FontWeight.Bold else FontWeight.Normal, style = MaterialTheme.typography.bodyMedium)
                        }
                    },
                    confirmButton = {
                        TextButton(onClick = {
                            if (step == 1) { A11y.openAppInfo(this); step = 2 }
                            else { A11y.openSettings(this, svc); if (step == 0) step = 1 else finish() }
                        }) { Text(if (step == 1) "OPEN APP INFO" else "OPEN ACCESSIBILITY") }
                    },
                    dismissButton = { TextButton(onClick = { finish() }) { Text("CLOSE") } }
                )
            }
        }
    }

    override fun onResume() {
        super.onResume()
        // Already switched on: nothing left to explain.
        if (A11y.isEnabled(this, svc())) finish()
    }
}

/** Before Vigil asks for Accessibility: what it reads, what for, and that it stays on the phone. Asked once per service. */
class A11yConsentActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val svc = runCatching { Class.forName(intent.getStringExtra("svc") ?: "") }
            .getOrDefault(app.vigil.security.overlay.VigilAccessibilityService::class.java)
        val remote = Edition.FULL && svc.name.endsWith("RemoteControlService")
        val lines = if (remote) listOf(
            "What it does: during a help session you allow, it lets the family member you approved tap and type on this phone to help you.",
            "If you turn on unattended access for one of your own phones (Remote help, \"Reach this phone from my other phone\"), it also lets that phone see this screen, and tap and type if you allowed control, with nobody here. A notice with a Stop button shows the whole time, and each approval ends after 30 days.",
            "It never types or taps in a password field.",
            "Nothing happens outside a session you allowed, and you can end one anytime.",
            "You can turn it off anytime in Android's Accessibility settings.",
        ) else listOf(
            "What ShieldLark reads: the text and links shown on your screen, and which app is open.",
            "What for: warning you about scam messages and dangerous links as they appear, blocking fake windows drawn over your bank and payment apps, pausing before your bank app opens during a call from a number you don't know, and the app locks and parental limits you set.",
            if (Edition.FULL) "If you turn on phone control and ask ShieldLark to do something, it also taps, types and scrolls for you in other apps. It is off until you turn it on." else null,
            if (Edition.FULL) "With parental controls on, ShieldLark also closes the Android settings pages that switch ShieldLark off." else null,
            if (Edition.FULL) "What happens to it: it's checked on this phone. When ShieldLark warns you, what it warned about is kept here: in the activity log and, for a message or email, in an encrypted record for up to 90 days. The rest is not stored."
            else "What happens to it: it's checked on this phone and not sent to anyone. When ShieldLark warns you, the link or sender it warned about is kept in this phone's activity log. The rest is not stored.",
            if (Edition.FULL) "What can leave this phone: the name of a website or of a sender's site that ShieldLark doesn't know, to ask ShieldLark's server how old it is. You can switch that off under Look up unfamiliar senders. The words on your screen leave this phone only if you turn on the separate advanced brain." else null,
            "You can turn it off anytime in Android's Accessibility settings.",
        ).filterNotNull()
        setContent {
            VigilTheme {
                AlertDialog(
                    onDismissRequest = { finish() },
                    title = { Text(if (remote) "Remote help uses Accessibility" else "ShieldLark uses Accessibility") },
                    text = {
                        Column(Modifier.verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                            lines.forEach { Text(it, style = MaterialTheme.typography.bodyMedium) }
                        }
                    },
                    confirmButton = { TextButton(onClick = { A11y.consent(this, svc); A11y.continueTo(this, svc); finish() }) { Text("Agree and continue") } },
                    dismissButton = { TextButton(onClick = { finish() }) { Text("Not now") } },
                )
            }
        }
    }
}
