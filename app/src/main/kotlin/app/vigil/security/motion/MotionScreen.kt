package app.vigil.security.motion

import android.Manifest
import android.content.Intent
import android.net.Uri
import android.os.Build
import android.provider.Settings
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Switch
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalLifecycleOwner
import androidx.core.app.NotificationManagerCompat
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import androidx.compose.ui.unit.dp
import app.vigil.security.core.Prefs
import app.vigil.security.i18n.Text
import app.vigil.security.sos.SosManager
import app.vigil.security.ui.Bullet
import app.vigil.security.ui.SectionCard
import app.vigil.security.ui.asHeading
import app.vigil.security.ui.toggleRow

@Composable
fun MotionScreen(onBack: () -> Unit = {}) {
    val ctx = LocalContext.current
    val state by MotionWatchService.state.collectAsState()
    var snatch by remember { mutableStateOf(MotionPrefs.snatch(ctx)) }
    var fall by remember { mutableStateOf(MotionPrefs.fall(ctx)) }
    var hasSms by remember { mutableStateOf(SosManager.hasPermissions(ctx)) }
    var message by remember { mutableStateOf<String?>(null) }
    val contacts = Prefs.sosContacts.size
    // Permissions are changed in Android's Settings, so look again each time the screen comes back.
    var resumed by remember { mutableStateOf(0) }
    val owner = LocalLifecycleOwner.current
    DisposableEffect(owner) {
        val observer = LifecycleEventObserver { _, event ->
            if (event == Lifecycle.Event.ON_RESUME) { resumed++; hasSms = SosManager.hasPermissions(ctx); MotionWatchService.sync(ctx) }
        }
        owner.lifecycle.addObserver(observer)
        onDispose { owner.lifecycle.removeObserver(observer) }
    }
    val canShow = remember(resumed) { MotionWatchService.canShowAlert(ctx) }
    val canSense = remember { MotionWatchService.hasAccelerometer(ctx) }
    val canTwist = remember { MotionWatchService.hasGyroscope(ctx) }
    val notify = rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) { resumed++ }
    val sms = rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) { hasSms = it }
    fun askNotifications() { if (Build.VERSION.SDK_INT >= 33) notify.launch(Manifest.permission.POST_NOTIFICATIONS) }

    Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
        TextButton(onBack) { Text("Back") }
        Text("Motion safety", Modifier.asHeading(), style = MaterialTheme.typography.headlineSmall)

        SectionCard("Snatch lock") {
            Text(MotionWording.SNATCH_ABOUT)
            Switching("Snatch lock", snatch, enabled = snatch || (canSense && canTwist)) {
                snatch = it; MotionPrefs.setSnatch(ctx, it); if (it) askNotifications(); MotionWatchService.sync(ctx)
            }
            Text(when {
                !canSense || !canTwist -> "This phone lacks a motion sensor this needs, so snatch lock can't work here."
                !snatch -> "Off"
                state.snatch -> "On"
                else -> "Turned on, but not running. Close and open ShieldLark."
            })
            if (SnatchLock.canLockScreen(ctx)) Text("It can also lock the screen.")
            else Text("It can't lock the screen: that needs ShieldLark's Accessibility service, or device admin where this edition has it. ShieldLark's own locks still work.")
            MotionWording.SNATCH_LIMITS.forEach { Bullet(it) }
        }

        SectionCard("Fall alert") {
            Text(MotionWording.FALL_ABOUT)
            Switching("Fall alert", fall, enabled = fall || (canSense && hasSms && contacts > 0 && canShow)) {
                fall = it; MotionPrefs.setFall(ctx, it); if (it) askNotifications(); MotionWatchService.sync(ctx)
            }
            val problem = MotionWording.fallProblem(hasSms, contacts, canShow)
            Text(when {
                !canSense -> "This phone has no motion sensor, so fall alert can't work here."
                problem != null -> problem
                !fall -> "Off"
                state.fall -> "On"
                else -> "Turned on, but not running. Close and open ShieldLark."
            })
            if (!canShow) Button({
                if (Build.VERSION.SDK_INT >= 33 && !NotificationManagerCompat.from(ctx).areNotificationsEnabled()) askNotifications()
                runCatching { ctx.startActivity(Intent(Settings.ACTION_APP_NOTIFICATION_SETTINGS).putExtra(Settings.EXTRA_APP_PACKAGE, ctx.packageName)) }
            }) { Text("Allow notifications") }
            if (Prefs.sosShareLocation) {
                if (!SosManager.hasLocationPermission(ctx)) Text("The text will not include your location: allow location on the SOS screen.")
                else if (fall && !state.location) Text("The text may not include your location until you open ShieldLark again.")
            } else Text("The text will not include your location: that is turned off on the SOS screen.")
            if (!hasSms) Button({ sms.launch(Manifest.permission.SEND_SMS) }) { Text("Allow text messages") }
            if (!Settings.canDrawOverlays(ctx)) {
                Text("To show the big I'm OK button over your lock screen, allow ShieldLark to display over other apps. Without it, the button is in the notification.")
                Button({
                    runCatching { ctx.startActivity(Intent(Settings.ACTION_MANAGE_OVERLAY_PERMISSION, Uri.parse("package:${ctx.packageName}"))) }
                        .onFailure { message = "Open Android's Settings and allow ShieldLark to display over other apps." }
                }) { Text("Open setting") }
            }
            if (canSense && !MotionWatchService.hasWakeUpAccelerometer(ctx))
                Text("On this phone, fall alert keeps the processor awake while the screen is off. This uses more battery.")
            MotionWording.FALL_LIMITS.forEach { Bullet(it) }
        }
        message?.let { Text(it) }
    }
}

@Composable
private fun Switching(label: String, checked: Boolean, enabled: Boolean, onChange: (Boolean) -> Unit) {
    Row(Modifier.fillMaxWidth().toggleRow(checked, enabled, onChange = onChange), verticalAlignment = Alignment.CenterVertically) {
        Text(label, Modifier.weight(1f), style = MaterialTheme.typography.titleMedium)
        Switch(checked, onCheckedChange = null, enabled = enabled)
    }
}
