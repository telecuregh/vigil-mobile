package app.vigil.security.ui

import android.app.Activity
import android.content.Context
import android.content.ContextWrapper
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.provider.Settings
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.material3.Button
import androidx.compose.material3.MaterialTheme
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import androidx.core.app.ActivityCompat
import androidx.core.content.ContextCompat
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.LifecycleEventEffect
import app.vigil.security.i18n.Text

private tailrec fun Context.activity(): Activity? = when (this) { is Activity -> this; is ContextWrapper -> baseContext.activity(); else -> null }

/**
 * Asks Android for permissions and notices when Android refuses without showing anything: after two refusals, and for text
 * messages in an app that did not come from an app store. [blocked] is true then, and [PermissionBlocked] shows the way.
 */
class PermissionAsk internal constructor(internal val go: (List<String>) -> Unit) {
    var blocked by mutableStateOf(false)
        internal set
    fun ask(vararg permissions: String) = go(permissions.toList())
}

@Composable
fun rememberPermissionAsk(onChange: () -> Unit): PermissionAsk {
    val ctx = LocalContext.current
    val change by rememberUpdatedState(onChange)
    var asked by remember { mutableStateOf<List<String>>(emptyList()) }
    lateinit var self: PermissionAsk
    fun missing() = asked.filter { ContextCompat.checkSelfPermission(ctx, it) != PackageManager.PERMISSION_GRANTED }
    val launcher = rememberLauncherForActivityResult(ActivityResultContracts.RequestMultiplePermissions()) { got ->
        val activity = ctx.activity()
        // Refused, and Android would not show its question again: asking once more does nothing.
        self.blocked = got.isNotEmpty() && missing().let { m -> m.isNotEmpty() && (activity == null || m.none { ActivityCompat.shouldShowRequestPermissionRationale(activity, it) }) }
        change()
    }
    self = remember { PermissionAsk { wanted -> asked = wanted; runCatching { launcher.launch(wanted.toTypedArray()) }.onFailure { self.blocked = true } } }
    // Back from Android's settings.
    LifecycleEventEffect(Lifecycle.Event.ON_RESUME) { if (self.blocked && missing().isEmpty()) self.blocked = false; change() }
    return self
}

/** What to do when Android will not ask. [name] is the permission as Android's settings call it. */
@Composable
fun PermissionBlocked(name: String) {
    val ctx = LocalContext.current
    Column(Modifier.fillMaxWidth().announced(), verticalArrangement = Arrangement.spacedBy(6.dp)) {
        Text("Android did not show its question, so this has to be allowed in settings:", style = MaterialTheme.typography.bodySmall)
        Text("1. Tap Open ShieldLark's settings below.\n2. If you see three dots at the top right, tap them and choose Allow restricted settings.\n3. Tap Permissions, then the permission named here, then Allow.",
            style = MaterialTheme.typography.bodySmall)
        Text(name, style = MaterialTheme.typography.labelLarge)
        Button({ runCatching { ctx.startActivity(Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS, Uri.fromParts("package", ctx.packageName, null)).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)) } },
            Modifier.fillMaxWidth()) { Text("Open ShieldLark's settings") }
    }
}
