@file:OptIn(androidx.compose.foundation.layout.ExperimentalLayoutApi::class)

package app.vigil.security.antitheft

import app.vigil.security.i18n.tr
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.widget.Toast
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Row
import androidx.compose.material3.Button
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import app.vigil.security.i18n.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import app.vigil.security.ui.SectionCard

/**
 * A lost or stolen phone: Android's own Find Hub already finds, locks and erases it, so Vigil points there instead of
 * copying it. Vigil's own lock and erase commands come only from an organization's console.
 */
object FindHub {
    private const val WEB = "https://www.google.com/android/find/"
    private const val APP = "com.google.android.apps.adm"

    /** Opens the Find Hub app when it is installed, otherwise its website. */
    fun open(ctx: Context) {
        val app = runCatching { ctx.packageManager.getLaunchIntentForPackage(APP) }.getOrNull()
        val web = Intent(Intent.ACTION_VIEW, Uri.parse(WEB))
        for (i in listOfNotNull(app, web)) if (runCatching { ctx.startActivity(i.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)) }.isSuccess) return
        Toast.makeText(ctx, tr("Go to google.com/android/find in any browser"), Toast.LENGTH_LONG).show()
    }

    fun openHelp(ctx: Context) {
        runCatching { ctx.startActivity(Intent(Intent.ACTION_VIEW, Uri.parse("https://support.google.com/android/answer/3265955")).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)) }
            .onFailure { Toast.makeText(ctx, tr("No browser available to open this"), Toast.LENGTH_LONG).show() }
    }
}

@Composable
fun FindHubCard() {
    val ctx = LocalContext.current
    SectionCard("If this phone is lost or stolen") {
        Text("Google's Find Hub can ring, find, lock or erase it from any browser at google.com/android/find. ShieldLark doesn't do this itself. " +
            "Find Hub must be on before the phone goes missing, and ShieldLark can't see whether it is, so check now.", style = MaterialTheme.typography.bodySmall)
        FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
            Button({ FindHub.open(ctx) }) { Text("Open Find Hub") }
            OutlinedButton({ FindHub.openHelp(ctx) }) { Text("How to set it up") }
        }
    }
}
