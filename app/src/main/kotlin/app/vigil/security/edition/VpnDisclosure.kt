package app.vigil.security.edition

import android.content.Context
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.MaterialTheme
import app.vigil.security.i18n.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp

/**
 * Google Play wants an app that uses Android's VPN service to say, inside the app and before Android's own question, what
 * passes through it, and to go on only after a clear yes. Shown until the person agrees, once for the VPN and once for
 * Network Guard, because the two see different things. Other editions go straight on, as they always did.
 */
class VpnDisclosure internal constructor(private val ctx: Context) {
    enum class Kind(val key: String, val title: String, val lines: List<String>) {
        TUNNEL("tunnel", "ShieldLark uses Android's VPN service", listOf(
            "What passes through: all internet traffic of this phone, or of the apps you choose. It is encrypted on this phone and goes to the VPN server you pick.",
            "What for: so the network you are on can't read or change it, and to block known scam, ad and tracker sites. Site lookups are checked against the block lists on this phone.",
            "What ShieldLark's own server keeps: your VPN key and how much data you used this month. Not which sites you visit. A server you add yourself follows its owner's rules.",
            "ShieldLark does not sell this traffic, use it for ads, or change what other apps show.",
        )),
        GUARD("guard", "Network Guard uses Android's VPN service", listOf(
            "What it sees: the names of the sites that apps on this phone look up. Not the pages, messages or passwords.",
            "What for: blocking scam, ad and tracker sites, and the sites a parent chose to block on this phone. Names are compared with lists on this phone.",
            "Where it goes: lookups that aren't blocked go on to a DNS server, as they would without ShieldLark. Nothing is sent to ShieldLark's server or to another person.",
            "Blocked scam sites are written in this phone's activity log. ShieldLark does not sell this data or use it for ads.",
        )),
    }

    internal var asking by mutableStateOf<Pair<Kind, () -> Unit>?>(null)
    private val sp get() = ctx.getSharedPreferences("vpn_disclosure", Context.MODE_PRIVATE)

    fun before(kind: Kind, go: () -> Unit) { if (Edition.FULL || sp.getBoolean(kind.key, false)) go() else asking = kind to go }

    companion object {
        /** True when nothing has to be shown first: another edition, or the person agreed before. */
        fun agreed(ctx: Context, kind: Kind) = Edition.FULL || ctx.applicationContext.getSharedPreferences("vpn_disclosure", Context.MODE_PRIVATE).getBoolean(kind.key, false)
    }

    internal fun agree() { val (kind, go) = asking ?: return; sp.edit().putBoolean(kind.key, true).apply(); asking = null; go() }
}

@Composable
fun rememberVpnDisclosure(): VpnDisclosure {
    val ctx = LocalContext.current
    val d = remember { VpnDisclosure(ctx.applicationContext) }
    if (!Edition.FULL) d.asking?.let { (kind, _) ->
        AlertDialog(
            onDismissRequest = { d.asking = null },
            title = { Text(kind.title) },
            text = {
                Column(Modifier.verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    kind.lines.forEach { Text(it, style = MaterialTheme.typography.bodyMedium) }
                }
            },
            confirmButton = { TextButton({ d.agree() }) { Text("Agree and continue") } },
            dismissButton = { TextButton({ d.asking = null }) { Text("Not now") } },
        )
    }
    return d
}
