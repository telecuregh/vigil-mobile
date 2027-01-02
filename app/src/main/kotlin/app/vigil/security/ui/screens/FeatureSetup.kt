package app.vigil.security.ui.screens

import android.content.Intent
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.outlined.ArrowBack
import androidx.compose.material.icons.outlined.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import app.vigil.security.i18n.Icon
import app.vigil.security.i18n.Text
import app.vigil.security.license.Licensing.Feature
import app.vigil.security.ui.*

internal enum class FeatureSetup(val route: String, val title: String, val icon: ImageVector, val feature: Feature? = null) {
    EMAIL("setup_email", "Email", Icons.Outlined.Email, Feature.EMAIL),
    CALLS("setup_calls", "Calls & texts", Icons.Outlined.Sms),
    CALLER("setup_caller", "Caller ID", Icons.Outlined.Phone, Feature.CALLER_ID),
    LINKS("setup_links", "Links", Icons.Outlined.Link),
    FILES("setup_files", "Files & downloads", Icons.Outlined.Folder, Feature.FILE_SCAN),
    NETWORK("setup_network", "VPN & DNS", Icons.Outlined.VpnLock, Feature.VPN_GUARD),
    HOME("setup_home", "Home Wi-Fi", Icons.Outlined.Wifi, Feature.IOT_SCANNER),
    SOS("setup_sos", "Emergency SOS", Icons.Outlined.Support);

    fun open() { EventNav.request.value = route }
}

@Composable
internal fun ToolHeading(title: String, setup: FeatureSetup, modifier: Modifier = Modifier) {
    Row(modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
        Text(title, Modifier.weight(1f).asHeading(), style = MaterialTheme.typography.headlineSmall, fontWeight = FontWeight.Bold)
        IconButton(onClick = setup::open) { Icon(Icons.Outlined.Settings, "Settings") }
    }
}

@Composable
internal fun SetupOptions(content: @Composable ColumnScope.() -> Unit) {
    Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp), content = content)
}

/** Use the same plan and device-owner checks from both entry points, including sign-in redirects. */
@Composable
internal fun SetupDestination(area: FeatureSetup, pending: MutableState<Intent?>, back: () -> Unit) {
    SettingsGate {
        Column(Modifier.fillMaxSize()) {
            Row(Modifier.fillMaxWidth().padding(horizontal = 8.dp), verticalAlignment = Alignment.CenterVertically) {
                IconButton(onClick = back) { Icon(Icons.AutoMirrored.Outlined.ArrowBack, "Back") }
                Text(area.title, Modifier.weight(1f).asHeading(), style = MaterialTheme.typography.titleLarge,
                    fontWeight = FontWeight.Bold)
                Text("Settings", style = MaterialTheme.typography.labelLarge, color = MaterialTheme.colorScheme.primary)
            }
            val content: @Composable () -> Unit = { SetupContent(area, pending) }
            val feature = area.feature
            if (feature == null) content() else Gated(feature) { content() }
        }
    }
}

@Composable
internal fun SetupContent(area: FeatureSetup, pending: MutableState<Intent?>) {
    when (area) {
        FeatureSetup.EMAIL -> EmailSetup(pending)
        FeatureSetup.CALLS -> ScreeningSetup()
        FeatureSetup.CALLER -> CallerIdScreen(setup = true)
        FeatureSetup.LINKS -> LinkSetup()
        FeatureSetup.FILES -> FileSetup()
        FeatureSetup.HOME -> HomeWifiSetup()
        FeatureSetup.NETWORK -> VpnScreen(setup = true)
        FeatureSetup.SOS -> SosScreen(setup = true)
    }
}
