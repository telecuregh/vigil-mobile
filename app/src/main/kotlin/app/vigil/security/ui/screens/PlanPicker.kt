package app.vigil.security.ui.screens

import android.content.Context
import android.content.Intent
import android.content.SharedPreferences
import android.net.Uri
import androidx.activity.compose.BackHandler
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.selection.selectableGroup
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.outlined.ArrowBack
import androidx.compose.material.icons.outlined.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import app.vigil.security.BuildConfig
import app.vigil.security.i18n.Icon
import app.vigil.security.i18n.Text
import app.vigil.security.i18n.tr
import app.vigil.security.license.Licensing
import app.vigil.security.license.PlanCatalog
import app.vigil.security.license.StorePlans
import app.vigil.security.license.Tier
import app.vigil.security.ui.asHeading
import app.vigil.security.ui.expands

private fun Context.homeTools() = getSharedPreferences("home_tools", Context.MODE_PRIVATE)

internal fun Context.chooseHomeFocus(key: String?) {
    homeTools().edit().putString("focus", key).apply()
}

@Composable
internal fun preferredHomeFocus(): String? {
    val ctx = LocalContext.current
    val prefs = remember(ctx) { ctx.homeTools() }
    var key by remember(prefs) { mutableStateOf(prefs.getString("focus", null)) }
    DisposableEffect(prefs) {
        val listener = SharedPreferences.OnSharedPreferenceChangeListener { store, name ->
            if (name == null || name == "focus") key = store.getString("focus", null)
        }
        prefs.registerOnSharedPreferenceChangeListener(listener)
        key = prefs.getString("focus", null)
        onDispose { prefs.unregisterOnSharedPreferenceChangeListener(listener) }
    }
    return key
}

@Composable
internal fun PlanScreen(onClose: () -> Unit, onHome: () -> Unit) {
    // Keep subscription state reactive while a store purchase or activation is finishing.
    val license by Licensing.current.collectAsState()
    val current = Licensing.tier
    var manage by rememberSaveable { mutableStateOf(false) }
    BackHandler(enabled = manage) { manage = false }
    key(manage) {
        Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(18.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp)) {
            if (manage) {
                PlanHeading("Manage plan") { manage = false }
                LicenseEntry()
            } else {
                PlanPicker(current, onClose = onClose, onHome = onHome,
                    manageLabel = if (license == null) "Activate or restore" else "Manage plan",
                    onManage = { manage = true })
            }
        }
    }
}

@Composable
private fun PlanHeading(title: String, back: () -> Unit) {
    Row(verticalAlignment = Alignment.CenterVertically) {
        IconButton(onClick = back) { Icon(Icons.AutoMirrored.Outlined.ArrowBack, "Back") }
        Text(title, Modifier.weight(1f).asHeading(), style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.Bold)
    }
}

/** Shared comparison for the account and feature gates. Selecting a card never starts a trial or checkout. */
@Composable
internal fun PlanPicker(
    current: Tier, required: Tier? = null, onClose: () -> Unit,
    onHome: (() -> Unit)? = null, manageLabel: String = "Manage plan", onManage: (() -> Unit)? = null
) {
    val offers = PlanCatalog.offers(current, required)
    var selected by rememberSaveable(current, required) { mutableStateOf<String?>(null) }
    val plan = offers.firstOrNull { it.wire == selected }
    BackHandler(enabled = plan != null) { selected = null }
    if (plan != null) {
        PlanHeading(PlanCatalog.title(plan)) { selected = null }
        PlanDetails(plan, current, onHome, onManage)
        return
    }
    val c = MaterialTheme.colorScheme
    PlanHeading(if (required == null) "Choose protection" else "Compare plans", onClose)
    Text("Paid tools require online verification at least every 30 days, including perpetual plans.",
        style = MaterialTheme.typography.bodySmall)
    if (onManage != null) {
        Surface(onClick = onManage, modifier = Modifier.fillMaxWidth(), shape = MaterialTheme.shapes.medium,
            color = c.surfaceVariant) {
            Row(Modifier.padding(horizontal = 14.dp, vertical = 12.dp), verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                Column(Modifier.weight(1f)) {
                    Text(tr("Current plan") + " · " + tr(PlanCatalog.title(current)), style = MaterialTheme.typography.titleSmall)
                }
                Text(manageLabel, Modifier.weight(1.2f), color = c.primary, style = MaterialTheme.typography.labelLarge)
                Icon(Icons.Outlined.ChevronRight, null)
            }
        }
    }
    for (tier in offers) {
        if (tier in PlanCatalog.primary || tier == required) {
            val accent = tier == current || tier == required
            Surface(onClick = { selected = tier.wire }, modifier = Modifier.fillMaxWidth(),
                shape = MaterialTheme.shapes.large, color = if (accent) c.primaryContainer else c.surface,
                border = BorderStroke(1.dp, if (accent) c.primary else c.outlineVariant)) {
                Row(Modifier.padding(16.dp), verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(14.dp)) {
                    Icon(when (tier) {
                        Tier.FREE -> Icons.Outlined.Shield
                        Tier.FAMILY -> Icons.Outlined.Groups
                        Tier.PREMIUM -> Icons.Outlined.Fingerprint
                        else -> Icons.Outlined.Person
                    }, null, tint = if (accent) c.onPrimaryContainer else c.primary)
                    Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(3.dp)) {
                        Text(PlanCatalog.title(tier), fontWeight = FontWeight.Bold, style = MaterialTheme.typography.titleMedium)
                        Text(PlanCatalog.summary(tier), style = MaterialTheme.typography.bodyMedium)
                    }
                    Icon(Icons.Outlined.ChevronRight, null)
                }
            }
        } else {
            TextButton({ selected = tier.wire }, Modifier.fillMaxWidth()) {
                Text(if (tier == Tier.PREMIUM) "Premium for one person" else "Business plans")
                Icon(Icons.Outlined.ChevronRight, null)
            }
        }
    }
}

/** Use stacked radio rows at large text sizes to avoid squeezing any label. */
@Composable
private fun FamilySetupSelector(setups: List<PlanCatalog.Focus>, selected: String, select: (String) -> Unit) {
    val c = MaterialTheme.colorScheme
    val scale = LocalDensity.current.fontScale
    BoxWithConstraints(Modifier.fillMaxWidth()) {
        if (maxWidth < 344.dp * scale) {
            Column(Modifier.selectableGroup()) {
                for (item in setups) {
                    Row(Modifier.fillMaxWidth().heightIn(min = 48.dp)
                        .selectable(item.key == selected, role = Role.RadioButton) { select(item.key) },
                        verticalAlignment = Alignment.CenterVertically) {
                        RadioButton(item.key == selected, onClick = null)
                        Spacer(Modifier.width(12.dp))
                        Text(item.title)
                    }
                }
            }
        } else {
            Surface(shape = MaterialTheme.shapes.medium, color = c.surfaceVariant) {
                Row(Modifier.fillMaxWidth().selectableGroup().padding(4.dp),
                    verticalAlignment = Alignment.CenterVertically) {
                    for (item in setups) {
                        val active = item.key == selected
                        val width = if (item.key == "teen") 1f else 1.4f
                        Surface(
                            Modifier.weight(width),
                            shape = MaterialTheme.shapes.small,
                            color = if (active) c.primary else c.surfaceVariant,
                            contentColor = if (active) c.onPrimary else c.onSurfaceVariant
                        ) {
                            Box(Modifier.fillMaxWidth().heightIn(min = 48.dp)
                                .selectable(active, role = Role.Tab) { select(item.key) }
                                .padding(horizontal = 4.dp, vertical = 6.dp),
                                contentAlignment = Alignment.Center) {
                                Text(item.title, style = MaterialTheme.typography.labelLarge, textAlign = TextAlign.Center,
                                    fontWeight = if (active) FontWeight.Bold else FontWeight.Medium)
                            }
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun PlanDetails(tier: Tier, current: Tier, onHome: (() -> Unit)?, onManage: (() -> Unit)?) {
    val full = BuildConfig.FULL_EDITION
    val ctx = LocalContext.current
    val c = MaterialTheme.colorScheme
    val license by Licensing.current.collectAsState()
    val preferred = preferredHomeFocus()
    val active = PlanCatalog.focus(current, full, preferred)
    val setups = remember(full) { PlanCatalog.familySetups(full) }
    var setup by rememberSaveable(tier, preferred) {
        mutableStateOf(setups.firstOrNull { it.key == preferred }?.key ?: "organizer")
    }
    val focus = PlanCatalog.focus(tier, full, if (tier == Tier.FAMILY) setup else null)
    val included = when (tier) {
        Tier.FAMILY -> "Premium for up to five phones"
        Tier.PREMIUM -> "Personal plus identity and device protection"
        Tier.ESSENTIALS -> "Free plus automatic checks when enabled"
        Tier.ENTERPRISE -> "One phone per seat"
        else -> PlanCatalog.summary(tier)
    }
    Text(included, style = MaterialTheme.typography.bodyLarge, color = c.onSurfaceVariant)
    if (tier == Tier.FAMILY) {
        Text("Choose a setup for this phone", Modifier.asHeading(), style = MaterialTheme.typography.titleMedium)
        FamilySetupSelector(setups, setup) { setup = it }
    }
    Surface(Modifier.fillMaxWidth(), color = c.surface, border = BorderStroke(1.dp, c.outlineVariant),
        shape = MaterialTheme.shapes.large) {
        Column(Modifier.padding(horizontal = 16.dp, vertical = 12.dp)) {
            Text("On your Home screen", style = MaterialTheme.typography.labelLarge, color = c.primary)
            for (route in focus.routes) {
                Row(Modifier.fillMaxWidth().padding(vertical = 10.dp),
                    verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                    Icon(shortcutIcon(route), null, tint = c.primary)
                    Column(Modifier.weight(1f)) {
                        Text(focus.labels[route] ?: shortcutLabel(route), style = MaterialTheme.typography.titleSmall)
                        if (route in focus.labels && focus.tools(route).size > 1) {
                            Text(focus.tools(route).joinToString(" · ") { tr(shortcutLabel(it)) },
                                style = MaterialTheme.typography.bodySmall, color = c.onSurfaceVariant)
                        }
                    }
                }
            }
        }
    }
    if (tier == Tier.FAMILY) {
        Text("Shortcuts only. Sharing, location and parental controls stay unchanged.",
            style = MaterialTheme.typography.bodySmall, color = c.onSurfaceVariant)
    }
    val mayBuy = !BuildConfig.PLAY_BUILD || BuildConfig.PLAY_PURCHASE_LINKS
    when {
        tier == Tier.ENTERPRISE && current != Tier.ENTERPRISE -> {
            Text(if (full) "Manage policies, audit activity and assign phones in the admin console."
                else "Seat-based licenses for teams and organizations")
            if (mayBuy) OutlinedButton({ ctx.safeStart(Intent(Intent.ACTION_VIEW,
                Uri.parse(BuildConfig.WEBSITE_URL + "/contact-sales"))) }, Modifier.fillMaxWidth()) { Text("Talk to sales") }
        }
        current.rank >= tier.rank -> {
            if (onHome != null && tier == current) {
                Button({
                    if (Licensing.tier == tier) {
                        if (active.key != focus.key) ctx.chooseHomeFocus(focus.key)
                        onHome()
                    }
                }, Modifier.fillMaxWidth()) { Text(if (active.key == focus.key) "Go to Home" else "Use these shortcuts") }
            } else Text("Included in your plan", color = c.primary)
            if (BuildConfig.PLAY_BUILD && PlanCatalog.offerDuringTrial(license, tier)) StorePlans.Panel(tier)
            if (onManage != null) TextButton(onManage, Modifier.fillMaxWidth()) { Text("Manage plan") }
        }
        else -> {
            if (mayBuy) {
                Text("Current price and availability are shown at checkout.", style = MaterialTheme.typography.bodySmall)
                Button({ ctx.safeStart(Intent(Intent.ACTION_VIEW, Uri.parse(BuildConfig.PURCHASE_URL + "?plan=" + tier.wire))) },
                    Modifier.fillMaxWidth()) { Text("Get ${tier.label}") }
            }
            if (BuildConfig.PLAY_BUILD) StorePlans.Panel(tier)
        }
    }
    val groups = PlanCatalog.groups(tier, full)
    if (groups.isNotEmpty()) {
        var more by rememberSaveable(tier) { mutableStateOf(false) }
        TextButton({ more = !more }, Modifier.fillMaxWidth().expands(more)) {
            Text(if (more) "Hide features" else "See features")
            Icon(if (more) Icons.Outlined.ExpandLess else Icons.Outlined.ExpandMore, null)
        }
        if (more) for (group in groups) {
            Column {
                Text(group.title, style = MaterialTheme.typography.titleSmall)
                Text(group.examples, style = MaterialTheme.typography.bodyMedium, color = c.onSurfaceVariant)
            }
        }
    }
}
