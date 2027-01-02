package app.vigil.security.ui.screens

import androidx.activity.compose.BackHandler
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.LazyListScope
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.filled.ChevronRight
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.semantics.paneTitle
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.lifecycle.SavedStateHandle
import androidx.lifecycle.viewmodel.compose.LocalViewModelStoreOwner
import androidx.navigation.NavBackStackEntry
import app.vigil.security.i18n.Icon
import app.vigil.security.i18n.Text
import app.vigil.security.i18n.tr
import app.vigil.security.ui.BrandMark
import app.vigil.security.ui.asHeading
import app.vigil.security.ui.securityBarColors

private const val GROUP = "vigil.featureGroup"

/** The parent menu belongs to this navigation entry, including while a tool is open above it. */
internal class HubSections(val title: String?, private val handle: SavedStateHandle) {
    val atMenu get() = title == null
    fun open(name: String) { handle[GROUP] = name }
    fun close() { handle.set<String?>(GROUP, null) }
}

internal fun NavBackStackEntry.closeFeatureGroup() {
    if (savedStateHandle.get<String>(GROUP) != null) savedStateHandle.set<String?>(GROUP, null)
}

@Composable
internal fun rememberHubSections(): HubSections {
    val entry = LocalViewModelStoreOwner.current as? NavBackStackEntry
    val handle = remember(entry) { entry?.savedStateHandle ?: SavedStateHandle() }
    val title by remember(handle) { handle.getStateFlow<String?>(GROUP, null) }.collectAsState()
    val sections = remember(handle, title) { HubSections(title, handle) }
    BackHandler(enabled = !sections.atMenu) { sections.close() }
    return sections
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
internal fun HubTopBar(sections: HubSections, menuTitle: String, onLeave: (() -> Unit)? = null) {
    val title = sections.title ?: menuTitle
    val localized = tr(title)
    TopAppBar(
        modifier = Modifier.semantics { paneTitle = localized },
        title = {
            Text(title, Modifier.asHeading(), fontWeight = FontWeight.Bold, style = when {
                !sections.atMenu -> MaterialTheme.typography.titleLarge
                onLeave != null -> MaterialTheme.typography.headlineSmall
                else -> MaterialTheme.typography.headlineMedium
            })
        },
        navigationIcon = {
            if (sections.atMenu && onLeave == null) {
                Box(Modifier.padding(start = 16.dp, end = 8.dp)) { BrandMark() }
            } else {
                IconButton({ if (sections.atMenu) onLeave?.invoke() else sections.close() }) {
                    Icon(Icons.AutoMirrored.Filled.ArrowBack, "Back")
                }
            }
        },
        colors = securityBarColors(),
    )
}

/** Keep the menu's position alive. Each group starts with its first item and has its own scroll. */
@Composable
internal fun HubList(
    sections: HubSections,
    modifier: Modifier,
    contentPadding: PaddingValues,
    verticalArrangement: Arrangement.Vertical,
    content: LazyListScope.() -> Unit,
) {
    val menu = rememberLazyListState()
    key(sections.title) {
        val scroll = if (sections.atMenu) menu else rememberLazyListState()
        LazyColumn(modifier, state = scroll, contentPadding = contentPadding,
            verticalArrangement = verticalArrangement, content = content)
    }
}

internal fun LazyListScope.hubGroup(
    sections: HubSections,
    title: String,
    summary: String,
    content: LazyListScope.() -> Unit,
) {
    if (sections.title == title) content()
    if (!sections.atMenu) return
    item(key = "group-$title") {
        val c = MaterialTheme.colorScheme
        Surface(
            onClick = { sections.open(title) },
            modifier = Modifier.fillMaxWidth(),
            shape = MaterialTheme.shapes.medium,
            color = c.surface,
            border = BorderStroke(1.dp, c.outlineVariant),
        ) {
            Row(Modifier.padding(16.dp), verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(3.dp)) {
                    Text(title, Modifier.asHeading(), style = MaterialTheme.typography.titleMedium)
                    Text(summary, style = MaterialTheme.typography.bodySmall, color = c.onSurfaceVariant)
                }
                Icon(Icons.Filled.ChevronRight, null)
            }
        }
    }
}
