package app.vigil.security.i18n

import app.vigil.security.ui.theme.readable
import androidx.compose.foundation.background
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Check
import androidx.compose.material.icons.outlined.Language
import androidx.compose.material3.FilterChip
import androidx.compose.material3.MaterialTheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp

/** Settings, Appearance: which language Vigil speaks. */
@Composable
fun LanguageRow() {
    Column(Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 14.dp)) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Box(Modifier.size(40.dp).clip(RoundedCornerShape(10.dp)).background(Color(0xFF26A69A).readable().copy(alpha = 0.12f)), contentAlignment = Alignment.Center) {
                Icon(Icons.Outlined.Language, null, Modifier.size(20.dp), Color(0xFF26A69A).readable())
            }
            Spacer(Modifier.width(14.dp))
            Column(Modifier.weight(1f)) {
                Text("Language", style = MaterialTheme.typography.bodyLarge, fontWeight = FontWeight.Medium)
                Text("Warnings, screens and the assistant. Texts that are not translated yet appear in English.",
                    style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
        }
        Spacer(Modifier.height(10.dp))
        LanguageChips(Modifier.padding(start = 54.dp))
    }
}

/** The choices alone, for the first setup screen too. Each language is named in itself, so anyone can find their own. */
@Composable
fun LanguageChips(modifier: Modifier = Modifier) {
    val ctx = LocalContext.current
    val version = I18n.version.intValue
    var picked by remember(version) { mutableStateOf(I18n.choice(ctx)) }
    val options = remember(version) { listOf("" to "Same as this phone") + I18n.languages().map { it.code to raw(it.name) } }
    Row(modifier.fillMaxWidth().horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
        options.forEach { (code, name) ->
            FilterChip(selected = picked == code, onClick = { picked = code; I18n.choose(ctx, code) }, label = { Text(name) },
                leadingIcon = if (picked == code) { { Icon(Icons.Filled.Check, null, Modifier.size(16.dp)) } } else null)
        }
    }
}
