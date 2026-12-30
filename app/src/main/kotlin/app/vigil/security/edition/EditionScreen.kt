package app.vigil.security.edition

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.MaterialTheme
import app.vigil.security.i18n.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import app.vigil.security.ui.Bullet
import app.vigil.security.ui.SectionCard

/** Google Play edition only: what it does not do, in plain words. Old links to left-out screens land here. */
@Composable
fun EditionScreen() {
    Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
        Text(EditionRules.TITLE, style = MaterialTheme.typography.headlineSmall, fontWeight = FontWeight.Bold)
        Text(EditionRules.INTRO, style = MaterialTheme.typography.bodyMedium)
        SectionCard("Not in this edition") { EditionRules.NOT_INCLUDED.forEach { Bullet(it) } }
        SectionCard("What you can do instead") { EditionRules.INCLUDED.forEach { Bullet(it) } }
        SectionCard("If your family uses another edition") { Text(EditionRules.MIXED_FAMILY, style = MaterialTheme.typography.bodyMedium) }
    }
}
