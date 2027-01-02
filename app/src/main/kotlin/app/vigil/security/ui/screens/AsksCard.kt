package app.vigil.security.ui.screens

import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Switch
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import app.vigil.security.agent.Asks
import app.vigil.security.i18n.Text
import app.vigil.security.ui.SectionCard
import app.vigil.security.ui.toggleRow

/** The owner's own rules for what Vigil does without asking. */
@Composable
internal fun AsksCard() {
    val ctx = LocalContext.current.applicationContext
    var a by remember { mutableStateOf(Asks.load(ctx)) }
    fun set(n: Asks) { a = n; Asks.save(ctx, n) }
    @Composable fun row(title: String, about: String, on: Boolean, change: (Boolean) -> Unit) =
        Row(Modifier.fillMaxWidth().toggleRow(on) { change(it) }, verticalAlignment = Alignment.CenterVertically) {
            Column(Modifier.weight(1f)) { Text(title); Text(about, style = MaterialTheme.typography.bodySmall) }
            Switch(checked = on, onCheckedChange = null)
        }
    SectionCard("What ShieldLark asks me first") {
        Text("Turn one off and ShieldLark does it as soon as you say so.", style = MaterialTheme.typography.bodySmall)
        row("Sending and posting", "Texts, emails, chats and posts.", a.send) { set(a.copy(send = it)) }
        row("Calls", "Calling someone you named.", a.call) { set(a.copy(call = it)) }
        row("Deleting, archiving, unsubscribing", "When you ask for many at once, ShieldLark still asks the first time.", a.delete) { set(a.copy(delete = it)) }
        row("Everyday buttons and typing", "Save, apply, next, update and text ShieldLark writes for you.", a.everyday) { set(a.copy(everyday = it)) }
        Text("ShieldLark always asks before paying or buying, giving permissions, installing, signing in, and what cannot be undone. A scam message or web page could otherwise trick it into those.",
            style = MaterialTheme.typography.bodySmall)
    }
}
