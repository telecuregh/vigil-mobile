package app.vigil.security.agent

import androidx.compose.foundation.layout.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import app.vigil.security.i18n.Text
import app.vigil.security.i18n.raw
import app.vigil.security.ui.toggleRow
import java.time.ZoneId

/** Everything learned, each with Remove, and the off switch. A routine is added only by the owner's tap. */
@Composable
fun LearningSection() {
    val ctx = LocalContext.current.applicationContext
    val changes by LearningStore.changes.collectAsStateWithLifecycle()
    val tasks by TaskStore.changes.collectAsStateWithLifecycle()
    val on = remember(changes) { LearningStore.enabled(ctx) }
    val learned = remember(changes) { LearningStore.all(ctx) }
    val saved = remember(tasks) { TaskStore.all(ctx) }
    Row(Modifier.fillMaxWidth().toggleRow(on) { LearningStore.setEnabled(ctx, it) }, verticalAlignment = Alignment.CenterVertically) {
        Column(Modifier.weight(1f)) {
            Text("Learn from how I use it", fontWeight = FontWeight.SemiBold)
            Text("ShieldLark notes switches that worked and what you said was wrong or stopped, only on this phone. It suggests; it never does anything by itself. Say “that was wrong” right after a mistake.",
                style = MaterialTheme.typography.bodySmall)
        }
        Switch(checked = on, onCheckedChange = null)
    }
    if (learned.habits.isEmpty() && learned.mistakes.isEmpty()) Text("Nothing learned yet.", style = MaterialTheme.typography.bodySmall)
    learned.habits.forEach { habit ->
        val suggestion = Learning.suggestion(habit, ZoneId.systemDefault())
        Column {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Column(Modifier.weight(1f)) {
                    Text(if (suggestion != null) "A habit" else "Seen, not yet a habit", style = MaterialTheme.typography.labelSmall)
                    Text(raw(habit.plan + suggestion?.minute?.let { " · %d:%02d".format(it / 60, it % 60) }.orEmpty()), style = MaterialTheme.typography.bodySmall)
                }
                TextButton({ LearningStore.delete(ctx, habit) }) { Text("Remove") }
            }
            if (on && suggestion != null && saved.none { it.text == habit.plan })
                TextButton({ TaskStore.add(ctx, habit.plan.take(40), habit.plan, suggestion.minute?.let { When.Daily(it) }) }) {
                    Text(if (suggestion.minute != null) "Add as a daily routine" else "Add as a routine")
                }
        }
    }
    learned.mistakes.asReversed().forEach { mistake ->
        Row(verticalAlignment = Alignment.CenterVertically) {
            Column(Modifier.weight(1f)) {
                Text("Asks first: you said this was wrong or stopped it", style = MaterialTheme.typography.labelSmall)
                Text(raw(mistake.said.ifEmpty { mistake.plan }), style = MaterialTheme.typography.bodySmall)
            }
            TextButton({ LearningStore.delete(ctx, mistake) }) { Text("Remove") }
        }
    }
    if (learned.habits.isNotEmpty() || learned.mistakes.isNotEmpty())
        TextButton({ LearningStore.clear(ctx) }) { Text("Forget all of this") }
}
