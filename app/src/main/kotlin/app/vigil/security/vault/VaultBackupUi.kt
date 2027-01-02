package app.vigil.security.vault

import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import app.vigil.security.i18n.Text
import app.vigil.security.ui.announced
import app.vigil.security.vault.VaultBackupJob.Step

/**
 * The pickers and dialogs of [VaultBackupJob]. Belongs at the top of a screen that Android brings back after the phone was turned
 * (the vault, More), in every state of it: a picker's answer only reaches a launcher that is there.
 */
@Composable
internal fun VaultBackupHost() {
    val ctx = LocalContext.current; val job = VaultBackupJob
    val create = rememberLauncherForActivityResult(ActivityResultContracts.CreateDocument("application/octet-stream")) { job.picked(ctx, it) }
    val open = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { job.open(it) }
    LaunchedEffect(Unit) { job.look(ctx) }
    LaunchedEffect(job.step) { val s = job.step; if (s is Step.Pick && job.pickNow()) try { create.launch(s.name) } catch (_: Exception) { job.noPicker(ctx) } }
    LaunchedEffect(job.wantImport) { if (job.wantImport) { job.wantImport = false; try { open.launch(arrayOf("*/*")) } catch (_: Exception) { android.widget.Toast.makeText(ctx, app.vigil.security.i18n.tr("No file picker available"), android.widget.Toast.LENGTH_SHORT).show() } } }

    when (val s = job.step) {
        is Step.Ask -> if (s.files < 0) AlertDialog(onDismissRequest = { job.cancel(ctx) }, title = { Text("The vault is locked") },
            text = { Text("Your vault may hold attached files, such as scanned documents. A backup made while the vault is locked cannot include them. Unlock the vault first to include them.") },
            confirmButton = { TextButton({ job.cancel(ctx) }) { Text("Cancel") } }, dismissButton = { TextButton({ job.make(ctx, false) }) { Text("Without files") } })
        else AlertDialog(onDismissRequest = { job.cancel(ctx) }, title = { Text("Include attached files?") },
            text = { Text("Your vault holds attached files, such as scanned documents: ${s.files}, about ${maxOf(1, s.bytes / 1_000_000)} MB. Without them, the backup cannot bring them back. A backup with files needs ShieldLark 2.40 or newer to restore.") },
            confirmButton = { TextButton({ job.make(ctx, true) }) { Text("With files") } },
            dismissButton = { Row { TextButton({ job.cancel(ctx) }) { Text("Cancel") }; TextButton({ job.make(ctx, false) }) { Text("Without files") } } })
        is Step.Working -> AlertDialog(onDismissRequest = {}, title = { Text(s.text) }, text = { LinearProgressIndicator(Modifier.fillMaxWidth()) }, confirmButton = {})
        is Step.Told -> AlertDialog(onDismissRequest = { if (!s.again) job.cancel(ctx) }, title = { Text("Vault backup") }, text = { Text(s.text, Modifier.verticalScroll(rememberScrollState())) },
            confirmButton = { if (s.again) TextButton({ job.again(ctx) }) { Text("Choose another place") } else TextButton({ job.cancel(ctx) }) { Text("OK") } },
            dismissButton = { if (s.again) TextButton({ job.cancel(ctx) }) { Text("Close") } })
        else -> Unit
    }

    if (job.source != null) {
        val result = job.result
        when {
            job.offer > 0 && result != null -> AlertDialog(onDismissRequest = {}, title = { Text("Put files back?") }, text = {
                Column(Modifier.verticalScroll(rememberScrollState())) {
                    Text(result); Spacer(Modifier.height(12.dp))
                    Text("This backup also has files that your items no longer have: ${job.offer}. You may have removed them on purpose, or they were missing from an earlier restore.")
                    if (job.busy) LinearProgressIndicator(Modifier.fillMaxWidth().padding(top = 12.dp))
                } },
                confirmButton = { TextButton({ job.putBack(ctx) }, enabled = !job.busy) { Text("Put them back") } }, dismissButton = { TextButton({ job.closeImport() }, enabled = !job.busy) { Text("Leave them out") } })
            result != null -> AlertDialog(onDismissRequest = { job.closeImport() }, title = { Text("Vault backup") }, text = { Text(result, Modifier.verticalScroll(rememberScrollState())) }, confirmButton = { TextButton({ job.closeImport() }) { Text("OK") } })
            else -> PasswordQuestion()
        }
    }
}

/** Asks for the backup's own master password, then restores (no vault yet) or merges (unlocked vault). */
@Composable
private fun PasswordQuestion() {
    val ctx = LocalContext.current; val job = VaultBackupJob
    var pw by remember { mutableStateOf("") }
    AlertDialog(onDismissRequest = { job.closeImport() }, title = { Text(if (job.restoring) "Restore backup" else "Import backup") },
        text = {
            Column(Modifier.verticalScroll(rememberScrollState())) {
                Text(if (job.restoring) "Enter the master password the backup was created with. It becomes this device's vault password."
                    else "Enter the master password the backup was created with. Items not already in your vault are added.", style = MaterialTheme.typography.bodySmall)
                Spacer(Modifier.height(8.dp))
                OutlinedTextField(value = pw, onValueChange = { pw = it; job.error = null }, label = { Text("Backup master password") },
                    visualTransformation = PasswordVisualTransformation(), singleLine = true, isError = job.error != null,
                    supportingText = job.error?.let { { Text(it, Modifier.announced()) } }, modifier = Modifier.fillMaxWidth())
                if (job.busy) { Spacer(Modifier.height(8.dp)); LinearProgressIndicator(Modifier.fillMaxWidth()) }
            }
        },
        confirmButton = { TextButton(enabled = pw.isNotEmpty() && !job.busy, onClick = { job.import(ctx, pw.toCharArray()) }) { Text(if (job.restoring) "Restore" else "Import") } },
        dismissButton = { TextButton(enabled = !job.busy, onClick = { job.closeImport() }) { Text("Cancel") } })
}
