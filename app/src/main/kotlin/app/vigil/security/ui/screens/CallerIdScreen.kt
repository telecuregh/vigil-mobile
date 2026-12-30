@file:OptIn(androidx.compose.foundation.layout.ExperimentalLayoutApi::class)

package app.vigil.security.ui.screens

import app.vigil.security.i18n.raw
import android.Manifest
import android.content.pm.PackageManager
import android.provider.CallLog
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import app.vigil.security.i18n.Text
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.core.content.ContextCompat
import app.vigil.security.callerid.CallerId
import app.vigil.security.callerid.CallerInfo
import app.vigil.security.core.Prefs
import app.vigil.security.screening.NumberIntel
import app.vigil.security.ui.SectionCard
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.text.DateFormat
import java.util.Date
import app.vigil.security.ui.theme.readable
import app.vigil.security.ui.toggleRow
import app.vigil.security.ui.asHeading
import app.vigil.security.ui.announced

private data class RecentCall(val number: String, val ts: Long, val type: Int)

@Composable
private fun InfoCard(info: CallerInfo, onResult: (String) -> Unit, report: (String, String?) -> Unit) {
    val tint = when { info.verified -> Color(0xFF2E7D32).readable(); info.isSpam -> Color(0xFFC62828).readable(); info.isSuspicious -> Color(0xFFEF6C00).readable(); else -> MaterialTheme.colorScheme.onSurfaceVariant }
    var name by remember(info.number) { mutableStateOf("") }
    var blocked by remember(info.number) { mutableStateOf(NumberIntel.normalize(info.number) in NumberIntel.blocklist()) }
    SectionCard(info.number) {
        Text(info.headline(), style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.Bold, color = tint)
        val d = info.detail(); if (d.isNotBlank()) Text(d, style = MaterialTheme.typography.bodyMedium)
        if (info.name == null && !info.isSpam && !info.isSuspicious && !info.verified) Text("No caller name or confirmed reputation is available.", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        CallerId.registeredArea(info.number)?.let { area ->
            Text("📍 Number registered in $area (not the caller's location)", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
        FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
            // a11y-ok: white on this red is 5.6:1
            Button(onClick = { report("spam", null) }, colors = ButtonDefaults.buttonColors(containerColor = Color(0xFFC62828), contentColor = Color.White)) { Text("Spam") }
            OutlinedButton(onClick = { report("safe", null) }) { Text("Not spam") }
            OutlinedButton(onClick = { if (blocked) NumberIntel.unblock(info.number) else NumberIntel.block(info.number); blocked = !blocked }) { Text(if (blocked) "Unblock" else "Block") }
        }
        OutlinedTextField(name, { name = it.take(60) }, label = { Text("Name this number (people who know it)") }, singleLine = true, modifier = Modifier.fillMaxWidth())
        TextButton(enabled = name.trim().length >= 2, onClick = { report("safe", name.trim()); name = "" }) { Text("Save name for everyone") }
    }
}

/** Truecaller-style caller ID: look up any number, see recent callers identified, report spam, name numbers, block. */
@Composable
fun CallerIdScreen() {
    val ctx = LocalContext.current
    val scope = rememberCoroutineScope()
    var online by remember { mutableStateOf(Prefs.callerIdOnline) }
    var query by remember { mutableStateOf("") }
    var result by remember { mutableStateOf<CallerInfo?>(null) }
    var msg by remember { mutableStateOf<String?>(null) }
    var busy by remember { mutableStateOf(false) }
    var recents by remember { mutableStateOf<List<Pair<RecentCall, CallerInfo?>>>(emptyList()) }
    var hasLog by remember { mutableStateOf(ContextCompat.checkSelfPermission(ctx, Manifest.permission.READ_CALL_LOG) == PackageManager.PERMISSION_GRANTED) }
    val logPerm = rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) { hasLog = it }

    fun doLookup(n: String) { scope.launch { busy = true; msg = null; CallerId.lookup(ctx, n).onSuccess { result = it }.onFailure { msg = it.message }; busy = false } }
    fun doReport(n: String, verdict: String, name: String?) { scope.launch { busy = true; CallerId.report(ctx, n, verdict, name).onSuccess { result = it; msg = "Thanks — this helps everyone using Vigil." }.onFailure { msg = it.message }; busy = false } }

    LaunchedEffect(hasLog, online) {
        if (!hasLog) return@LaunchedEffect
        val calls = withContext(Dispatchers.IO) {
            runCatching {
                ctx.contentResolver.query(CallLog.Calls.CONTENT_URI, arrayOf(CallLog.Calls.NUMBER, CallLog.Calls.DATE, CallLog.Calls.TYPE), null, null, "${CallLog.Calls.DATE} DESC")?.use { c ->
                    buildList { while (c.moveToNext() && size < 40) { val n = c.getString(0).orEmpty(); if (n.isNotBlank() && c.getInt(2) != CallLog.Calls.OUTGOING_TYPE) add(RecentCall(n, c.getLong(1), c.getInt(2))) } }
                }.orEmpty()
            }.getOrDefault(emptyList())
        }.distinctBy { CallerId.norm(it.number).ifBlank { it.number } }.take(15)
        recents = withContext(Dispatchers.IO) { calls.map { it to CallerId.localContact(ctx, it.number) } }
    }

    Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
        Text("Caller ID", modifier = Modifier.asHeading(), style = MaterialTheme.typography.headlineSmall, fontWeight = FontWeight.Bold)
        SectionCard("Who's calling?") {
            Text("Look up any number. Vigil answers from the phone network caller-ID name, FCC robocall complaints, reports by Vigil users and verified businesses. Saved contacts are resolved locally. An explicit lookup of an unknown number sends that number to Vigil and may use an external carrier provider.", style = MaterialTheme.typography.bodySmall)
            OutlinedTextField(query, { query = it.take(24) }, label = { Text("Phone number") }, singleLine = true, modifier = Modifier.fillMaxWidth())
            Button(enabled = !busy && CallerId.norm(query).length >= 7, onClick = { doLookup(query) }) { Text(if (busy) "Looking up…" else "Look up") }
            msg?.let { Text(it, modifier = Modifier.announced(), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.primary) }
        }
        result?.let { r -> InfoCard(r, { }, { v, n -> doReport(r.number, v, n) }) }

        SectionCard("Identify callers automatically") {
            Row(modifier = Modifier.toggleRow(online) { online = it; Prefs.callerIdOnline = it }, verticalAlignment = Alignment.CenterVertically) {
                Column(Modifier.weight(1f)) {
                    Text("Look up unknown callers", fontWeight = FontWeight.SemiBold)
                    Text("Optional: sends unknown incoming numbers to Vigil and potentially its carrier provider to identify callers. Off by default. Requires the Call Screening role.", style = MaterialTheme.typography.bodySmall)
                }
                Switch(checked = online, onCheckedChange = null)
            }
        }

        SectionCard("Names from your contacts") {
            var hasContacts by remember { mutableStateOf(androidx.core.content.ContextCompat.checkSelfPermission(ctx, android.Manifest.permission.READ_CONTACTS) == android.content.pm.PackageManager.PERMISSION_GRANTED) }
            val cPerm = rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) { hasContacts = it }
            Text("Callers you've saved show with your name for them. Your contacts are only read on this phone and are never uploaded.", style = MaterialTheme.typography.bodySmall)
            if (hasContacts) Text("✓ On", color = androidx.compose.ui.graphics.Color(0xFF2E7D32).readable())
            else Button({ cPerm.launch(android.Manifest.permission.READ_CONTACTS) }) { Text("Allow contacts") }
        }
        SectionCard("Caller ID popup") {
            var canPop by remember { mutableStateOf(app.vigil.security.callerid.CallerIdOverlay.canShow(ctx)) }
            val owner = androidx.compose.ui.platform.LocalLifecycleOwner.current
            DisposableEffect(owner) {
                val o = androidx.lifecycle.LifecycleEventObserver { _, e -> if (e == androidx.lifecycle.Lifecycle.Event.ON_RESUME) canPop = app.vigil.security.callerid.CallerIdOverlay.canShow(ctx) }
                owner.lifecycle.addObserver(o); onDispose { owner.lifecycle.removeObserver(o) }
            }
            if (canPop) Text("On: a caller card appears over the ringing screen for numbers not in your contacts.", style = MaterialTheme.typography.bodySmall)
            else {
                Text("Show who's calling on top of the incoming-call screen, like Truecaller. Tap Allow, then switch on \"Allow display over other apps\" for Vigil.", style = MaterialTheme.typography.bodySmall)
                Button(onClick = {
                    runCatching { ctx.startActivity(android.content.Intent(android.provider.Settings.ACTION_MANAGE_OVERLAY_PERMISSION, android.net.Uri.parse("package:" + ctx.packageName)).addFlags(android.content.Intent.FLAG_ACTIVITY_NEW_TASK)) }
                }) { Text("Allow") }
            }
        }

        SectionCard("Recent callers") {
            if (!hasLog) {
                Text("Allow call-log access to identify your recent callers. The log stays on your phone.", style = MaterialTheme.typography.bodySmall)
                Button(onClick = { logPerm.launch(Manifest.permission.READ_CALL_LOG) }) { Text("Allow") }
            } else if (recents.isEmpty()) Text("No recent calls found.", style = MaterialTheme.typography.bodySmall)
            else recents.forEach { (c, info) ->
                Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                    Column(Modifier.weight(1f)) {
                        Text(raw(info?.name ?: c.number), fontWeight = FontWeight.Medium, color = if (info?.isSpam == true) Color(0xFFC62828).readable() else MaterialTheme.colorScheme.onSurface)
                        Text((if (info != null) info.headline() + " · " else "") + DateFormat.getDateTimeInstance(DateFormat.SHORT, DateFormat.SHORT).format(Date(c.ts)), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    }
                    TextButton(onClick = { query = c.number; doLookup(c.number) }) { Text("Open") }
                }
            }
        }
    }
}
