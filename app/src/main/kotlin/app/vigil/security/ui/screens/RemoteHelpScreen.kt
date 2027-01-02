@file:OptIn(androidx.compose.foundation.layout.ExperimentalLayoutApi::class)

package app.vigil.security.ui.screens

import app.vigil.security.i18n.tr
import app.vigil.security.i18n.raw
import android.app.Activity
import android.content.Context
import android.content.Intent
import android.graphics.BitmapFactory
import android.media.projection.MediaProjectionManager
import android.provider.Settings
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.Image
import androidx.compose.foundation.gestures.detectDragGestures
import androidx.compose.foundation.gestures.detectTapGestures
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import app.vigil.security.i18n.Text
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.layout.onSizeChanged
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.IntSize
import androidx.compose.ui.semantics.*
import androidx.compose.ui.unit.dp
import app.vigil.security.BuildConfig
import app.vigil.security.edition.Edition
import app.vigil.security.remote.*
import app.vigil.security.ui.Bullet
import app.vigil.security.ui.SectionCard
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import app.vigil.security.ui.toggleRow
import app.vigil.security.ui.choiceRow
import app.vigil.security.ui.asHeading
import app.vigil.security.ui.announced

/**
 * Remote help. TOP: let my family help me (the person being helped controls everything, and chooses for every session
 * whether the helper may only look or may also tap and type). BOTTOM: help a family member (ask, then view or control
 * only as far as they allowed on their phone).
 */
@Composable
fun RemoteHelpScreen() {
    val ctx = LocalContext.current; val scope = rememberCoroutineScope()
    var consent by remember { mutableStateOf(false) }
    var pending by remember { mutableStateOf<PendingHelp?>(null) }
    var members by remember { mutableStateOf<List<HelpableMember>>(emptyList()) }
    var msg by remember { mutableStateOf<String?>(null) }
    var sharing by remember { mutableStateOf(RemoteCaptureService.active) }
    var viewing by remember { mutableStateOf<Pair<Long, Boolean>?>(null) }   // session id, control
    var waitingFor by remember { mutableStateOf<Long?>(null) }
    var pauses by remember { mutableStateOf<List<FamilyPause>>(emptyList()) }
    var controlOn by remember { mutableStateOf(Edition.FULL && RemoteControlService.isOn()) }
    var mode by remember { mutableStateOf(app.vigil.security.remote.RemoteInput.mode()) }
    var canPoint by remember { mutableStateOf(app.vigil.security.remote.RemoteInput.Guide.canShow(ctx)) }

    fun reload() { scope.launch {
        RemoteHelp.getConsent().onSuccess { consent = it }
        RemoteHelp.pending().onSuccess { pending = it }
        RemoteHelp.helpable().onSuccess { members = it }
        if (Edition.FULL) RemoteHelp.pauses().onSuccess { pauses = it }
        sharing = RemoteCaptureService.active; controlOn = Edition.FULL && RemoteControlService.isOn()
        mode = app.vigil.security.remote.RemoteInput.mode(); canPoint = app.vigil.security.remote.RemoteInput.Guide.canShow(ctx)
    } }
    LaunchedEffect(Unit) { while (true) { reload(); delay(5000) } }

    // Android's own "start screen sharing" dialog — the person must approve it every session.
    val pendingId = remember { mutableLongStateOf(0L) }
    // What the person chose on the prompt below (false = view only) and who asked. The choice goes to the sharing service,
    // which enforces it on this phone.
    val allowedControl = remember { mutableStateOf(false) }
    val helperName = remember { mutableStateOf("") }
    val projectionLauncher = rememberLauncherForActivityResult(ActivityResultContracts.StartActivityForResult()) { r ->
        val id = pendingId.longValue
        if (r.resultCode == Activity.RESULT_OK && r.data != null && id != 0L) {
            RemoteCaptureService.start(ctx, id, r.resultCode, r.data!!, allowedControl.value, helperName.value); sharing = true; pending = null
            msg = if (allowedControl.value && !Edition.FULL) "Sharing started. They can see your screen and point at things on it. You do the tapping. Tap Stop in the notification any time."
                else if (allowedControl.value) "Sharing started. They can see your screen and tap and type for you. Tap Stop in the notification any time."
                else "Sharing started, view only. They can see your screen but can't touch anything. Tap Stop in the notification any time."
        } else { scope.launch { RemoteHelp.stop(id) }; pending = null; msg = "Cancelled. Nothing was shared." }   // the session was already accepted, so it is ended, not answered again
    }
    /** The person's answer on the prompt: tell the server, then ask Android for screen sharing. */
    fun allow(p: PendingHelp, control: Boolean) { scope.launch {
        RemoteHelp.respond(p.id, true, control).onSuccess { granted ->
            pendingId.longValue = p.id; allowedControl.value = control && granted; helperName.value = p.helperName
            val mpm = ctx.getSystemService(Context.MEDIA_PROJECTION_SERVICE) as MediaProjectionManager
            projectionLauncher.launch(mpm.createScreenCaptureIntent())
        }.onFailure { msg = it.message; reload() }
    } }

    viewing?.let { (id, control) -> HelperViewer(id, control) { viewing = null; reload() }; return }

    Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
        Text("Remote help", modifier = Modifier.asHeading(), style = MaterialTheme.typography.headlineSmall, fontWeight = FontWeight.Bold)
        msg?.let { Text(it, modifier = Modifier.announced(), color = MaterialTheme.colorScheme.primary, style = MaterialTheme.typography.bodySmall) }

        pending?.let { p ->
            SectionCard("${p.helperName} wants to help you") {
                Text(if (p.control) (if (Edition.FULL) "They asked to see your screen and to tap and type for you. You choose how much to allow." else "They asked to see your screen and to point at things on it. You choose how much to allow.") else "They asked to see your screen.", style = MaterialTheme.typography.bodyMedium)
                Text("Only allow this if you asked for help or you trust them. You can stop at any time and it ends by itself after 15 minutes.", style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                Bullet("View only: they see what is on your screen. They can't tap, type or change anything.")
                if (!Edition.FULL) { if (p.control) Bullet(if (canPoint) "View and point: their taps show on your screen as a red circle and their typing as a message, and you tap yourself." else "View and point: to see where they want you to tap, allow \"Display over other apps\" below first.") }
                else
                if (p.control) Bullet(when (mode) {
                    app.vigil.security.remote.RemoteInput.Mode.GUIDE -> if (canPoint) "View and control: their taps show on your screen as a red circle and their typing as a message, and you tap yourself." else "View and control: to see where they want you to tap, allow \"Display over other apps\" below first."
                    else -> "View and control: they also tap and type for you (${mode.label}). Passwords stay yours to type."
                })
                Text("Next, Android asks you to confirm screen sharing.", style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                // Two separate choices, so control is never given by a single "Allow".
                FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                    Button({ allow(p, control = false) }) { Text("View only") }
                    if (p.control) OutlinedButton({ allow(p, control = true) }) { Text(if (Edition.FULL) "View and control" else "View and point") }
                }
                TextButton({ scope.launch { RemoteHelp.respond(p.id, false); pending = null; msg = "Declined. Nothing was shared." } }) { Text("Not now") }
            }
        }

        if (Edition.FULL) pauses.forEach { f ->
            SectionCard("Unattended access is paused for ${f.familyName}") {
                Text("ShieldLark paused it because ${f.by} connected to several phones in a short time. Until it is resumed, nobody can connect to a phone in this family without the person at that phone allowing it.", style = MaterialTheme.typography.bodyMedium)
                if (f.reason.isNotBlank()) Text(f.reason, style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                if (f.canResume) Button({ scope.launch { RemoteHelp.resume(f.familyId).onSuccess { msg = "Resumed."; reload() }.onFailure { msg = it.message } } }) { Text("It was us: resume") }
                else Text("A family admin other than ${f.by} can resume it from this screen. It also resumes by itself after 24 hours.", style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
        }

        val unattendedOn = if (Edition.FULL) app.vigil.security.remote.UnattendedStream.active.collectAsState().value else false
        if (Edition.FULL && unattendedOn) SectionCard("Another of your phones is connected") {
            Text("A phone you approved is connected to this one through unattended access. The notification shows which phone and has a Stop button too.", style = MaterialTheme.typography.bodyMedium)
            Button({ app.vigil.security.remote.UnattendedStream.stop(ctx); msg = "Disconnected." }, colors = ButtonDefaults.buttonColors(containerColor = MaterialTheme.colorScheme.error)) { Text("Disconnect now") }
        }
        if (sharing) SectionCard("Your screen is being shared") {
            Text("A family member can see your screen right now.", style = MaterialTheme.typography.bodyMedium)
            Button({ RemoteCaptureService.stop(ctx); sharing = false; msg = "Stopped." }, colors = ButtonDefaults.buttonColors(containerColor = MaterialTheme.colorScheme.error)) { Text("Stop sharing") }
        }

        SectionCard("Let my family help me") {
            Text("If you're stuck, a family member in your ShieldLark family can ask to look at your screen and help. Nothing happens unless you tap Allow on a prompt that names who is asking, and then approve Android's screen-sharing box. A notification with a Stop button stays up the whole time, and it ends by itself after 15 minutes.", style = MaterialTheme.typography.bodyMedium)
            Row(modifier = Modifier.toggleRow(consent) { want -> scope.launch { RemoteHelp.setConsent(want).onSuccess { consent = want; msg = if (want) "On. They can ask; you still approve every time." else "Off. No one can ask." }.onFailure { msg = it.message } } }, verticalAlignment = Alignment.CenterVertically) {
                Text("Allow my family to ask", Modifier.weight(1f), fontWeight = FontWeight.SemiBold)
                Switch(checked = consent, onCheckedChange = null)
            }
            HorizontalDivider()
            Text("How a helper can help: ${mode.label}", fontWeight = FontWeight.SemiBold)
            Text(if (Edition.FULL) "Pick any one. Without either control option, they point and you tap." else "They point and you tap. Nobody can tap or type on this phone for you.", style = MaterialTheme.typography.bodySmall)
            // 1. Guided pointer: no special access, every phone
            if (!canPoint) OutlinedButton({
                runCatching { ctx.startActivity(Intent(Settings.ACTION_MANAGE_OVERLAY_PERMISSION, android.net.Uri.parse("package:" + ctx.packageName)).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)) }
            }) { Text("Allow \"Display over other apps\" (to see where to tap)") }
            else Text("✓ Guided help ready: you'll see where they point.", style = MaterialTheme.typography.bodySmall)
            // 2. Shizuku: full control without Accessibility, no root
            val shz = app.vigil.security.remote.RemoteInput
            if (Edition.FULL) when {
                shz.shizukuGranted() -> Text("✓ Full control ready through Shizuku.", style = MaterialTheme.typography.bodySmall)
                shz.shizukuRunning() -> OutlinedButton({ shz.requestShizuku() }) { Text("Allow ShieldLark in Shizuku (full control)") }
                shz.shizukuInstalled(ctx) -> Text("Shizuku is installed but not running. Open Shizuku and tap Start to enable full control.", style = MaterialTheme.typography.bodySmall)
                else -> OutlinedButton({
                    runCatching { ctx.startActivity(Intent(Intent.ACTION_VIEW, android.net.Uri.parse("https://play.google.com/store/apps/details?id=moe.shizuku.privileged.api")).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)) }
                }) { Text("Full control without Accessibility: get Shizuku (free)") }
            }
            // 3. Accessibility: sideloaded build only
            if (!BuildConfig.PLAY_BUILD) {
                if (controlOn) Text("✓ Full control ready through Accessibility.", style = MaterialTheme.typography.bodySmall)
                else OutlinedButton({ app.vigil.security.core.A11y.open(ctx, app.vigil.security.remote.RemoteControlService::class.java) }) { Text("Or: turn on ShieldLark Remote Help in Accessibility") }
            }
            Text("Every option only works during a session you approve, and ends when you tap Stop.", style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }

        if (!BuildConfig.PLAY_BUILD) SectionCard("Reach this phone from my other phone") {
            var list by remember { mutableStateOf<List<app.vigil.security.remote.UnattendedDevice>>(emptyList()) }
            // The helpers approved on THIS phone. A connection is only let in when the phone itself has the approval.
            var local by remember { mutableStateOf(app.vigil.security.remote.UnattendedStream.approvals(ctx)) }
            fun refresh() { scope.launch { RemoteHelp.unattendedList().onSuccess { list = it }; local = app.vigil.security.remote.UnattendedStream.approvals(ctx) } }
            LaunchedEffect(Unit) { refresh() }
            fun save(d: app.vigil.security.remote.UnattendedDevice, on: Boolean, control: Boolean, done: String) { scope.launch {
                RemoteHelp.setUnattended(ctx, d.deviceId, d.name, on, control).onSuccess { consent = consent || on; msg = done }.onFailure { msg = it.message }
                refresh()
            } }
            val day = remember { java.text.DateFormat.getDateInstance(java.text.DateFormat.MEDIUM, java.util.Locale.US) }
            // Giving a phone unattended access, or raising it to control, is confirmed on a screen that says exactly what
            // it allows. (device, control) while that question is open.
            var asking by remember { mutableStateOf<Pair<app.vigil.security.remote.UnattendedDevice, Boolean>?>(null) }
            asking?.let { (d, control) ->
                AlertDialog(
                    onDismissRequest = { asking = null },
                    title = { Text(if (control) "Let ${d.name} control this phone without asking?" else "Let ${d.name} look at this phone without asking?") },
                    text = {
                        Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                            Bullet("${d.name} will be able to see this phone's screen at any time, with nobody here to approve it.")
                            Bullet(if (control) "It will also be able to tap and type on this phone, including on the lock screen. It can never type or tap in a password field." else "It can't tap, type or change anything.")
                            Bullet("A notice with a Stop button stays on this phone the whole time it is connected.")
                            Bullet("This ends by itself after 30 days unless you confirm it again here. You can switch it off at any time.")
                            Text("Only allow this for a phone that is yours.", fontWeight = FontWeight.SemiBold)
                        }
                    },
                    confirmButton = { TextButton({ asking = null; save(d, true, control, if (control) "${d.name} can now see and control this phone without asking, for 30 days." else "${d.name} can now look at this phone without asking, for 30 days.") }) { Text("Allow for 30 days") } },
                    dismissButton = { TextButton({ asking = null }) { Text("Cancel") } },
                )
            }
            Text("For your own phones: let a phone you choose open this one without anyone here to approve it, for example reaching your home phone from work. " +
                "A notice with a Stop button stays on this phone the whole time it's connected. Each approval ends after 30 days unless you confirm it again here.", style = MaterialTheme.typography.bodySmall)
            val ready = app.vigil.security.remote.UnattendedStream.supported()
            if (!ready) Text(if (android.os.Build.VERSION.SDK_INT < 30) "Needs Android 11 or newer on this phone."
                else "First turn on \"ShieldLark Remote Help\" in Accessibility (button above). That's how ShieldLark sees and taps the screen when no one is here.",
                style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.error)
            if (list.isEmpty()) Text("No other phones in your ShieldLark family yet. Add your other phone to your family first.", style = MaterialTheme.typography.bodySmall)
            list.forEach { d ->
                val now = System.currentTimeMillis()
                // What THIS phone holds for the helper. [stored] may have run out; [here] is in force right now.
                val stored = local.firstOrNull { it.helperId == d.deviceId }
                val here = stored?.takeIf { it.validAt(now) }
                // The level shown is the lower of the server's and this phone's, because that is all a connection can get.
                val shownControl = app.vigil.security.remote.RemoteHelpRules.shownControl(d.control, here, now)
                // Confirming again renews what was approved on this phone, never what the server's row says. With no
                // approval in force here it is a new approval, so the owner first sees the screen that says what it allows.
                fun confirm() {
                    val control = app.vigil.security.remote.RemoteHelpRules.confirmControl(stored)
                    if (app.vigil.security.remote.RemoteHelpRules.confirmNeedsQuestion(stored, System.currentTimeMillis())) asking = d to control
                    else save(d, true, control, if (control) "Confirmed. ${d.name} can see and control this phone for the next 30 days." else "Confirmed. ${d.name} can look at this phone for the next 30 days.")
                }
                Row(modifier = Modifier.toggleRow(d.allowed) { want ->
                        if (want) asking = d to false else save(d, false, false, "${d.name} can no longer connect without asking.")
                    }, verticalAlignment = Alignment.CenterVertically) {
                    Text(raw(d.name), Modifier.weight(1f), fontWeight = FontWeight.Medium)
                    // New approvals start as view only; control is a separate, deliberate choice below.
                    Switch(checked = d.allowed, onCheckedChange = null)
                }
                if (d.allowed) {
                    Column {
                        Row(Modifier.fillMaxWidth().choiceRow(!shownControl) { if (shownControl) save(d, true, false, "${d.name} can now only look.") }, verticalAlignment = Alignment.CenterVertically) {
                            RadioButton(selected = !shownControl, onClick = null, modifier = Modifier.padding(14.dp))
                            Text("View only", style = MaterialTheme.typography.bodySmall)
                        }
                        // Any step up to control goes through the question, also when the server's row already says control.
                        Row(Modifier.fillMaxWidth().choiceRow(shownControl) { if (!shownControl) asking = d to true }, verticalAlignment = Alignment.CenterVertically) {
                            RadioButton(selected = shownControl, onClick = null, modifier = Modifier.padding(14.dp))
                            Text("View and control", style = MaterialTheme.typography.bodySmall)
                        }
                    }
                    if (here == null) {
                        // Allowed on Vigil's server but not (or no longer) on this phone, for example after an update or a reinstall.
                        Text("Not confirmed on this phone yet, so ${d.name} can't connect. Confirm it here to let it in.", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.error)
                        OutlinedButton({ confirm() }) { Text("Confirm on this phone") }
                    } else {
                        val until = minOf(here.expiresAt, if (d.expiresAt > 0) d.expiresAt else here.expiresAt)
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Text("Approved until ${day.format(java.util.Date(until))}", Modifier.weight(1f), style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                            TextButton({ confirm() }) { Text("Confirm for 30 more days") }
                        }
                    }
                }
            }
            Text("Only turn this on for phones that are yours. With \"View and control\", if this phone has a screen lock you'll see the lock screen first and can enter the PIN remotely.",
                style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }

        SectionCard("Help a family member") {
            if (members.isEmpty()) Text("No one in your family has turned on remote help yet. Ask them to open Remote help on their phone and switch it on.", style = MaterialTheme.typography.bodyMedium)
            members.forEach { m ->
                Text("${m.name} · ${m.familyName}", fontWeight = FontWeight.Medium)
                // What happens after asking depends on the other phone: its owner's choice, or what they approved in advance.
                fun ask(control: Boolean, connecting: String) { scope.launch {
                    RemoteHelp.request(m.deviceId, control).onSuccess { waitingFor = it.id; msg = it.note ?: if (it.unattended) connecting else "Asked ${m.name}. Waiting for them to allow…" }.onFailure { msg = it.message }
                } }
                if (Edition.FULL && m.unattended) Button({ ask(m.unattendedControl, "Connecting to ${m.name}…") }) { Text(if (m.unattendedControl) "Connect now (no approval needed)" else "Connect now, view only (no approval needed)") }
                FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                    OutlinedButton({ ask(false, "Connecting to ${m.name}…") }) { Text("View screen") }
                    Button({ ask(true, "Connecting to ${m.name}…") }) { Text("View & help") }
                }
            }
        }
    }

    // After asking: wait for the other person's answer.
    LaunchedEffect(waitingFor) {
        val id = waitingFor ?: return@LaunchedEffect
        repeat(60) {
            val state = RemoteHelp.status(id).getOrNull()
            val st = state?.status
            // The viewer gets what the other person actually allowed, which may be view only even if control was asked for.
            if (state != null && st == "active") { waitingFor = null; viewing = id to state.control; return@LaunchedEffect }
            if (st == "denied" || st == "expired" || st == "ended") { waitingFor = null; msg = if (st == "denied") "They said not now." else "No answer — the request expired."; return@LaunchedEffect }
            delay(2000)
        }
        waitingFor = null; msg = "No answer yet. Try again later."
    }
}

@Composable
private fun HelperViewer(id: Long, control: Boolean, onEnd: () -> Unit) {
    val scope = rememberCoroutineScope()
    var frame by remember { mutableStateOf<Frame?>(null) }
    var err by remember { mutableStateOf<String?>(null) }
    var text by remember { mutableStateOf("") }
    LaunchedEffect(id) {
        var seq = 0
        while (true) {
            try { RemoteHelp.nextFrame(id, seq)?.let { frame = it; seq = it.seq } } catch (e: Exception) { err = "The session ended."; break }
        }
    }
    DisposableEffect(id) { onDispose { scope.launch { RemoteHelp.stop(id) } } }
    Column(Modifier.fillMaxSize().padding(12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Text(if (err != null) err!! else if (control) "Helping: tap or drag on their screen (they either see it done, or see where to tap)" else "Viewing only: they chose not to share control", Modifier.weight(1f), fontWeight = FontWeight.SemiBold)
            Button({ onEnd() }, colors = ButtonDefaults.buttonColors(containerColor = MaterialTheme.colorScheme.error)) { Text("End") }
        }
        val f = frame
        if (f == null) { LinearProgressIndicator(Modifier.fillMaxWidth()); Text("Waiting for their screen…") }
        else {
            val bmp = remember(f.seq) { BitmapFactory.decodeByteArray(f.jpeg, 0, f.jpeg.size)?.asImageBitmap() }
            var size by remember { mutableStateOf(IntSize(1, 1)) }
            if (bmp != null) Box(Modifier.weight(1f).fillMaxWidth(), contentAlignment = Alignment.Center) {
                // With TalkBack a touch explores the picture instead of reaching the other phone, so scrolling is offered as an action.
                fun scroll(from: Float, to: Float): Boolean {
                    scope.launch { RemoteHelp.input(id, buildJsonObject { put("t", "swipe"); put("x", 0.5f); put("y", from); put("x2", 0.5f); put("y2", to); put("ms", 300) }) }
                    return true
                }
                Image(bmp, tr("Live picture of their screen"), Modifier
                    .semantics {
                        if (control) customActions = listOf(
                            CustomAccessibilityAction("Scroll down on their screen") { scroll(0.7f, 0.3f) },
                            CustomAccessibilityAction("Scroll up on their screen") { scroll(0.3f, 0.7f) },
                        )
                    }
                    .aspectRatio(bmp.width.toFloat() / bmp.height)
                    .let { m -> if (!control) m else m
                        .pointerInput(id) { detectTapGestures { o -> scope.launch { RemoteHelp.input(id, buildJsonObject { put("t", "tap"); put("x", o.x / size.width); put("y", o.y / size.height) }) } } }
                        .pointerInput(id) {
                            var sx = 0f; var sy = 0f; var ex = 0f; var ey = 0f; var t0 = 0L
                            detectDragGestures(onDragStart = { o -> sx = o.x; sy = o.y; ex = o.x; ey = o.y; t0 = System.currentTimeMillis() },
                                onDrag = { ch, _ -> ex = ch.position.x; ey = ch.position.y },
                                onDragEnd = { val ms = (System.currentTimeMillis() - t0).coerceIn(80, 1500); scope.launch { RemoteHelp.input(id, buildJsonObject { put("t", "swipe"); put("x", sx / size.width); put("y", sy / size.height); put("x2", ex / size.width); put("y2", ey / size.height); put("ms", ms) }) } })
                        } }
                    .onSizeChanged { size = it }, contentScale = ContentScale.FillBounds)
            }
        }
        if (control) {
            FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                for (k in listOf("back" to "Back", "home" to "Home", "recents" to "Recent")) OutlinedButton({ scope.launch { RemoteHelp.input(id, buildJsonObject { put("t", k.first) }) } }) { Text(k.second) }
            }
            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                OutlinedTextField(text, { text = it }, Modifier.weight(1f), label = { Text("Type on their phone") }, singleLine = true)
                Button({ if (text.isNotEmpty()) { val s = text; text = ""; scope.launch { RemoteHelp.input(id, buildJsonObject { put("t", "text"); put("s", s) }) } } }) { Text("Send") }
            }
            Text("Tap a text box on their screen first, then type here. Password fields are never filled.", style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
    }
}
