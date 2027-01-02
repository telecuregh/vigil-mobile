package app.vigil.watch

import android.Manifest
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build
import android.os.Bundle
import android.os.VibrationEffect
import android.os.Vibrator
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.sizeIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.clearAndSetSemantics
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.lifecycle.lifecycleScope
import androidx.wear.compose.foundation.lazy.ScalingLazyColumn
import androidx.wear.compose.foundation.lazy.rememberScalingLazyListState
import androidx.wear.compose.material.Chip
import androidx.wear.compose.material.ChipDefaults
import androidx.wear.compose.material.CircularProgressIndicator
import androidx.wear.compose.material.MaterialTheme
import androidx.wear.compose.material.PositionIndicator
import androidx.wear.compose.material.Scaffold
import androidx.wear.compose.material.Switch
import androidx.wear.compose.material.Text
import androidx.wear.compose.material.TimeText
import androidx.wear.compose.material.ToggleChip
import androidx.wear.compose.material.Typography
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.launch

private val Teal = Color(0xFF26A69A)
private val Amber = Color(0xFFFFB300)
private val Red = Color(0xFFEF5350)
private val SosRed = Color(0xFFC62828)

class MainActivity : ComponentActivity() {
    private val reachable = MutableStateFlow<Boolean?>(null)
    private var monitor: kotlinx.coroutines.Job? = null
    private val askNotifications = registerForActivityResult(ActivityResultContracts.RequestPermission()) { }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        WatchStore.load(this)
        if (Build.VERSION.SDK_INT >= 33 && checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED)
            askNotifications.launch(Manifest.permission.POST_NOTIFICATIONS)
        setContent { MaterialTheme(typography = ReadableType) { VigilWatch(reachable) } }
    }

    override fun onResume() {
        super.onResume()
        monitor = lifecycleScope.launch {
            launch {
                kotlinx.coroutines.withTimeoutOrNull(8_000L) { PhoneLink.readState(this@MainActivity) }
                PhoneLink.send(this@MainActivity, Proto.PATH_REFRESH)
            }
            WatchStore.applyPlan(this@MainActivity, WatchStore.state(this@MainActivity)?.premium == true)
            while (true) {
                reachable.value = kotlinx.coroutines.withTimeoutOrNull(8_000L) {
                    PhoneLink.phones(this@MainActivity)?.let { nodes ->
                        val id = PairedPhone.target(WatchStore.owner(this@MainActivity), nodes.map { it.id }.toSet())
                        WatchStore.showPhone(id, nodes.firstOrNull { it.id == id }?.displayName)
                        id != null
                    }
                }
                delay(15_000)
            }
        }
    }

    override fun onPause() {
        monitor?.cancel()
        super.onPause()
    }
}

/** Wear's smallest text is 10 sp; Vigil shows nothing under 12, and sentences at 14. Android's own font size setting still adds to it. */
private val ReadableType = Typography().run { copy(caption2 = caption2.copy(fontSize = 14.sp, lineHeight = 18.sp), caption3 = caption3.copy(fontSize = 12.sp, lineHeight = 16.sp)) }

private enum class Screen { HOME, SOS }

@Composable
private fun VigilWatch(reachableFlow: StateFlow<Boolean?>) {
    val ctx = LocalContext.current
    val scope = rememberCoroutineScope()
    val state by WatchStore.stateFlow.collectAsState()
    val status by WatchStore.status.collectAsState()
    val phone by WatchStore.phone.collectAsState()
    val ringingUntil by WatchStore.ringingUntil.collectAsState()
    val reachable by reachableFlow.collectAsState()
    var screen by remember { mutableStateOf(Screen.HOME) }
    var leftOn by remember { mutableStateOf(WatchStore.leftBehindOn(ctx)) }
    var now by remember { mutableLongStateOf(System.currentTimeMillis()) }
    LaunchedEffect(ringingUntil) {
        now = System.currentTimeMillis()
        while (true) { delay(if (now < ringingUntil) 1_000L else 10_000L); now = System.currentTimeMillis() }
    }
    val ringing = now < ringingUntil
    val premium = state?.premium == true
    val fresh = state?.takeIf { it.fresh(now) }
    val muted = Alerts.disabledChannels(ctx)

    if (screen == Screen.SOS) { SosScreen(onDone = { screen = Screen.HOME }); return }

    val listState = rememberScalingLazyListState()
    Scaffold(timeText = { TimeText() }, positionIndicator = { PositionIndicator(scalingLazyListState = listState) }) {
        ScalingLazyColumn(state = listState, modifier = Modifier.fillMaxSize()) {
            item { ScoreRing(fresh) }
            if (state != null && fresh == null) item { Note("Status out of date. Open ShieldLark on your phone.") }
            if (fresh != null) {
                item { Note("Updated " + ago(fresh.updated)) }
                if (fresh.missing.isNotBlank()) item { Note("Check on phone — " + fresh.missing) }
                if (premium) {
                    item { Note(alertLine(fresh)) }
                    if (fresh.sosIssue.isNotBlank()) item { Note(fresh.sosIssue) }
                }
            }
            if (muted.isNotBlank()) item { Note("Notifications off for " + muted) }
            when {
                state == null -> item { Note("Open ShieldLark on your phone to connect this watch.") }
                !premium -> item { Note("ShieldLark on your watch is part of ShieldLark Premium. Upgrade in ShieldLark on your phone.") }
            }
            if (reachable == true) phone?.takeIf { it.first == WatchStore.owner(ctx) }?.let { device ->
                item { Note("Connected to " + device.second) }
            }
            if (reachable == null) item { Note("Phone connection unknown.") }
            if (reachable == false) item { Note("Your phone isn't reachable right now.") }
            item {
                Chip(
                    onClick = { screen = Screen.SOS },
                    enabled = premium,
                    label = { Text("SOS") },
                    secondaryLabel = { Text("Texts your emergency contacts") },
                    colors = ChipDefaults.primaryChipColors(backgroundColor = SosRed, contentColor = Color.White),
                    modifier = Modifier.fillMaxWidth(),
                )
            }
            item {
                Chip(
                    onClick = {
                        scope.launch {
                            if (ringing) {
                                WatchStore.setRinging(0L)
                                if (!PhoneLink.send(ctx, Proto.PATH_RING_STOP)) WatchStore.setStatus("Couldn't reach your phone.")
                            } else if (PhoneLink.send(ctx, Proto.PATH_RING)) {
                                WatchStore.setRinging(System.currentTimeMillis() + 60_000L)
                            } else WatchStore.setStatus("Couldn't reach your phone.")
                        }
                    },
                    enabled = premium,
                    label = { Text(if (ringing) "Stop ringing" else "Ring my phone") },
                    secondaryLabel = { Text(if (ringing) "Ring requested" else "Find a misplaced phone") },
                    colors = ChipDefaults.secondaryChipColors(),
                    modifier = Modifier.fillMaxWidth(),
                )
            }
            item {
                ToggleChip(
                    checked = leftOn,
                    onCheckedChange = { leftOn = it; WatchStore.setLeftBehind(ctx, it) },
                    enabled = premium,
                    label = { Text("Left-behind alert") },
                    secondaryLabel = { Text("Buzz if my phone isn't with me") },
                    toggleControl = { Switch(checked = leftOn, enabled = premium) },
                    modifier = Modifier.fillMaxWidth(),
                )
            }
            status?.let { item { Note(it) } }
        }
    }
}

@Composable
private fun ScoreRing(s: WatchState?) {
    val score = s?.score ?: 0
    val color = when { s == null -> Color.Gray; score >= 80 && s.missing.isBlank() -> Teal; score >= 50 -> Amber; else -> Red }
    // Read as one sentence, not as a loose number and a word.
    val spoken = if (s == null) "No current security score" else "Security score $score out of 100, ${s.label}"
    Box(Modifier.sizeIn(minWidth = 84.dp, minHeight = 84.dp).clearAndSetSemantics { contentDescription = spoken }, contentAlignment = Alignment.Center) {
        CircularProgressIndicator(
            progress = if (s == null) 0f else score / 100f,
            modifier = Modifier.matchParentSize(),
            indicatorColor = color,
            trackColor = color.copy(alpha = 0.2f),
            strokeWidth = 6.dp,
        )
        Column(Modifier.padding(10.dp), horizontalAlignment = Alignment.CenterHorizontally) {
            Text(if (s == null) "–" else "$score", style = MaterialTheme.typography.display3)
            Text(s?.label ?: "No current score", style = MaterialTheme.typography.caption3)
        }
    }
}

@Composable
private fun Note(text: String) {
    if (text.isBlank()) return
    Text(text, style = MaterialTheme.typography.caption2, textAlign = TextAlign.Center,
        color = MaterialTheme.colors.onSurfaceVariant, modifier = Modifier.fillMaxWidth().padding(horizontal = 8.dp))
}

private fun alertLine(s: WatchState?): String = when {
    s == null -> ""
    s.alertTitle.isBlank() -> "No serious alerts"
    else -> "${s.alertTitle} · ${ago(s.alertTime)}"
}

private fun ago(ts: Long): String {
    val m = (System.currentTimeMillis() - ts) / 60_000L
    return when {
        ts <= 0L -> ""
        m < 1 -> "just now"
        m < 60 -> "$m min ago"
        m < 48 * 60 -> "${m / 60} h ago"
        else -> "${m / 1440} days ago"
    }
}

/** Read out at once: in an emergency the person must hear what is happening. (The seconds themselves are not: they change too often.) */
private fun Modifier.urgent(): Modifier = semantics { liveRegion = LiveRegionMode.Assertive }

/** SOS: a 5-second countdown you can cancel, then the phone texts your emergency contacts. */
@Composable
private fun SosScreen(onDone: () -> Unit) {
    val ctx = LocalContext.current
    var left by remember { mutableIntStateOf(5) }
    var phase by remember { mutableStateOf("countdown") }
    val owner = remember { WatchStore.owner(ctx) }
    val device = remember { WatchStore.phone.value?.takeIf { it.first == owner }?.second ?: "your phone" }
    val request = remember { java.util.UUID.randomUUID().toString() }
    val result by WatchStore.sos.collectAsState()
    val reply = result?.takeIf { it.request == request }
    LaunchedEffect(Unit) {
        while (left > 0) { buzz(ctx, 60); delay(1_000); left-- }
        phase = "sending"
        buzz(ctx, 400)
        val submitted = kotlinx.coroutines.withTimeoutOrNull(8_000L) { PhoneLink.sendSos(ctx, request, owner) }
        phase = if (submitted == true) "waiting" else "unconfirmed"
        if (submitted == true) {
            delay(PendingSos.CONFIRMATION_TIMEOUT)
            phase = "unconfirmed"
        }
    }
    Scaffold(timeText = { TimeText() }) {
        Column(
            Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(horizontal = 20.dp, vertical = 24.dp),
            verticalArrangement = Arrangement.Center,
            horizontalAlignment = Alignment.CenterHorizontally,
        ) {
            when (phase) {
                "countdown" -> {
                    Text("SOS in $left", style = MaterialTheme.typography.title1, color = Red)
                    Spacer(Modifier.height(4.dp))
                    Text("Request a text to your emergency contacts from $device.", Modifier.urgent(), style = MaterialTheme.typography.caption2, textAlign = TextAlign.Center)
                    Spacer(Modifier.height(10.dp))
                    Chip(onClick = onDone, label = { Text("Cancel") }, colors = ChipDefaults.secondaryChipColors())
                }
                "sending" -> {
                    Text("Requesting SOS…", Modifier.urgent(), style = MaterialTheme.typography.title3)
                    EmergencyDialer()
                }
                else -> {
                    reply?.let { Text(it.sosTitle, Modifier.urgent(), style = MaterialTheme.typography.title3, textAlign = TextAlign.Center) }
                    Text(PendingSos.message(phase == "waiting", reply), Modifier.urgent(), style = MaterialTheme.typography.body2, textAlign = TextAlign.Center)
                    if (reply?.ok != true || reply.state != "sent") {
                        Text(stringResource(R.string.emergency_guidance), style = MaterialTheme.typography.caption2, textAlign = TextAlign.Center)
                        EmergencyDialer()
                    }
                    Spacer(Modifier.height(4.dp))
                    Chip(onClick = onDone, label = { Text("Done") }, colors = ChipDefaults.secondaryChipColors())
                }
            }
        }
    }
}

@Composable
private fun EmergencyDialer() {
    val ctx = LocalContext.current
    var unavailable by remember { mutableStateOf(false) }
    Spacer(Modifier.height(8.dp))
    if (unavailable) {
        Text(stringResource(R.string.dialer_unavailable), Modifier.urgent(), style = MaterialTheme.typography.caption2, textAlign = TextAlign.Center)
    } else {
        Chip(
            onClick = {
                // Leave the number and the decision to call to the person using the watch.
                runCatching { ctx.startActivity(Intent(Intent.ACTION_DIAL).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)) }
                    .onFailure { unavailable = true }
            },
            label = { Text(stringResource(R.string.open_dialer)) },
            colors = ChipDefaults.primaryChipColors(backgroundColor = SosRed, contentColor = Color.White),
        )
    }
}

private fun buzz(ctx: Context, ms: Long) {
    runCatching { ctx.getSystemService(Vibrator::class.java)?.vibrate(VibrationEffect.createOneShot(ms, VibrationEffect.DEFAULT_AMPLITUDE)) }
}
