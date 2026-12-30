package app.vigil.watch

import android.Manifest
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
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
        lifecycleScope.launch {
            PhoneLink.readState(this@MainActivity)
            reachable.value = PhoneLink.phones(this@MainActivity).isNotEmpty()
            PhoneLink.send(this@MainActivity, Proto.PATH_REFRESH)   // the phone answers with fresh state
        }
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
    val ringingUntil by WatchStore.ringingUntil.collectAsState()
    val reachable by reachableFlow.collectAsState()
    var screen by remember { mutableStateOf(Screen.HOME) }
    var leftOn by remember { mutableStateOf(WatchStore.leftBehindOn(ctx)) }
    var now by remember { mutableLongStateOf(System.currentTimeMillis()) }
    LaunchedEffect(ringingUntil) {
        now = System.currentTimeMillis()
        while (now < ringingUntil) { delay(1_000); now = System.currentTimeMillis() }
    }
    val ringing = now < ringingUntil
    val premium = state?.premium == true

    if (screen == Screen.SOS) { SosScreen(onDone = { screen = Screen.HOME }); return }

    val listState = rememberScalingLazyListState()
    Scaffold(timeText = { TimeText() }, positionIndicator = { PositionIndicator(scalingLazyListState = listState) }) {
        ScalingLazyColumn(state = listState, modifier = Modifier.fillMaxSize()) {
            item { ScoreRing(state) }
            item { Note(alertLine(state)) }
            when {
                state == null -> item { Note("Open Vigil on your phone to connect this watch.") }
                !premium -> item { Note("Vigil on your watch is part of Vigil Premium. Upgrade in Vigil on your phone.") }
            }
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
                    secondaryLabel = { Text(if (ringing) "Ringing loudly" else "Find a misplaced phone") },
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
    val color = when { s == null -> Color.Gray; score >= 80 -> Teal; score >= 50 -> Amber; else -> Red }
    // Read as one sentence, not as a loose number and a word.
    val spoken = if (s == null) "Security score: not connected" else "Security score $score out of 100, ${s.label}"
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
            Text(s?.label ?: "Not connected", style = MaterialTheme.typography.caption3)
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
    val reply by WatchStore.sos.collectAsState()
    LaunchedEffect(Unit) {
        while (left > 0) { buzz(ctx, 60); delay(1_000); left-- }
        phase = "sending"
        WatchStore.setSos(null)   // an answer to an earlier SOS is not this one's
        buzz(ctx, 400)
        phase = if (PhoneLink.send(ctx, Proto.PATH_SOS)) "sent" else "unreachable"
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
                    Text("Your phone will text your emergency contacts.", Modifier.urgent(), style = MaterialTheme.typography.caption2, textAlign = TextAlign.Center)
                    Spacer(Modifier.height(10.dp))
                    Chip(onClick = onDone, label = { Text("Cancel") }, colors = ChipDefaults.secondaryChipColors())
                }
                "sending" -> Text("Sending…", Modifier.urgent(), style = MaterialTheme.typography.title3)
                "sent" -> {
                    reply?.let { Text(it.sosTitle, Modifier.urgent(), style = MaterialTheme.typography.title3, textAlign = TextAlign.Center) }
                    Text(reply?.text ?: "Your phone got it and is sending the texts. Wait for its answer.", Modifier.urgent(), style = MaterialTheme.typography.body2, textAlign = TextAlign.Center)
                    if (reply?.ok == false) {
                        Spacer(Modifier.height(8.dp))
                        Chip(onClick = { call911(ctx) }, label = { Text("Call 911") }, colors = ChipDefaults.primaryChipColors(backgroundColor = SosRed, contentColor = Color.White))
                    }
                    Spacer(Modifier.height(10.dp))
                    Chip(onClick = onDone, label = { Text("Done") }, colors = ChipDefaults.secondaryChipColors())
                }
                else -> {
                    Text("Can't reach Vigil on your phone.", Modifier.urgent(), style = MaterialTheme.typography.body2, textAlign = TextAlign.Center)
                    Spacer(Modifier.height(8.dp))
                    Chip(onClick = { call911(ctx) }, label = { Text("Call 911") }, colors = ChipDefaults.primaryChipColors(backgroundColor = SosRed, contentColor = Color.White))
                    Spacer(Modifier.height(4.dp))
                    Chip(onClick = onDone, label = { Text("Done") }, colors = ChipDefaults.secondaryChipColors())
                }
            }
        }
    }
}

private fun call911(ctx: Context) {
    runCatching { ctx.startActivity(Intent(Intent.ACTION_DIAL, Uri.parse("tel:911")).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)) }
        .onFailure { WatchStore.setStatus("Call 911 from your watch's phone app.") }
}

private fun buzz(ctx: Context, ms: Long) {
    runCatching { ctx.getSystemService(Vibrator::class.java)?.vibrate(VibrationEffect.createOneShot(ms, VibrationEffect.DEFAULT_AMPLITUDE)) }
}
