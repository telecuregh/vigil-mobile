@file:OptIn(androidx.compose.foundation.layout.ExperimentalLayoutApi::class)

package app.vigil.security.ui.screens

import app.vigil.security.i18n.tr
import app.vigil.security.i18n.raw
import android.app.Activity
import androidx.activity.compose.LocalOnBackPressedDispatcherOwner
import androidx.compose.animation.core.EaseOutCubic
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.tween
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.ExperimentalMaterial3Api
import app.vigil.security.i18n.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Slider
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import app.vigil.security.i18n.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableFloatStateOf
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.mutableStateMapOf
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.lifecycle.compose.collectAsStateWithLifecycle as collectAsState
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.fragment.app.FragmentActivity
import app.vigil.security.behavioral.BehavioralCollector
import app.vigil.security.behavioral.BehavioralEngine
import app.vigil.security.behavioral.BehavioralProfile
import app.vigil.security.behavioral.ProfileRestrictions
import app.vigil.security.behavioral.ProfileStore
import app.vigil.security.behavioral.ProfileType
import app.vigil.security.behavioral.TrustManager
import app.vigil.security.core.Prefs
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.text.DateFormat
import java.util.Date
import app.vigil.security.ui.theme.readable
import androidx.compose.runtime.ReadOnlyComposable
import app.vigil.security.ui.toggleRow
import app.vigil.security.ui.spoken
import app.vigil.security.ui.picture
import app.vigil.security.ui.decorative
import androidx.compose.foundation.layout.sizeIn
import app.vigil.security.ui.asHeading

private val TrustHigh: Color @Composable @ReadOnlyComposable get() = Color(0xFF2ECC71).readable()
private val TrustMedium: Color @Composable @ReadOnlyComposable get() = Color(0xFFF1C40F).readable()
private val TrustLow: Color @Composable @ReadOnlyComposable get() = Color(0xFFE74C3C).readable()

private const val PRACTICE_SENTENCE = "The quick brown fox jumps over the lazy dog while seven quiet zebras watch."

/**
 * Behavioral authentication. Everything on this screen is read from the live engine, profile store and sensor
 * collector: sample counts, learning progress, match scores and the trust state. Nothing is simulated.
 */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun BehavioralAuthScreen(onBack: (() -> Unit)? = null) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val dispatcher = LocalOnBackPressedDispatcherOwner.current?.onBackPressedDispatcher
    val goBack: () -> Unit = onBack ?: { dispatcher?.onBackPressed() }
    val activity = context as? Activity

    val profiles by ProfileStore.profiles.collectAsState()
    val scores by BehavioralEngine.trustScores.collectAsState()
    val match by BehavioralEngine.bestMatch.collectAsState()
    val lastEval by BehavioralEngine.lastEvalMs.collectAsState()
    val sensitivity by BehavioralEngine.sensitivity.collectAsState()
    val trustState by TrustManager.state.collectAsState()
    val failCount by TrustManager.challengeFailCount.collectAsState()
    val history by TrustManager.history.collectAsState()

    var enabled by remember { mutableStateOf(Prefs.behavioralEnabled) }
    var counts by remember { mutableStateOf(BehavioralCollector.snapshotCounts()) }
    var trainingProfileId by remember { mutableStateOf<String?>(null) }
    var showAddUser by remember { mutableStateOf(false) }
    var deleteTarget by remember { mutableStateOf<BehavioralProfile?>(null) }
    var resetTarget by remember { mutableStateOf<BehavioralProfile?>(null) }
    var showWipeAll by remember { mutableStateOf(false) }
    var error by remember { mutableStateOf<String?>(null) }
    var captureCount by remember { mutableIntStateOf(0) }
    var guestMinutes by remember { mutableIntStateOf(TrustManager.guestModeRemainingMinutes()) }
    // Everything here that lets a stranger do more asks for the owner first. Making it stricter never does.
    val ownerCheck = app.vigil.security.guardian.rememberOwnerCheck()

    // While this screen is open the window hook and the sensors run so counters and training are real, even when
    // the master switch is off. They are released again on exit unless behavioral auth is switched on.
    DisposableEffect(Unit) {
        activity?.let { BehavioralCollector.attach(it) }
        BehavioralEngine.init(context)
        BehavioralCollector.startCollection(context)
        onDispose {
            BehavioralEngine.stopTraining()
            if (!Prefs.behavioralEnabled) {
                BehavioralEngine.stop()
                BehavioralCollector.stopCollection()
            }
        }
    }
    LaunchedEffect(Unit) {
        while (true) {
            counts = BehavioralCollector.snapshotCounts()
            guestMinutes = TrustManager.guestModeRemainingMinutes()
            delay(1000)
        }
    }
    LaunchedEffect(Unit) {
        captureCount = withContext(Dispatchers.IO) { runCatching { TrustManager.listCaptures().size }.getOrDefault(0) }
    }

    val owner = profiles.firstOrNull { it.type == ProfileType.OWNER }
    val ownerScore = owner?.let { scores[it.id] }

    val ringValue: Float
    val ringLabel: String
    when {
        owner == null -> { ringValue = 0f; ringLabel = "NO PROFILE" }
        !owner.isReliable -> { ringValue = owner.learningProgress.toFloat(); ringLabel = "LEARNING" }
        ownerScore != null -> { ringValue = ownerScore * 100f; ringLabel = "MATCH" }
        else -> { ringValue = 0f; ringLabel = "WAITING FOR INPUT" }
    }
    val animatedRing by animateFloatAsState(ringValue, tween(1200, easing = EaseOutCubic), label = "ring")
    val ringColor = when {
        ringLabel == "LEARNING" -> MaterialTheme.colorScheme.primary
        ringValue >= 70f -> TrustHigh
        ringValue >= 45f -> TrustMedium
        else -> TrustLow
    }

    fun runIo(block: () -> Unit) {
        scope.launch {
            error = null
            try { withContext(Dispatchers.IO) { block() } }
            catch (e: IllegalArgumentException) { error = e.message ?: "Could not complete the action" }
            catch (e: Exception) { error = "Failed: ${e.message}" }
        }
    }

    Scaffold(
        topBar = {
            TopAppBar(
                colors = app.vigil.security.ui.securityBarColors(),
                title = { Text("Behavioral Auth", modifier = Modifier.asHeading(), fontWeight = FontWeight.Bold) },
                navigationIcon = {
                    IconButton(onClick = goBack) { Icon(Icons.AutoMirrored.Filled.ArrowBack, contentDescription = "Back") }
                }
            )
        }
    ) { padding ->
        LazyColumn(
            modifier = Modifier.fillMaxSize().padding(padding),
            verticalArrangement = Arrangement.spacedBy(14.dp),
            contentPadding = PaddingValues(start = 16.dp, end = 16.dp, top = 8.dp, bottom = 32.dp)
        ) {
            item {
                Column(Modifier.fillMaxWidth(), horizontalAlignment = Alignment.CenterHorizontally) {
                    Box(contentAlignment = Alignment.Center, modifier = Modifier.sizeIn(minWidth = 170.dp, minHeight = 170.dp).picture(ringLabel.lowercase().replaceFirstChar { it.uppercase() } + if (owner == null || (owner.isReliable && ownerScore == null)) "" else ", ${ringValue.toInt()}%")) {
                        val track = MaterialTheme.colorScheme.outlineVariant
                        Canvas(Modifier.size(170.dp).decorative()) {
                            val stroke = 14.dp.toPx()
                            val arcSize = Size(size.width - stroke, size.height - stroke)
                            val topLeft = Offset(stroke / 2, stroke / 2)
                            drawArc(track, 135f, 270f, false, topLeft, arcSize, style = Stroke(stroke, cap = StrokeCap.Round))
                            drawArc(ringColor, 135f, (animatedRing / 100f).coerceIn(0f, 1f) * 270f, false, topLeft, arcSize,
                                style = Stroke(stroke, cap = StrokeCap.Round))
                        }
                        Column(horizontalAlignment = Alignment.CenterHorizontally) {
                            Text(
                                if (owner == null || (owner.isReliable && ownerScore == null)) "--" else "${animatedRing.toInt()}%",
                                fontSize = 40.sp, fontWeight = FontWeight.Bold, color = ringColor
                            )
                            Text(ringLabel, style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
                        }
                    }
                    Spacer(Modifier.height(6.dp))
                    Text(statusLine(enabled, trustState, owner, match), style = MaterialTheme.typography.bodyMedium, textAlign = TextAlign.Center)
                    if (lastEval > 0) {
                        Text("Last check: ${DateFormat.getTimeInstance(DateFormat.MEDIUM).format(Date(lastEval))}",
                            style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    }
                }
            }

            item {
                Card(Modifier.fillMaxWidth()) {
                    Column(Modifier.padding(16.dp)) {
                        Row(modifier = Modifier.toggleRow(enabled) { on ->
                                fun set() { enabled = on; BehavioralCollector.setEnabled(context, on) }
                                if (on) set() else ownerCheck.run("Turn off behavior checks?", "turn off behavior checks") { set() }
                            }, verticalAlignment = Alignment.CenterVertically) {
                            Column(Modifier.weight(1f)) {
                                Text("Continuous behavioral authentication", style = MaterialTheme.typography.titleMedium)
                                Text(
                                    if (enabled) "On: learning and checking while you use ShieldLark" else "Off: nothing is learned or checked",
                                    style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant
                                )
                            }
                            Switch(checked = enabled, onCheckedChange = null)
                        }
                        Spacer(Modifier.height(8.dp))
                        Text(
                            "What it reads: how you tap, swipe and type inside ShieldLark, how you hold and move the phone while ShieldLark is open, " +
                                "and which apps you switch between (the last one needs ShieldLark's accessibility service). " +
                                "Android does not let any app read your touches in other apps. Everything stays on this phone.",
                            style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                        if (!BehavioralCollector.hasMotionSensors(context)) {
                            Text("This phone reports no motion sensors, so gait and grip signals are unavailable.",
                                style = MaterialTheme.typography.bodySmall, color = TrustMedium)
                        }
                    }
                }
            }

            error?.let { msg ->
                item { Text(msg, color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodyMedium) }
            }

            if (trustState == TrustManager.TrustState.CHALLENGE_SHOWN || trustState == TrustManager.TrustState.CHALLENGE_PENDING ||
                trustState == TrustManager.TrustState.LOCKDOWN) {
                item {
                    Card(
                        Modifier.fillMaxWidth(),
                        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.errorContainer)
                    ) {
                        Column(Modifier.padding(16.dp)) {
                            Text(
                                if (trustState == TrustManager.TrustState.LOCKDOWN) "Lockdown: unfamiliar user" else "Verify it's you",
                                style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.Bold
                            )
                            Text(
                                "ShieldLark does not recognize how this phone is being used. Confirm with your fingerprint or screen lock." +
                                    if (failCount > 0) " Failed attempts: $failCount." else "",
                                style = MaterialTheme.typography.bodyMedium
                            )
                            Spacer(Modifier.height(8.dp))
                            Button(onClick = {
                                val fa = context as? FragmentActivity
                                if (fa != null) TrustManager.verifyOwner(fa) else error = "Cannot open the verification prompt from here."
                            }) { Text("Verify with fingerprint or screen lock") }
                        }
                    }
                }
            }

            item {
                Card(Modifier.fillMaxWidth()) {
                    Column(Modifier.padding(16.dp)) {
                        Text("Live signal", modifier = Modifier.asHeading(), style = MaterialTheme.typography.titleMedium)
                        Text(if (counts.sensorsActive) "Sensors are listening" else "Sensors are off",
                            style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                        Spacer(Modifier.height(8.dp))
                        SignalRow("Touch gestures", counts.touch, "taps and swipes inside ShieldLark")
                        SignalRow("Typing events", counts.typing, "keystrokes inside ShieldLark")
                        SignalRow("Motion samples", counts.accel + counts.gyro, "phone movement and grip")
                        SignalRow("App switches", counts.usage, "needs the accessibility service")
                        SignalRow("Scrolls", counts.scroll, "vertical swipes")
                    }
                }
            }

            if (owner == null) {
                item {
                    Card(
                        Modifier.fillMaxWidth(),
                        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.primaryContainer)
                    ) {
                        Column(Modifier.padding(16.dp)) {
                            Text("Create your behavioral profile", modifier = Modifier.asHeading(), style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.Bold)
                            Spacer(Modifier.height(4.dp))
                            Text(
                                "ShieldLark builds a profile from your real input. After you create it, use the training pad for a couple of minutes " +
                                    "and keep using ShieldLark normally. About ${BehavioralEngine.MIN_SAMPLES_CLASSIFY} samples are needed before any matching, " +
                                    "and ${BehavioralProfile.MIN_SAMPLES_RELIABLE} for a reliable profile.",
                                style = MaterialTheme.typography.bodySmall
                            )
                            Spacer(Modifier.height(10.dp))
                            Button(onClick = {
                                runIo { ProfileStore.createProfile("Me", ProfileType.OWNER) }
                                if (!enabled) { enabled = true; BehavioralCollector.setEnabled(context, true) }
                            }, modifier = Modifier.fillMaxWidth()) { Text("Create profile and start learning") }
                        }
                    }
                }
            }

            item {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text("Profiles", style = MaterialTheme.typography.titleMedium, modifier = Modifier.weight(1f).asHeading())
                    OutlinedButton(onClick = { showAddUser = true }, enabled = owner != null) { Text("Add trusted user") }
                }
                if (owner == null) {
                    Text("Create your own profile first.", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                }
            }
            items(profiles, key = { it.id }) { profile ->
                ProfileCard(
                    profile = profile,
                    score = scores[profile.id],
                    isTraining = trainingProfileId == profile.id,
                    onTrain = {
                        fun train() {
                            BehavioralEngine.init(context)
                            BehavioralCollector.startCollection(context)
                            BehavioralEngine.start()
                            BehavioralEngine.startTraining(profile.id)
                            trainingProfileId = profile.id
                        }
                        if (app.vigil.security.guardian.GateRules.protectsProfile(enabled, profile.isReliable, profile.type == ProfileType.OWNER))
                            ownerCheck.run("Train this profile?", "train a profile") { train() } else train()
                    },
                    onReset = { resetTarget = profile },
                    onDelete = if (profile.type == ProfileType.OWNER) null else ({ deleteTarget = profile })
                )
            }

            item {
                Card(Modifier.fillMaxWidth()) {
                    Column(Modifier.padding(16.dp)) {
                        Text("Guest mode", modifier = Modifier.asHeading(), style = MaterialTheme.typography.titleMedium)
                        Text(
                            if (trustState == TrustManager.TrustState.GUEST_MODE) "Active: $guestMinutes min left. Nobody is challenged."
                            else "Pause challenges while someone else borrows your phone.",
                            style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                        Spacer(Modifier.height(8.dp))
                        if (trustState == TrustManager.TrustState.GUEST_MODE) {
                            OutlinedButton(onClick = { TrustManager.cancelGuestMode() }) { Text("End guest mode") }
                        } else {
                            FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                                listOf(15, 30, 60).forEach { m ->
                                    OutlinedButton(onClick = {
                                        ownerCheck.run("Turn on guest mode?", "turn on guest mode") {
                                            if (!enabled) { enabled = true; BehavioralCollector.setEnabled(context, true) }
                                            TrustManager.enableGuestMode(m)
                                        }
                                    }) { Text("$m min") }
                                }
                            }
                        }
                    }
                }
            }

            item {
                Card(Modifier.fillMaxWidth()) {
                    Column(Modifier.padding(16.dp)) {
                        Text("Response settings", modifier = Modifier.asHeading(), style = MaterialTheme.typography.titleMedium)
                        Spacer(Modifier.height(8.dp))
                        // The slider moves freely; a weaker setting counts only once the owner confirmed it.
                        var strict by remember(sensitivity) { mutableFloatStateOf(sensitivity) }
                        Text("Strictness: ${(strict * 100).toInt()}%", style = MaterialTheme.typography.bodyMedium)
                        Slider(value = strict, onValueChange = { strict = it }, onValueChangeFinished = {
                            val wanted = strict
                            if (app.vigil.security.guardian.GateRules.weakerBehavior(sensitivity, wanted, 0, 0))
                                ownerCheck.run("Make behavior checks less strict?", "make behavior checks less strict", refused = { strict = sensitivity }) { BehavioralEngine.setSensitivity(wanted) }
                            else BehavioralEngine.setSensitivity(wanted)
                        }, modifier = Modifier.spoken("Strictness", "${(strict * 100).toInt()}%"))
                        Text("Higher is stricter: more false alarms, fewer missed strangers.",
                            style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)

                        Spacer(Modifier.height(10.dp))
                        var challengeDelay by remember { mutableFloatStateOf(TrustManager.challengeDelaySec.toFloat()) }
                        Text("Ask me to verify after ${challengeDelay.toInt()} s of unfamiliar use", style = MaterialTheme.typography.bodyMedium)
                        Slider(
                            value = challengeDelay, onValueChange = { challengeDelay = it },
                            onValueChangeFinished = {
                                val wanted = challengeDelay.toInt()
                                fun set() {
                                    TrustManager.challengeDelaySec = wanted
                                    if (TrustManager.lockdownDelaySec <= TrustManager.challengeDelaySec) {
                                        TrustManager.lockdownDelaySec = TrustManager.challengeDelaySec + 30
                                    }
                                    TrustManager.saveSettings()
                                }
                                if (app.vigil.security.guardian.GateRules.weakerBehavior(0f, 0f, TrustManager.challengeDelaySec, wanted))
                                    ownerCheck.run("Wait longer before asking?", "make behavior checks less strict", refused = { challengeDelay = TrustManager.challengeDelaySec.toFloat() }) { set() }
                                else set()
                            },
                            valueRange = 10f..120f,
                            modifier = Modifier.spoken("Ask me to verify after", "${challengeDelay.toInt()} seconds")
                        )

                        fun response(on: Boolean, set: () -> Unit) = if (on) set() else ownerCheck.run("Turn off this response?", "make behavior checks less strict") { set() }
                        var lockVault by remember { mutableStateOf(TrustManager.tier1LockVault) }
                        SettingToggle("Lock the vault on unfamiliar use", lockVault) { v -> response(v) {
                            lockVault = v; TrustManager.tier1LockVault = v; TrustManager.saveSettings() }
                        }
                        var silentCapture by remember { mutableStateOf(TrustManager.tier1SilentCapture) }
                        SettingToggle("Take a front-camera photo (needs camera permission; Android only allows it while ShieldLark is on screen)", silentCapture) { v -> response(v) {
                            silentCapture = v; TrustManager.tier1SilentCapture = v; TrustManager.saveSettings() }
                        }
                        if (app.vigil.security.edition.Edition.FULL) {
                        var alertFamily by remember { mutableStateOf(TrustManager.tier3AlertFamily) }
                        SettingToggle("Text my emergency contacts on lockdown (needs SMS permission)", alertFamily) { v -> response(v) {
                            alertFamily = v; TrustManager.tier3AlertFamily = v; TrustManager.saveSettings() }
                        }
                        }
                        var lockdownCapture by remember { mutableStateOf(TrustManager.tier3CameraCapture) }
                        SettingToggle("Photo on lockdown", lockdownCapture) { v -> response(v) {
                            lockdownCapture = v; TrustManager.tier3CameraCapture = v; TrustManager.saveSettings() }
                        }

                        if (captureCount > 0) {
                            var showPhotos by remember { mutableStateOf(false) }
                            Spacer(Modifier.height(6.dp))
                            Row(verticalAlignment = Alignment.CenterVertically) {
                                Text("$captureCount encrypted photo(s) stored", style = MaterialTheme.typography.bodySmall, modifier = Modifier.weight(1f))
                                TextButton(onClick = { showPhotos = true }) { Text("View") }
                                TextButton(onClick = {
                                    ownerCheck.run("Delete these photos?", "delete these photos") {
                                        scope.launch {
                                            withContext(Dispatchers.IO) { TrustManager.deleteAllCaptures() }
                                            captureCount = 0
                                        }
                                    }
                                }) { Text("Delete all") }
                            }
                            if (showPhotos) IntruderPhotosDialog(ownerCheck, onDismiss = { showPhotos = false }, onCountChanged = { captureCount = it })
                        }
                    }
                }
            }

            if (history.isNotEmpty()) {
                item {
                    Card(Modifier.fillMaxWidth()) {
                        Column(Modifier.padding(16.dp)) {
                            Text("Recent trust changes", modifier = Modifier.asHeading(), style = MaterialTheme.typography.titleMedium)
                            Spacer(Modifier.height(6.dp))
                            history.takeLast(6).reversed().forEach { e ->
                                Text(
                                    "${DateFormat.getTimeInstance(DateFormat.SHORT).format(Date(e.timestamp))}  ${e.state.name.lowercase().replace('_', ' ')} (${e.profileName})",
                                    style = MaterialTheme.typography.bodySmall
                                )
                            }
                        }
                    }
                }
            }

            if (profiles.isNotEmpty()) {
                item {
                    TextButton(onClick = { showWipeAll = true }, modifier = Modifier.fillMaxWidth()) {
                        Text("Delete all behavioral data", color = MaterialTheme.colorScheme.error)
                    }
                }
            }
        }
    }

    if (showAddUser) {
        AddTrustedUserDialog(
            onDismiss = { showAddUser = false },
            onCreate = { name, restrictions ->
                showAddUser = false
                ownerCheck.run("Add this trusted user?", "add a trusted user") { runIo { ProfileStore.createProfile(name, ProfileType.TRUSTED, restrictions) } }
            }
        )
    }

    trainingProfileId?.let { id ->
        val profile = profiles.firstOrNull { it.id == id }
        if (profile == null) {
            trainingProfileId = null
        } else {
            TrainingDialog(profile = profile, onDone = {
                BehavioralEngine.stopTraining()
                if (!enabled) BehavioralEngine.stop()
                trainingProfileId = null
            })
        }
    }

    deleteTarget?.let { p ->
        AlertDialog(
            onDismissRequest = { deleteTarget = null },
            title = { Text("Delete ${p.name}?") },
            text = { Text("This removes the profile and everything learned about this person. It cannot be undone.") },
            confirmButton = {
                TextButton(onClick = {
                    deleteTarget = null
                    ownerCheck.run("Delete this profile?", "delete a profile") { runIo { ProfileStore.deleteProfile(p.id) } }
                }) { Text("Delete", color = MaterialTheme.colorScheme.error) }
            },
            dismissButton = { TextButton(onClick = { deleteTarget = null }) { Text("Cancel") } }
        )
    }

    resetTarget?.let { p ->
        AlertDialog(
            onDismissRequest = { resetTarget = null },
            title = { Text("Reset ${p.name}'s learning?") },
            text = { Text("All samples are erased and learning starts again from zero.") },
            confirmButton = {
                TextButton(onClick = {
                    resetTarget = null
                    ownerCheck.run("Reset this profile?", "reset a profile") { runIo { ProfileStore.resetProfile(p.id) } }
                }) { Text("Reset") }
            },
            dismissButton = { TextButton(onClick = { resetTarget = null }) { Text("Cancel") } }
        )
    }

    if (showWipeAll) {
        AlertDialog(
            onDismissRequest = { showWipeAll = false },
            title = { Text("Delete all behavioral data?") },
            text = { Text("Every profile, sample and captured input is erased. Behavioral authentication will have to be set up again.") },
            confirmButton = {
                TextButton(onClick = {
                    showWipeAll = false
                    ownerCheck.run("Delete all behavior data?", "delete all behavior data") {
                        enabled = false
                        BehavioralCollector.setEnabled(context, false)
                        runIo { ProfileStore.deleteAll(); BehavioralCollector.clearAll() }
                    }
                }) { Text("Delete everything", color = MaterialTheme.colorScheme.error) }
            },
            dismissButton = { TextButton(onClick = { showWipeAll = false }) { Text("Cancel") } }
        )
    }
}

private fun statusLine(
    enabled: Boolean,
    state: TrustManager.TrustState,
    owner: BehavioralProfile?,
    match: BehavioralEngine.MatchResult
): String = when {
    !enabled -> "Off. Turn it on to start learning how you use your phone."
    owner == null -> "On, but there is no profile yet. Create yours below."
    !owner.isReliable -> "Learning: ${owner.sampleCount} of ${BehavioralProfile.MIN_SAMPLES_RELIABLE} samples. Nobody is flagged until the profile is reliable."
    state == TrustManager.TrustState.GUEST_MODE -> "Guest mode is active."
    state == TrustManager.TrustState.LOCKDOWN -> "Lockdown: an unfamiliar user was detected."
    state == TrustManager.TrustState.CHALLENGE_SHOWN || state == TrustManager.TrustState.CHALLENGE_PENDING -> "Waiting for you to verify."
    state == TrustManager.TrustState.SOFT_SHIELD -> "Unfamiliar behavior detected. Soft shield is on."
    match.state == BehavioralEngine.MatchState.TRUSTED -> "A trusted user was recognized."
    match.state == BehavioralEngine.MatchState.OWNER -> "Recognized as you."
    else -> "Watching. A verdict appears after you touch or type."
}

@Composable
private fun SignalRow(label: String, count: Int, hint: String) {
    Row(Modifier.fillMaxWidth().padding(vertical = 3.dp), verticalAlignment = Alignment.CenterVertically) {
        Column(Modifier.weight(1f)) {
            Text(label, style = MaterialTheme.typography.bodyMedium)
            Text(hint, style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
        Text(count.toString(), style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.Bold,
            color = if (count > 0) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.onSurfaceVariant)
    }
}

@Composable
private fun SettingToggle(label: String, checked: Boolean, onChange: (Boolean) -> Unit) {
    Row(Modifier.fillMaxWidth().toggleRow(checked, onChange = onChange).padding(vertical = 4.dp), verticalAlignment = Alignment.CenterVertically) {
        Text(label, style = MaterialTheme.typography.bodyMedium, modifier = Modifier.weight(1f).padding(end = 8.dp))
        Switch(checked = checked, onCheckedChange = null)
    }
}

@Composable
private fun ProfileCard(
    profile: BehavioralProfile,
    score: Float?,
    isTraining: Boolean,
    onTrain: () -> Unit,
    onReset: () -> Unit,
    onDelete: (() -> Unit)?
) {
    Card(Modifier.fillMaxWidth()) {
        Column(Modifier.padding(16.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Column(Modifier.weight(1f)) {
                    Text(raw(profile.name), style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.Bold)
                    Text(
                        if (profile.type == ProfileType.OWNER) "Owner" else "Trusted user",
                        style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
                if (score != null && profile.sampleCount >= BehavioralEngine.MIN_SAMPLES_CLASSIFY) {
                    Surface(shape = RoundedCornerShape(6.dp), color = MaterialTheme.colorScheme.secondaryContainer) {
                        Text("match ${(score * 100).toInt()}%", modifier = Modifier.padding(horizontal = 8.dp, vertical = 2.dp),
                            style = MaterialTheme.typography.labelMedium)
                    }
                }
            }
            Spacer(Modifier.height(8.dp))
            LinearProgressIndicator(progress = { profile.learningProgress / 100f }, modifier = Modifier.fillMaxWidth())
            Spacer(Modifier.height(4.dp))
            Text(
                "${profile.sampleCount} samples (${profile.learningProgress}% of ${BehavioralProfile.MIN_SAMPLES_RELIABLE}). " +
                    if (profile.sampleCount < BehavioralEngine.MIN_SAMPLES_CLASSIFY)
                        "Needs ${BehavioralEngine.MIN_SAMPLES_CLASSIFY - profile.sampleCount} more before it can be matched."
                    else if (profile.isReliable) "Reliable." else "Matching, still improving.",
                style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant
            )
            if (profile.type == ProfileType.TRUSTED) {
                Text(
                    buildString {
                        append(if (profile.canAccessVault) "Vault: yes" else "Vault: no")
                        append("  |  ")
                        append(if (profile.canAccessSettings) "Settings: yes" else "Settings: no")
                        if (profile.contentFilterEnabled) append("  |  Website filter")
                    },
                    style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
            Spacer(Modifier.height(8.dp))
            FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                Button(onClick = onTrain, enabled = !isTraining) { Text("Train") }
                OutlinedButton(onClick = onReset) { Text("Reset") }
                if (onDelete != null) {
                    TextButton(onClick = onDelete) { Text("Delete", color = MaterialTheme.colorScheme.error) }
                }
            }
        }
    }
}

@Composable
private fun AddTrustedUserDialog(onDismiss: () -> Unit, onCreate: (String, ProfileRestrictions) -> Unit) {
    var name by remember { mutableStateOf("") }
    var vault by remember { mutableStateOf(false) }
    var settings by remember { mutableStateOf(false) }
    var filter by remember { mutableStateOf(true) }
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("Add trusted user") },
        text = {
            Column {
                Text("After creating the profile, hand the phone to this person for a short training session using Train.",
                    style = MaterialTheme.typography.bodySmall)
                Spacer(Modifier.height(8.dp))
                OutlinedTextField(value = name, onValueChange = { name = it.take(30) }, label = { Text("Name") }, singleLine = true,
                    modifier = Modifier.fillMaxWidth())
                SettingToggle("Can open the vault", vault) { vault = it }
                SettingToggle("Can change ShieldLark's settings", settings) { settings = it }
                SettingToggle("Filter websites while they use the phone", filter) { filter = it }
                Text("These apply as soon as ShieldLark recognizes them, and lift when it recognizes you or you verify with the phone's lock.",
                    style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
        },
        confirmButton = {
            TextButton(onClick = {
                onCreate(name.trim(), ProfileRestrictions(
                    contentFilterEnabled = filter,
                    canAccessVault = vault, canAccessSettings = settings
                ))
            }, enabled = name.isNotBlank()) { Text("Create") }
        },
        dismissButton = { TextButton(onClick = onDismiss) { Text("Cancel") } }
    )
}

/**
 * Training pad. Real touches in the window and typed characters are captured, and the engine adds a sample to this
 * profile for each active window. The progress bar is the profile's actual sample count.
 */
@Composable
private fun TrainingDialog(profile: BehavioralProfile, onDone: () -> Unit) {
    var typed by remember { mutableStateOf("") }
    var counts by remember { mutableStateOf(BehavioralCollector.snapshotCounts()) }
    LaunchedEffect(Unit) { while (true) { counts = BehavioralCollector.snapshotCounts(); delay(500) } }

    AlertDialog(
        onDismissRequest = {},
        title = { Text("Training: ${profile.name}") },
        text = {
            Column {
                Text(
                    "Use the phone naturally: type the sentence a few times, tap and swipe the list. " +
                        "A sample is added every few seconds while you are active.",
                    style = MaterialTheme.typography.bodySmall
                )
                Spacer(Modifier.height(8.dp))
                LinearProgressIndicator(progress = { profile.learningProgress / 100f }, modifier = Modifier.fillMaxWidth())
                Text(
                    "${profile.sampleCount} samples. " + when {
                        profile.sampleCount < BehavioralEngine.MIN_SAMPLES_CLASSIFY -> "Keep going until ${BehavioralEngine.MIN_SAMPLES_CLASSIFY}."
                        profile.isReliable -> "Reliable. You can stop."
                        else -> "Matching works; ${BehavioralProfile.MIN_SAMPLES_RELIABLE} makes it reliable."
                    },
                    style = MaterialTheme.typography.labelMedium
                )
                Text("Captured so far: ${counts.touch} touches, ${counts.typing} keystrokes",
                    style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                Spacer(Modifier.height(8.dp))
                Text(raw(PRACTICE_SENTENCE), style = MaterialTheme.typography.bodyMedium, fontWeight = FontWeight.Medium)
                OutlinedTextField(
                    value = typed,
                    onValueChange = { new ->
                        BehavioralCollector.recordTextInput(new.length, typed.length)
                        typed = new
                    },
                    label = { Text("Type here") },
                    modifier = Modifier.fillMaxWidth()
                )
                Spacer(Modifier.height(8.dp))
                LazyColumn(
                    modifier = Modifier.fillMaxWidth().heightIn(max = 140.dp)
                        .background(MaterialTheme.colorScheme.surfaceVariant, RoundedCornerShape(8.dp))
                ) {
                    items(40) { i ->
                        Text("Swipe or tap line ${i + 1}", modifier = Modifier.fillMaxWidth().padding(horizontal = 12.dp, vertical = 10.dp))
                    }
                }
            }
        },
        confirmButton = { TextButton(onClick = onDone) { Text(if (profile.sampleCount >= BehavioralEngine.MIN_SAMPLES_CLASSIFY) "Done" else "Stop for now") } }
    )
}

/** Front-camera photos taken when someone unfamiliar used the phone. Decrypted only in memory, only while shown here. */
@Composable
private fun IntruderPhotosDialog(ownerCheck: app.vigil.security.guardian.OwnerCheck, onDismiss: () -> Unit, onCountChanged: (Int) -> Unit) {
    val scope = rememberCoroutineScope()
    var names by remember { mutableStateOf<List<String>>(emptyList()) }
    val images = remember { mutableStateMapOf<String, androidx.compose.ui.graphics.ImageBitmap?>() }
    LaunchedEffect(Unit) {
        names = withContext(Dispatchers.IO) { runCatching { TrustManager.listCaptures() }.getOrDefault(emptyList()) }
        for (n in names.take(30)) images[n] = withContext(Dispatchers.IO) {
            runCatching {
                val bytes = TrustManager.readCapture(n) ?: return@runCatching null
                android.graphics.BitmapFactory.decodeByteArray(bytes, 0, bytes.size)?.asImageBitmap()
            }.getOrNull()
        }
    }
    fun whenTaken(name: String): String = runCatching {
        val d = java.text.SimpleDateFormat("yyyyMMdd_HHmmss", java.util.Locale.US).parse(name.removePrefix("capture_").removeSuffix(".enc"))!!
        java.text.SimpleDateFormat("MMM d, h:mm a", java.util.Locale.US).format(d)
    }.getOrDefault(name)
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("Photos of unfamiliar use") },
        text = {
            androidx.compose.foundation.lazy.LazyColumn(verticalArrangement = Arrangement.spacedBy(10.dp), modifier = Modifier.heightIn(max = 480.dp)) {
                if (names.isEmpty()) item { Text("No photos.", style = MaterialTheme.typography.bodySmall) }
                items(names.size) { i ->
                    val n = names[i]
                    Column {
                        val img = images[n]
                        if (img != null) androidx.compose.foundation.Image(img, contentDescription = tr("Photo taken ${whenTaken(n)}"), modifier = Modifier.fillMaxWidth().heightIn(max = 260.dp))
                        else Text(if (images.containsKey(n)) "This photo could not be opened." else "Opening…", style = MaterialTheme.typography.bodySmall)
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Text(whenTaken(n), style = MaterialTheme.typography.bodySmall, modifier = Modifier.weight(1f))
                            TextButton(onClick = {
                                ownerCheck.run("Delete these photos?", "delete these photos") { scope.launch {
                                    withContext(Dispatchers.IO) { TrustManager.deleteCapture(n) }
                                    names = names - n; images.remove(n); onCountChanged(names.size)
                                } }
                            }) { Text("Delete") }
                        }
                    }
                }
            }
        },
        confirmButton = { TextButton(onClick = onDismiss) { Text("Close") } }
    )
}
