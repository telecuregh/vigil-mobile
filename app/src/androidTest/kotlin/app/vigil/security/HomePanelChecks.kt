package app.vigil.security

import android.os.Bundle
import android.os.SystemClock
import androidx.compose.material3.Text
import androidx.compose.runtime.*
import app.vigil.security.core.EventKind
import app.vigil.security.core.SecurityEvent
import app.vigil.security.core.Severity
import app.vigil.security.deepfake.CallAudioService
import app.vigil.security.traffic.*
import app.vigil.security.ui.screens.HomeTrafficCard
import app.vigil.security.ui.screens.ThreatCardBody
import app.vigil.security.ui.screens.VoiceMeter

/** Exercise states with structured test inputs only. No saved events, conversations, network or audio. */
@Composable
internal fun HomePanelFixture(page: String) {
    var result by remember { mutableStateOf("") }
    if (result.isNotEmpty()) {
        Text(result)
        return
    }
    when (page) {
        "panel-warning" -> {
            val event = remember { SecurityEvent(17L, System.currentTimeMillis(), EventKind.SMS,
                Severity.HIGH, "PRIVATE_TITLE", "PRIVATE_DETAIL", "PRIVATE_SOURCE", tags = listOf("reason:code")) }
            ThreatCardBody(event, { result = "Review " + event.id }, { result = "Closed" })
        }
        "panel-voice" -> {
            val panel = remember {
                CallAudioService.LiveState(true, "Waiting for audible speech…", SystemClock.elapsedRealtime() + 60_000,
                    listOf(0f, .1f, .45f, .2f, .1f))
            }
            VoiceMeter(panel) { result = "Stopped" }
        }
        "panel-network" -> {
            val change = RateFlag(true, false, 450_000, 5, 10_000, 100)
            val finding = TrafficFinding(FindingType.RATE, change.title, 0, 100, owner = "PRIVATE_PACKAGE", signal = change)
            HomeTrafficCard(LiveReading(phone = TrafficSample(perSecond = Bytes(12, 500_000)), flag = change,
                findings = listOf(finding)), compact = true) { result = "Investigate" }
        }
    }
}

internal fun PhoneRobot.checkHomePanels(log: Bundle) {
    fun noLeaks() = check(nodes().none { "PRIVATE_" in label(it) })
    check(!CallAudioService.state.value.active)
    show("panel-warning")
    waitFor("Suspicious code request")
    noLeaks()
    tap("Review warning")
    waitFor("Review 17")
    show("panel-warning")
    tap("Dismiss")
    waitFor("Closed")
    show("panel-voice")
    waitFor("Checking for scam signals")
    tap("Stop voice check")
    waitFor("Stopped")
    check(!CallAudioService.state.value.active)
    show("panel-network")
    waitFor("Upload spike")
    noLeaks()
    tap("Upload spike")
    waitFor("Investigate")
    log.putString("panels","Warning privacy, review, dismiss, voice stop and spike drill-down passed")
}
