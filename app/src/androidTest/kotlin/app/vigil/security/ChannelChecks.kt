package app.vigil.security

import android.app.Instrumentation
import android.content.Intent
import android.os.Bundle
import android.view.accessibility.AccessibilityNodeInfo
import app.vigil.security.ai.CaseDialogue
import app.vigil.security.core.*
import app.vigil.security.incident.ChannelContext
import app.vigil.security.incident.IncidentCorrelationEngine
import app.vigil.security.ui.MainActivity
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.flow.first

/** Disposable debug emulator only. Exercise the real event log, case store, speech text and screen. */
internal fun Instrumentation.checkChannels(log: Bundle) {
    check(targetContext.packageName.endsWith(".debug") && android.os.Build.HARDWARE.startsWith("ranchu"))
    val old = Prefs.onboarded
    var screen: MainActivity? = null
    try {
        Prefs.onboarded = true
        val site = "url:vendor-payment.example.test"
        val email = EventLog.add(EventKind.EMAIL, Severity.HIGH, "Test invoice", "Synthetic warning", "test@example.test", 0.9f, listOf(site))
        Thread.sleep(100)
        val chat = EventLog.add(EventKind.MESSAGE, Severity.HIGH, "Test follow-up", "Synthetic warning", "Example", 0.9f,
            listOf(site,checkNotNull(ChannelContext.tag("com.whatsapp")),"reason:bankchange"))
        val stories = runBlocking {
            kotlinx.coroutines.withTimeout(15_000L) {
                IncidentCorrelationEngine.stories.first { list ->
                    list.any { email.id in it.eventIds } && list.any { chat.id in it.eventIds }
                }
            }
        }
        val answer = CaseDialogue.answer(CaseDialogue.Intent.CHANNELS,null,stories,System.currentTimeMillis())
        check(answer.spoken.orEmpty().contains("Email came first, then WhatsApp") && !answer.text.contains("example.test"))
        log.putString("localComparison","passed")
        screen = startActivitySync(Intent(targetContext, MainActivity::class.java)
            .putExtra("route","incidents").addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)) as MainActivity
        fun text(node: AccessibilityNodeInfo?): String = if (node == null) "" else node.text.toString() +
            (0 until node.childCount).joinToString { text(node.getChild(it)) }
        repeat(100) {
            Thread.sleep(300)
            val shown = text(uiAutomation.rootInActiveWindow)
            if ("Across your channels" in shown && "payment details" in shown && "Email came first" in shown) {
                log.putString("channelCard","passed")
                return
            }
        }
        error("Missing channel comparison on Attack stories")
    } finally {
        runOnMainSync { screen?.finish() }
        Prefs.onboarded = old
    }
}
