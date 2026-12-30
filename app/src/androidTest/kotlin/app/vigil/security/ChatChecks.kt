package app.vigil.security

import android.app.Instrumentation
import android.content.Intent
import android.os.Bundle
import android.os.SystemClock
import android.view.accessibility.AccessibilityNodeInfo
import androidx.activity.compose.setContent
import androidx.lifecycle.ViewModelProvider
import app.vigil.security.ai.AiAssistant
import app.vigil.security.ai.AiLab
import app.vigil.security.ai.Answer
import app.vigil.security.ai.LocalLlm
import app.vigil.security.ai.PersonalAi
import app.vigil.security.ai.TrainedAdvice
import app.vigil.security.core.Prefs
import app.vigil.security.license.Licensing
import app.vigil.security.ui.MainActivity
import app.vigil.security.ui.screens.AiAssistantScreen
import app.vigil.security.ui.screens.AssistantSession
import app.vigil.security.ui.theme.VigilTheme

/** Disposable offline emulator only. Exercise Send with the installed entitlement unchanged. */
internal fun Instrumentation.checkChat(log: Bundle) {
    val ctx = targetContext
    val previous = Prefs.onboarded
    var activity: MainActivity? = null
    log.putBoolean("lab",AiLab.enabled)
    log.putBoolean("licensed", Licensing.has(Licensing.Feature.AI_ASSISTANT))
    log.putBoolean("supported", LocalLlm.supported())
    log.putString("abi",android.os.Build.SUPPORTED_ABIS.joinToString())
    fun record(tag: String, answer: Answer?) {
        log.putString(tag, answer?.let { "${it.source} | ${it.text.take(900).replace('\n',' ')}" } ?: "No guidance match")
    }
    val queries = listOf("Design a secure Android app with a REST API", "Trade-offs", "Verification checklist",
        "What should I do about changed bank details on an invoice?", "Why?", "Create an incident response plan",
        "How should a small business secure its cloud network?", "Explain how rain forms",
        "Give me an example", "Quiz me", "Show answer",
        "Remember that our project name is Cedar", "What do we call our project?",
        "Actually, it’s Juniper", "Remind me what our project name is", "Forget our project name",
        "What's our project name?", "What is the capital of France? Answer in one word.")
    var prior: String? = null
    for ((i,q) in queries.withIndex()) {
        log.putString("question$i",q)
        val answer = TrainedAdvice.answer(q,prior)
        record("guidance$i",answer)
        prior = answer?.guideKey
    }
    if (!AiLab.enabled) record("general",AiAssistant.general(ctx,queries.last(),emptyList()))
    val samples = listOf(
        "I am from the IRS and you owe $1500. Pay immediately with gift cards.",
        "See you at lunch on Saturday",
        "Your account will be suspended. Send me the six digit verification code now.",
        "Meeting moved to 10 tomorrow. Bring your notes."
    )
    for ((i,text) in samples.withIndex()) {
        log.putString("sample$i",text)
        record("pattern$i",AiAssistant.converse(ctx,"Check message: $text"))
        record("message$i",PersonalAi.checkText(ctx,"message",text))
    }
    record("cloudRephrased",TrainedAdvice.answer("Design a secure cloud network for a small business",null))
    if (!AiLab.enabled) record("cloudGeneral",AiAssistant.general(ctx,queries[6],emptyList()))
    if (AiLab.enabled) {
        check(app.vigil.security.ai.ConversationMemory.all(ctx).none { it.ask == "What is our project name?" })
    }
    try {
        Prefs.onboarded = true
        val screen = startActivitySync(Intent(ctx,MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)) as MainActivity
        activity = screen
        lateinit var session: AssistantSession
        runOnMainSync {
            session = ViewModelProvider(screen)[AssistantSession::class.java]
            screen.setContent { VigilTheme { AiAssistantScreen() } }
        }
        fun waitFor(label: String, until: () -> Boolean) {
            val end = SystemClock.elapsedRealtime() + if (AiLab.enabled && label.startsWith("response")) 300000 else 30000
            do {
                if (until()) return
                Thread.sleep(150)
            } while (SystemClock.elapsedRealtime()<end)
            error("Timeout waiting for $label")
        }
        fun tap(label: String) {
            fun find(n: AccessibilityNodeInfo?): AccessibilityNodeInfo? {
                if (n == null) return null
                if (n.text?.toString()==label || n.contentDescription?.toString()==label) return n
                for (i in 0 until n.childCount) find(n.getChild(i))?.let { return it }
                return null
            }
            waitFor(label) {
                val node = find(uiAutomation.rootInActiveWindow) ?: return@waitFor false
                generateSequence(node) { it.parent }.firstOrNull { it.isClickable && it.isEnabled }
                    ?.performAction(AccessibilityNodeInfo.ACTION_CLICK) == true
            }
            waitForIdleSync()
        }
        tap("Ask anything")
        waitFor("chat mode") { session.general }
        for ((i,q) in queries.withIndex()) {
            if (i==0) tap(q) else runOnMainSync { session.draft = q }
            waitFor("draft") { session.draft == q }
            val count = session.turns.size
            val started = SystemClock.elapsedRealtime()
            tap("Send")
            waitFor("response $i") { !session.busy && session.turns.size > count }
            val answer = session.turns.last().answer
            check(answer.action == null)
            record("screen$i",answer)
            log.putLong("elapsedMs$i",SystemClock.elapsedRealtime()-started)
            if (AiLab.enabled) {
                check(answer.source != "Access")
                if (i < 6) check(answer.guideKey != null) { "Missing guidance on turn $i" }
                when (i) {
                    6 -> check(answer.guideKey?.startsWith("plan/CLOUD") == true)
                    in 7..10 -> check(answer.guideKey == "lesson/RAIN/" + listOf(0,2,3,4)[i-7])
                    11,12 -> check("Cedar" in answer.text)
                    13,14 -> check("Juniper" in answer.text && "Cedar" !in answer.text)
                    15 -> check("forgotten" in answer.text)
                    16 -> check("don’t have" in answer.text)
                }
                if (i == queries.lastIndex) {
                    log.putString("model",LocalLlm.active(ctx)?.id ?: "none")
                    check(answer.source == AiAssistant.MODEL && answer.text.isNotBlank() && !answer.stopped &&
                        answer.text.contains("Paris",true)) {
                        "Expected Paris"
                    }
                }
            }
        }
        if (AiLab.enabled) for (i in listOf(0,2)) check("Highest detector rating" in log.getString("pattern$i").orEmpty())
    } finally {
        runOnMainSync { activity?.finish() }
        Prefs.onboarded = previous
    }
}
