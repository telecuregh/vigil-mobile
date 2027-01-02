package app.vigil.security

import android.app.Instrumentation
import android.os.Bundle
import android.view.accessibility.AccessibilityNodeInfo
import androidx.activity.compose.setContent
import app.vigil.security.callerid.CallerId
import app.vigil.security.knowledge.PhoneFacts
import app.vigil.security.ui.MainActivity
import app.vigil.security.ui.screens.CallerIdScreen
import app.vigil.security.ui.theme.VigilTheme
import java.io.File

/** Test on an isolated offline phone with reported numbers from the same public FCC export.
 * Never print a number, place a call, or submit a report. */
internal fun Instrumentation.checkUsCaller(r: PhoneRobot, activity: MainActivity, log: Bundle) {
    val input = File(targetContext.cacheDir,"voice-test")
    val number = try {
        input.readLines().first { n ->
            n.matches(Regex("""\+1\d{10}""")) &&
                CallerId.review(targetContext,n)?.local?.callReport?.headline == "Robocall reported"
        }
    } finally { input.delete() }
    val review = checkNotNull(CallerId.review(targetContext,number))
    check(review.info.name == null && review.local.callReport?.caution == true)
    check(review.local.severity == app.vigil.security.core.Severity.MEDIUM)
    val answer = PhoneFacts.number(targetContext,number).text
    check("Robocall reported" in answer && "FCC complaints" in answer)
    runOnMainSync { activity.setContent { VigilTheme { CallerIdScreen() } } }
    r.waitFor("Phone number")
    fun enter(value: String) {
        val control = r.nodes().first { it.isEditable }
        check(control.performAction(AccessibilityNodeInfo.ACTION_SET_TEXT, Bundle().apply {
            putCharSequence(AccessibilityNodeInfo.ACTION_ARGUMENT_SET_TEXT_CHARSEQUENCE,value)
        }))
        waitForIdleSync()
        Thread.sleep(600)
    }
    enter(number)
    r.waitFor("Robocall reported")
    check(r.nodes().any { r.label(it).contains("FCC complaints") })
    check(r.nodes().none { r.label(it) == "Unknown caller" })
    r.tap("Check public reports")
    r.waitFor("Check public reports?")
    r.tap("Cancel")
    r.tap("Check public reports")
    r.tap("Check now")
    r.waitFor("Public reports unavailable. Try again.",15000)
    r.waitFor("Robocall reported")
    enter("+12025550144")
    r.waitFor("Unknown caller")
    r.waitFor("No scam or marketing evidence found on this phone.")
    check(r.nodes().none { r.label(it).contains("FCC complaints") || r.label(it) == "Robocall reported" })
    log.putString("usCaller","FCC exact match, offline AI, consent, failure and stale-result clearing passed")
}
