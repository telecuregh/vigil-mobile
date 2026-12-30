package app.vigil.security.remote

import app.vigil.security.remote.RemoteHelpRules.Field
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class RemoteHelpRulesTest {
    private val day = 86_400_000L
    private val t0 = 1_800_000_000_000L

    @Test fun viewOnlySessionsNeverAct() {
        assertFalse(RemoteHelpRules.mayAct(control = false))
        assertTrue(RemoteHelpRules.mayAct(control = true))
    }

    @Test fun everyPasswordInputTypeIsRecognized() {
        assertTrue(RemoteHelpRules.isPasswordInputType(0x81))     // text | password
        assertTrue(RemoteHelpRules.isPasswordInputType(0x91))     // text | visible password
        assertTrue(RemoteHelpRules.isPasswordInputType(0xe1))     // text | web password
        assertTrue(RemoteHelpRules.isPasswordInputType(0x12))     // number | password (PIN)
        assertTrue(RemoteHelpRules.isPasswordInputType(0x80081))  // password with extra flags (no suggestions)
        assertFalse(RemoteHelpRules.isPasswordInputType(0x1))     // plain text
        assertFalse(RemoteHelpRules.isPasswordInputType(0x21))    // e-mail address
        assertFalse(RemoteHelpRules.isPasswordInputType(0x2))     // plain number
        assertFalse(RemoteHelpRules.isPasswordInputType(0x3))     // phone number
        assertFalse(RemoteHelpRules.isPasswordInputType(0x0))
    }

    private val normalDump = """
        Input method client state for IInputMethodClient:
          mServedView=androidx.appcompat.widget.AppCompatEditText{1a2b3c}
          mCurrentEditorInfo: inputType=0x80001 imeOptions=0x12000003 privateImeOptions=null
        Current Input Method Manager state:
          mCurMethodId=com.google.android.inputmethod.latin/com.android.inputmethod.latin.LatinIME
          mShowRequested=true mShowExplicitlyRequested=false mShowForced=false mInputShown=true
        Input method service state for com.android.inputmethod.latin.LatinIME:
          mInputEditorInfo: inputType=0x80001 imeOptions=0x12000003
    """.trimIndent()
    private val passwordDump = normalDump.replace("inputType=0x80001", "inputType=0x81")

    @Test fun theFocusedFieldIsReadFromTheInputMethodDump() {
        assertEquals(Field.NORMAL, RemoteHelpRules.focusedField(normalDump))
        assertEquals(Field.PASSWORD, RemoteHelpRules.focusedField(passwordDump))
        // The app says "normal" but the keyboard still reports a password field: treated as a password field.
        assertEquals(Field.PASSWORD, RemoteHelpRules.focusedField(normalDump.replaceFirst("inputType=0x80001", "inputType=0x81")))
        assertEquals(Field.PASSWORD, RemoteHelpRules.focusedField("mInputEditorInfo: inputType=0x12 imeOptions=0x0"))
        // Nothing readable, or no text field at all: unknown, which means "do not type".
        assertEquals(Field.UNKNOWN, RemoteHelpRules.focusedField(null))
        assertEquals(Field.UNKNOWN, RemoteHelpRules.focusedField(""))
        assertEquals(Field.UNKNOWN, RemoteHelpRules.focusedField("Permission Denial: can't dump input_method"))
        assertEquals(Field.UNKNOWN, RemoteHelpRules.focusedField("mInputEditorInfo: inputType=0x0 imeOptions=0x0"))
    }

    @Test fun typingIsOnlyAllowedIntoAFieldKnownNotToBeAPassword() {
        assertTrue(RemoteHelpRules.mayType(Field.NORMAL))
        assertFalse(RemoteHelpRules.mayType(Field.PASSWORD))
        assertFalse(RemoteHelpRules.mayType(Field.UNKNOWN))
    }

    @Test fun theKeyboardCannotBeTappedWhileAPasswordFieldHasTheCursor() {
        assertEquals(true, RemoteHelpRules.keyboardShown(normalDump))
        assertEquals(false, RemoteHelpRules.keyboardShown(normalDump.replace("mInputShown=true", "mInputShown=false")))
        assertNull(RemoteHelpRules.keyboardShown("nothing useful"))
        // Accessibility knows where the keyboard is: only touches on it are refused.
        assertFalse(RemoteHelpRules.mayTouch(Field.PASSWORD, keyboardShown = true, onKeyboard = true))
        assertTrue(RemoteHelpRules.mayTouch(Field.PASSWORD, keyboardShown = true, onKeyboard = false))
        // Shizuku does not know where the keyboard is: every touch is refused while it is up, or might be.
        assertFalse(RemoteHelpRules.mayTouch(Field.PASSWORD, keyboardShown = true, onKeyboard = null))
        assertFalse(RemoteHelpRules.mayTouch(Field.PASSWORD, keyboardShown = null, onKeyboard = null))
        assertTrue(RemoteHelpRules.mayTouch(Field.PASSWORD, keyboardShown = false, onKeyboard = null))
        // Any other field: touches are fine, keyboard or not.
        assertTrue(RemoteHelpRules.mayTouch(Field.NORMAL, keyboardShown = true, onKeyboard = true))
        assertTrue(RemoteHelpRules.mayTouch(Field.UNKNOWN, keyboardShown = null, onKeyboard = null))
    }

    // ---- R2 M2: through Shizuku every touch is judged on a report taken for that touch ------------------------------
    private val hiddenPasswordDump = passwordDump.replace("mInputShown=true", "mInputShown=false")
    private val noFieldDump = normalDump.replace("inputType=0x80001", "inputType=0x0").replace("mInputShown=true", "mInputShown=false")
    private val long = 60_000L

    @Test fun aTouchThroughShizukuIsRefusedWhileAPasswordKeyboardIsUp() {
        assertEquals(RemoteHelpRules.BlindTouch.ALLOW, RemoteHelpRules.blindTouch(normalDump, long))
        assertEquals(RemoteHelpRules.BlindTouch.ALLOW, RemoteHelpRules.blindTouch(noFieldDump, long))
        assertEquals(RemoteHelpRules.BlindTouch.REFUSE, RemoteHelpRules.blindTouch(passwordDump, long))
        // The report does not say whether the keyboard is up: it might be.
        assertEquals(RemoteHelpRules.BlindTouch.REFUSE, RemoteHelpRules.blindTouch("mInputEditorInfo: inputType=0x81", long))
        // Password field with the keyboard down and nothing touched for a while: other buttons on the screen can be tapped.
        assertEquals(RemoteHelpRules.BlindTouch.ALLOW, RemoteHelpRules.blindTouch(hiddenPasswordDump, long))
    }

    @Test fun theReportFromBeforeTheLastTouchIsNeverTheAnswer() {
        // The reviewer's steps: nothing has the cursor, the helper taps a password field, the keyboard opens, more taps follow.
        // Tap 1 is judged on the report from before it: no field, allowed. That is the tap that opens the keyboard.
        assertEquals(RemoteHelpRules.BlindTouch.ALLOW, RemoteHelpRules.blindTouch(noFieldDump, long))
        // Tap 2, a moment later. The old code reused tap 1's report for a second and let it through. On a fresh report:
        assertEquals(RemoteHelpRules.BlindTouch.REFUSE, RemoteHelpRules.blindTouch(passwordDump, 150))
        // ... and if the keyboard is still on its way up (cursor already in the field, keyboard not reported yet), Vigil
        // does not trust "keyboard is down": it looks again after the keyboard has had time to appear.
        assertEquals(RemoteHelpRules.BlindTouch.LOOK_AGAIN, RemoteHelpRules.blindTouch(hiddenPasswordDump, 150))
        assertEquals(RemoteHelpRules.BlindTouch.LOOK_AGAIN, RemoteHelpRules.blindTouch(hiddenPasswordDump, RemoteHelpRules.KEYBOARD_SETTLE_MS - 1))
        assertEquals(RemoteHelpRules.BlindTouch.REFUSE, RemoteHelpRules.blindTouch(passwordDump, RemoteHelpRules.KEYBOARD_SETTLE_MS))
        // Back hides the keyboard; the next tap on the field brings it up again and the tap after that is refused again.
        assertEquals(RemoteHelpRules.BlindTouch.ALLOW, RemoteHelpRules.blindTouch(hiddenPasswordDump, RemoteHelpRules.KEYBOARD_SETTLE_MS))
        assertEquals(RemoteHelpRules.BlindTouch.REFUSE, RemoteHelpRules.blindTouch(passwordDump, 400))
    }

    @Test fun withoutAReadableReportATouchIsNotCarriedOut() {
        assertEquals(RemoteHelpRules.BlindTouch.REFUSE, RemoteHelpRules.blindTouch(null, long))
        assertEquals(RemoteHelpRules.BlindTouch.REFUSE, RemoteHelpRules.blindTouch("  ", long))
        // A keyboard is up but the report names no field: it may be a password field.
        assertEquals(RemoteHelpRules.BlindTouch.REFUSE, RemoteHelpRules.blindTouch("mShowRequested=true mInputShown=true", long))
        // Text that is not a report at all (it says nothing about a field or the keyboard) counts as no report.
        assertEquals(RemoteHelpRules.BlindTouch.REFUSE, RemoteHelpRules.blindTouch("Permission Denial: can't dump input_method", long))
        // No field named, and the report says the keyboard is down: nothing is being typed, so the touch is fine.
        assertEquals(RemoteHelpRules.BlindTouch.ALLOW, RemoteHelpRules.blindTouch("mShowRequested=false mInputShown=false", long))
    }

    @Test fun theNextReportWaitsForTheLastTouchToTakeEffect() {
        assertEquals(RemoteHelpRules.REPORT_GAP_MS, RemoteHelpRules.reportDelay(0))
        assertEquals(RemoteHelpRules.REPORT_GAP_MS - 100, RemoteHelpRules.reportDelay(100))
        assertEquals(0L, RemoteHelpRules.reportDelay(RemoteHelpRules.REPORT_GAP_MS))
        assertEquals(0L, RemoteHelpRules.reportDelay(Long.MAX_VALUE))            // nothing was touched yet
        assertEquals(RemoteHelpRules.REPORT_GAP_MS, RemoteHelpRules.reportDelay(-5_000))   // clock moved back
    }

    // ---- R2 M1: the "someone is connected" notice must really be there ------------------------------------------------
    @Test fun theSessionGoesOnOnlyWhileItsNoticeIsShowing() {
        val ok = RemoteHelpRules.checkNotice(notificationsOn = true, alertsChannelOn = true, noticeShowing = true, postedAgainBefore = false)
        assertEquals(RemoteHelpRules.NoticeStep.CONTINUE, ok.step); assertNull(ok.why)
        // Still fine after one repair earlier in the session.
        assertEquals(RemoteHelpRules.NoticeStep.CONTINUE, RemoteHelpRules.checkNotice(true, true, noticeShowing = true, postedAgainBefore = true).step)
    }

    @Test fun aNoticeThatWasSwipedAwayIsPutBackOnceThenTheSessionEnds() {
        val first = RemoteHelpRules.checkNotice(true, true, noticeShowing = false, postedAgainBefore = false)
        assertEquals(RemoteHelpRules.NoticeStep.POST_AGAIN, first.step)
        val second = RemoteHelpRules.checkNotice(true, true, noticeShowing = false, postedAgainBefore = true)
        assertEquals(RemoteHelpRules.NoticeStep.END, second.step)
        assertTrue(second.why!!.contains("removed from this phone twice"))
    }

    @Test fun switchingNotificationsOrTheAlertsKindOffEndsTheSession() {
        val app = RemoteHelpRules.checkNotice(notificationsOn = false, alertsChannelOn = true, noticeShowing = true, postedAgainBefore = false)
        assertEquals(RemoteHelpRules.NoticeStep.END, app.step); assertTrue(app.why!!.contains("notifications were switched off"))
        // Only the "Security alerts" kind is off: Android still says notifications are on, but the notice cannot show.
        val kind = RemoteHelpRules.checkNotice(notificationsOn = true, alertsChannelOn = false, noticeShowing = false, postedAgainBefore = false)
        assertEquals(RemoteHelpRules.NoticeStep.END, kind.step); assertTrue(kind.why!!.contains("Security alerts"))
    }

    @Test fun aSessionDoesNotStartWhenTheAlertsKindIsOff() {
        val list = RemoteHelpRules.approve(emptyList(), 7, "Work phone", control = true, now = t0)
        val d = RemoteHelpRules.decideUnattended(list, 7, true, canShowNotice = true, now = t0 + day, alertsChannelOn = false)
        assertFalse(d.start); assertTrue(d.why!!.contains("Security alerts"))
        assertTrue(RemoteHelpRules.decideUnattended(list, 7, true, canShowNotice = true, now = t0 + day, alertsChannelOn = true).start)
    }

    // ---- R2 m4: the level shown and confirmed comes from this phone, not from the server ------------------------------
    @Test fun confirmingAgainNeverTakesTheLevelFromTheServer() {
        val viewOnly = RemoteHelpRules.Approval(7, "Work phone", control = false, approvedAt = t0)
        val withControl = viewOnly.copy(control = true)
        // Nothing stored on this phone (for example after the update): confirming gives view only, whatever the server says.
        assertFalse(RemoteHelpRules.confirmControl(null))
        assertFalse(RemoteHelpRules.confirmControl(viewOnly))
        assertTrue(RemoteHelpRules.confirmControl(withControl))
        // One tap renews only an approval that is still in force; otherwise the owner sees the question first.
        assertTrue(RemoteHelpRules.confirmNeedsQuestion(null, t0))
        assertFalse(RemoteHelpRules.confirmNeedsQuestion(withControl, t0 + day))
        assertTrue(RemoteHelpRules.confirmNeedsQuestion(withControl, t0 + 31 * day))
    }

    @Test fun theScreenShowsTheLowerOfTheTwoLevels() {
        val viewOnly = RemoteHelpRules.Approval(7, "Work phone", control = false, approvedAt = t0)
        val withControl = viewOnly.copy(control = true)
        assertTrue(RemoteHelpRules.shownControl(serverControl = true, local = withControl, now = t0 + day))
        assertFalse(RemoteHelpRules.shownControl(serverControl = true, local = viewOnly, now = t0 + day))    // server says more than the phone
        assertFalse(RemoteHelpRules.shownControl(serverControl = false, local = withControl, now = t0 + day)) // phone says more than the server
        assertFalse(RemoteHelpRules.shownControl(serverControl = true, local = null, now = t0 + day))         // never approved here
        assertFalse(RemoteHelpRules.shownControl(serverControl = true, local = withControl, now = t0 + 31 * day)) // run out here
    }

    @Test fun anUnattendedConnectionNeedsAnApprovalGivenOnThisPhone() {
        var list = emptyList<RemoteHelpRules.Approval>()
        // Never approved here, although the server says it is allowed.
        var d = RemoteHelpRules.decideUnattended(list, helperId = 7, serverControl = true, canShowNotice = true, now = t0)
        assertFalse(d.start); assertTrue(d.why!!.contains("not approved here"))
        // An older server that does not say who is connecting.
        assertFalse(RemoteHelpRules.decideUnattended(list, helperId = null, serverControl = true, canShowNotice = true, now = t0).start)
        // Approved for viewing only: starts, but never with control, whatever the server offers.
        list = RemoteHelpRules.approve(list, 7, "Work phone", control = false, now = t0)
        d = RemoteHelpRules.decideUnattended(list, 7, serverControl = true, canShowNotice = true, now = t0 + day)
        assertTrue(d.start); assertFalse(d.control)
        // A different phone is still refused.
        assertFalse(RemoteHelpRules.decideUnattended(list, 8, serverControl = false, canShowNotice = true, now = t0 + day).start)
        // Approved for control: control only when the server agrees too.
        list = RemoteHelpRules.approve(list, 7, "Work phone", control = true, now = t0)
        assertTrue(RemoteHelpRules.decideUnattended(list, 7, serverControl = true, canShowNotice = true, now = t0 + day).control)
        assertFalse(RemoteHelpRules.decideUnattended(list, 7, serverControl = false, canShowNotice = true, now = t0 + day).control)
        assertEquals(1, list.size)
    }

    @Test fun approvalsEndAfterThirtyDaysUnlessConfirmedAgain() {
        var list = RemoteHelpRules.approve(emptyList(), 7, "Work phone", control = true, now = t0)
        assertTrue(RemoteHelpRules.decideUnattended(list, 7, true, true, t0 + 29 * day).start)
        val late = RemoteHelpRules.decideUnattended(list, 7, true, true, t0 + 30 * day + 1)
        assertFalse(late.start); assertTrue(late.why!!.contains("30 days"))
        // Confirming again restarts the 30 days.
        list = RemoteHelpRules.approve(list, 7, "Work phone", control = true, now = t0 + 31 * day)
        assertTrue(RemoteHelpRules.decideUnattended(list, 7, true, true, t0 + 45 * day).start)
        assertEquals(t0 + 61 * day, list.single().expiresAt)
        // A clock set far back does not make an approval valid "before it was given".
        assertFalse(RemoteHelpRules.decideUnattended(list, 7, true, true, t0).start)
        // Switched off: gone.
        assertFalse(RemoteHelpRules.decideUnattended(RemoteHelpRules.revoke(list, 7), 7, true, true, t0 + 45 * day).start)
    }

    @Test fun noNoticeNoUnattendedConnection() {
        val list = RemoteHelpRules.approve(emptyList(), 7, "Work phone", control = true, now = t0)
        val d = RemoteHelpRules.decideUnattended(list, 7, true, canShowNotice = false, now = t0 + day)
        assertFalse(d.start); assertTrue(d.why!!.contains("notifications"))
    }

    @Test fun theListSurvivesBeingSavedAndBadDataMeansNobodyIsApproved() {
        val list = RemoteHelpRules.approve(RemoteHelpRules.approve(emptyList(), 7, "Work phone", true, t0), 9, "Tablet", false, t0 + 5)
        assertEquals(list, RemoteHelpRules.decodeApprovals(RemoteHelpRules.encodeApprovals(list)))
        assertTrue(RemoteHelpRules.decodeApprovals(null).isEmpty())
        assertTrue(RemoteHelpRules.decodeApprovals("not json").isEmpty())
        assertTrue(RemoteHelpRules.decodeApprovals("{\"helperId\":7}").isEmpty())
    }

    @Test fun aPasswordStaysOneAfterShowPassword() {
        val fields = RemoteHelpRules.PasswordFields<String>()
        assertFalse(fields.isPassword("name", hidden = false, inputType = 0x1))
        assertTrue("visible, by its type", fields.isPassword("a", hidden = false, inputType = 0x91)); assertTrue(fields.isPassword("web", false, 0xe1))
        assertTrue(fields.isPassword("b", hidden = true, inputType = 0x1))
        assertTrue("the eye was tapped and the app calls it plain text now", fields.isPassword("b", hidden = false, inputType = 0x1))
        assertFalse(fields.isPassword("name", false, 0x1))
    }

    @Test fun theAssistantKnowsAShownPasswordFromASearchBox() {
        assertTrue(RemoteHelpRules.isSecretField(true, 0, "")); assertTrue(RemoteHelpRules.isSecretField(false, 0x81, "")); assertTrue(RemoteHelpRules.isSecretField(false, 0x12, "code"))
        assertTrue(RemoteHelpRules.isSecretField(false, 0x91, "Password")); assertTrue(RemoteHelpRules.isSecretField(false, 0x91, "login password field"))
        assertFalse("a box that only wants no word suggestions", RemoteHelpRules.isSecretField(false, 0x91, "Search")); assertFalse(RemoteHelpRules.isSecretField(false, 0x1, "Password hint"))
    }
}
