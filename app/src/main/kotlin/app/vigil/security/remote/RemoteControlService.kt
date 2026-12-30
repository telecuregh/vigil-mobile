package app.vigil.security.remote

import android.accessibilityservice.AccessibilityService
import android.accessibilityservice.GestureDescription
import android.graphics.Path
import android.graphics.Rect
import android.os.Bundle
import android.view.accessibility.AccessibilityEvent
import android.view.accessibility.AccessibilityNodeInfo
import android.view.accessibility.AccessibilityWindowInfo

/**
 * Lets an APPROVED helper tap, swipe and type during a live remote-help session. It does nothing on its own: it only
 * acts on commands that RemoteCaptureService receives while the phone's owner has an active session open. The owner
 * must switch this service on themselves in Android's Accessibility settings (Android does not allow apps to do that).
 * Not included in the Google Play build.
 */
class RemoteControlService : AccessibilityService() {
    override fun onServiceConnected() { instance = this }
    override fun onUnbind(intent: android.content.Intent?): Boolean { if (instance === this) instance = null; return super.onUnbind(intent) }
    /** Looks at each field as it gets the cursor, so a password field is known before anyone can make it show its text. */
    override fun onAccessibilityEvent(event: AccessibilityEvent?) { if (event?.eventType == AccessibilityEvent.TYPE_VIEW_FOCUSED) passwordFocused() }
    private val passwords = RemoteHelpRules.PasswordFields<AccessibilityNodeInfo>()   // two nodes are equal when they are the same field on the screen
    private fun isPassword(n: AccessibilityNodeInfo) = passwords.isPassword(n, n.isPassword, n.inputType)
    override fun onInterrupt() {}

    /** Taps for the helper. False = refused: the touch would land on the keyboard while a password field has the cursor. */
    fun tap(x: Float, y: Float): Boolean {
        if (!mayTouch(x, y)) return false
        gesture(x, y, x, y, 60); return true
    }
    /** Swipes for the helper. Refused like [tap] when either end is on the keyboard of a password field (swipe-typing). */
    fun swipe(x1: Float, y1: Float, x2: Float, y2: Float, ms: Long): Boolean {
        if (!mayTouch(x1, y1) || !mayTouch(x2, y2)) return false
        gesture(x1, y1, x2, y2, ms); return true
    }

    /** True when the field that currently has the cursor is a password field. */
    fun passwordFocused(): Boolean = runCatching { findFocus(AccessibilityNodeInfo.FOCUS_INPUT)?.let(::isPassword) == true }.getOrDefault(false)

    /** Where the on-screen keyboard is right now, or null when it is not showing. */
    private fun keyboardBounds(): Rect? = runCatching {
        windows.firstOrNull { it.type == AccessibilityWindowInfo.TYPE_INPUT_METHOD }?.let { w -> Rect().also { w.getBoundsInScreen(it) } }
    }.getOrNull()

    // Typing a password is refused in typeText(); this closes the other way in: pressing the keyboard's keys one by one.
    private fun mayTouch(x: Float, y: Float): Boolean {
        // The assistant's Approve button is for the person holding the phone.
        if (app.vigil.security.agent.AgentRunner.status.value.approval != null) return false
        if (!passwordFocused()) return true
        val keyboard = keyboardBounds()
        return RemoteHelpRules.mayTouch(RemoteHelpRules.Field.PASSWORD, keyboardShown = keyboard != null, onKeyboard = keyboard?.contains(x.toInt(), y.toInt()) ?: false)
    }
    private fun gesture(x1: Float, y1: Float, x2: Float, y2: Float, ms: Long) {
        val p = Path().apply { moveTo(x1, y1); if (x1 != x2 || y1 != y2) lineTo(x2, y2) }
        dispatchGesture(GestureDescription.Builder().addStroke(GestureDescription.StrokeDescription(p, 0, ms.coerceAtLeast(1))).build(), null, null)
    }
    fun global(action: Int) = performGlobalAction(action)

    /** Types into the field that currently has input focus. Refuses password fields. */
    fun typeText(s: String): Boolean {
        val node = findFocus(AccessibilityNodeInfo.FOCUS_INPUT) ?: return false
        if (isPassword(node)) return false
        val cur = node.text?.toString() ?: ""
        val args = Bundle().apply { putCharSequence(AccessibilityNodeInfo.ACTION_ARGUMENT_SET_TEXT_CHARSEQUENCE, cur + s) }
        return node.performAction(AccessibilityNodeInfo.ACTION_SET_TEXT, args)
    }

    companion object {
        @Volatile var instance: RemoteControlService? = null
        fun isOn() = instance != null
    }
}
