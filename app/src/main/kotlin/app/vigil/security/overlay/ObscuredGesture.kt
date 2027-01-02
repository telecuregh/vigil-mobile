package app.vigil.security.overlay

import app.vigil.security.i18n.tr
import android.app.Activity
import android.os.SystemClock
import android.view.MotionEvent
import android.view.Window
import android.widget.Toast

/** Reject the entire gesture even when an overlay vanishes just before the finger lifts. */
internal class ObscuredGesture {
    enum class Decision { PASS, CANCEL, DROP }
    private var blocked = false
    private var started = false

    fun handle(action: Int, flags: Int, sensitive: Boolean): Decision {
        if (action == MotionEvent.ACTION_DOWN) {
            blocked = false
            started = false
        }
        if (blocked) return Decision.DROP
        val mask = MotionEvent.FLAG_WINDOW_IS_OBSCURED or
            (if (sensitive) MotionEvent.FLAG_WINDOW_IS_PARTIALLY_OBSCURED else 0)
        if (flags and mask != 0) {
            blocked = true
            return if (started) Decision.CANCEL else Decision.DROP
        }
        if (action == MotionEvent.ACTION_DOWN) started = true
        if (action == MotionEvent.ACTION_UP || action == MotionEvent.ACTION_CANCEL) started = false
        return Decision.PASS
    }

    companion object {
        private val protectedRoutes = setOf("payment", "license", "vault", "vault_manager", "vault_sync", "applock",
            "family", "family_location", "remotehelp", "codeword", "parental", "identity", "guardian", "settings",
            "subscriptions", "brokers", "broker_tracker", "org", "passkeys", "autofill", "safe_share")
        fun sensitive(route: String?) = route == null || route.substringBefore('/').substringBefore('?') in protectedRoutes

        fun attach(activity: Activity, sensitive: () -> Boolean) {
            val base = activity.window.callback ?: return
            val guard = ObscuredGesture()
            activity.window.callback = object : Window.Callback by base {
                private var lastHint = -5000L
                override fun dispatchTouchEvent(event: MotionEvent): Boolean {
                    val action = event.actionMasked
                    val decision = guard.handle(action, event.flags, sensitive())
                    if (decision == Decision.PASS) return base.dispatchTouchEvent(event)
                    if (decision == Decision.CANCEL) {
                        // A copied, still-obscured event would be discarded by the decor view.
                        val cancel = MotionEvent.obtain(event.downTime, event.eventTime,
                            MotionEvent.ACTION_CANCEL, event.x, event.y, event.metaState)
                        try { base.dispatchTouchEvent(cancel) } finally { cancel.recycle() }
                    }
                    val now = SystemClock.elapsedRealtime()
                    if ((action == MotionEvent.ACTION_DOWN || decision == Decision.CANCEL) && now - lastHint >= 5000) {
                        lastHint = now
                        Toast.makeText(activity, tr("Tap blocked. Close floating windows and try again."), Toast.LENGTH_SHORT).show()
                    }
                    return true
                }
            }
        }
    }
}
