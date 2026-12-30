package app.vigil.security.agent

import android.accessibilityservice.AccessibilityService
import android.graphics.Color
import android.graphics.PixelFormat
import android.graphics.drawable.GradientDrawable
import android.view.Gravity
import android.view.WindowManager
import android.widget.Button
import android.widget.LinearLayout
import android.widget.TextView
import app.vigil.security.agent.AgentText.t

/** An [AgentSurface] drawn by the accessibility service, so it needs no other permission. */
class OverlaySurface(private val service: AccessibilityService) : AgentSurface {
    private var view: LinearLayout? = null

    override fun show(status: String, approval: String?, approve: () -> Unit, cancel: () -> Unit, stop: () -> Unit): Boolean = runCatching {
        val windows = service.getSystemService(WindowManager::class.java)
        val box = view ?: LinearLayout(service).apply {
            orientation = LinearLayout.VERTICAL
            val pad = (12 * resources.displayMetrics.density).toInt()
            setPadding(pad, pad, pad, pad)
            background = GradientDrawable().apply { setColor(Color.argb(235, 20, 24, 32)); cornerRadius = pad.toFloat() }
        }
        box.removeAllViews()
        box.addView(TextView(service).apply { text = approval ?: status; setTextColor(Color.WHITE); textSize = 14f })
        val row = LinearLayout(service).apply { gravity = Gravity.END }
        fun button(label: String, act: () -> Unit) = row.addView(Button(service).apply {
            text = label
            // Another window drawn over the button must not be able to steal or fake the tap.
            filterTouchesWhenObscured = true
            setOnClickListener { act() }
        })
        if (approval != null) { button(t("Approve"), approve); button(t("Cancel"), cancel) }
        // While only reporting, the card takes no touches, so the assistant's own taps pass through it. Screen control's
        // own Stop button stays on screen the whole time.
        if (approval != null) { button(t("Stop"), stop); box.addView(row) }
        val quiet = if (approval == null) WindowManager.LayoutParams.FLAG_NOT_TOUCHABLE else 0
        val layout = WindowManager.LayoutParams(
                WindowManager.LayoutParams.MATCH_PARENT, WindowManager.LayoutParams.WRAP_CONTENT,
                WindowManager.LayoutParams.TYPE_ACCESSIBILITY_OVERLAY,
                WindowManager.LayoutParams.FLAG_NOT_FOCUSABLE or WindowManager.LayoutParams.FLAG_NOT_TOUCH_MODAL or quiet,
                PixelFormat.TRANSLUCENT,
            ).apply { gravity = Gravity.BOTTOM }
        if (view == null) { windows.addView(box, layout); view = box } else windows.updateViewLayout(box, layout)
        true
    }.getOrDefault(false)

    override fun hide() {
        view?.let { runCatching { service.getSystemService(WindowManager::class.java).removeView(it) } }
        view = null
    }
}
