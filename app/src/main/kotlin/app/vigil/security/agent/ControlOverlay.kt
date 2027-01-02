package app.vigil.security.agent

import android.accessibilityservice.AccessibilityService
import android.graphics.Color
import android.graphics.PixelFormat
import android.graphics.Rect
import android.graphics.drawable.GradientDrawable
import android.os.Handler
import android.os.Looper
import android.view.Gravity
import android.view.View
import android.view.WindowManager
import android.widget.TextView
import app.vigil.security.i18n.tr

/**
 * The Stop button that stays on screen while a task runs. An accessibility overlay: it needs no "draw over other apps"
 * permission, takes no keyboard focus, and only its own small area takes touches. All calls are posted to the main thread.
 */
internal object ControlOverlay {
    private val main = Handler(Looper.getMainLooper())
    private var view: View? = null
    private var params: WindowManager.LayoutParams? = null
    @Volatile var showing = false
        private set

    fun show(service: AccessibilityService, onStop: () -> Unit) = main.post {
        if (view != null) return@post
        val d = service.resources.displayMetrics.density
        val button = TextView(service).apply {
            text = "■  " + tr("Stop ShieldLark")
            setTextColor(Color.WHITE); textSize = 16f
            setPadding((18 * d).toInt(), (14 * d).toInt(), (18 * d).toInt(), (14 * d).toInt())
            minHeight = (48 * d).toInt()
            background = GradientDrawable().apply { setColor(0xFFC62828.toInt()); cornerRadius = 28 * d; setStroke((2 * d).toInt(), Color.WHITE) }
            contentDescription = tr("Stop ShieldLark")
            setOnClickListener { onStop() }
        }
        val p = WindowManager.LayoutParams(WindowManager.LayoutParams.WRAP_CONTENT, WindowManager.LayoutParams.WRAP_CONTENT,
            WindowManager.LayoutParams.TYPE_ACCESSIBILITY_OVERLAY,
            WindowManager.LayoutParams.FLAG_NOT_FOCUSABLE or WindowManager.LayoutParams.FLAG_NOT_TOUCH_MODAL, PixelFormat.TRANSLUCENT)
        p.gravity = Gravity.TOP or Gravity.END
        p.x = (8 * d).toInt(); p.y = (96 * d).toInt()
        runCatching { service.getSystemService(WindowManager::class.java).addView(button, p); view = button; params = p; showing = true }
    }

    /** Moves the button to the other end of the screen when one of Vigil's own touches would land on it. */
    fun avoid(service: AccessibilityService, x: Int, y: Int) = main.post {
        val v = view ?: return@post
        val p = params ?: return@post
        val at = IntArray(2).also { v.getLocationOnScreen(it) }
        if (!Rect(at[0], at[1], at[0] + v.width, at[1] + v.height).contains(x, y)) return@post
        p.gravity = if (p.gravity and Gravity.BOTTOM == Gravity.BOTTOM) Gravity.TOP or Gravity.END else Gravity.BOTTOM or Gravity.END
        runCatching { service.getSystemService(WindowManager::class.java).updateViewLayout(v, p) }
    }

    fun hide(service: AccessibilityService?) = main.post {
        val v = view ?: return@post
        view = null; params = null; showing = false
        runCatching { (service ?: v.context).getSystemService(WindowManager::class.java).removeViewImmediate(v) }
    }
}
