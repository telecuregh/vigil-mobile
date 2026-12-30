package app.vigil.security.remote

import app.vigil.security.i18n.tr
import android.accessibilityservice.AccessibilityService
import android.content.Context
import android.content.pm.PackageManager
import android.graphics.Canvas
import android.graphics.Color
import android.graphics.Paint
import android.graphics.PixelFormat
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.os.SystemClock
import android.provider.Settings
import android.view.Gravity
import android.view.View
import android.view.WindowManager
import android.widget.TextView
import rikka.shizuku.Shizuku

/**
 * How a helper's taps reach this phone during remote help. Android only lets an app press buttons for the user
 * through an Accessibility service, ADB-level access (Shizuku) or root, so Vigil supports, in order of preference:
 *  1. CONTROL_ACCESSIBILITY: Vigil's remote-control Accessibility service (sideloaded build only).
 *  2. CONTROL_SHIZUKU: the free Shizuku app (works on any Android 11+ phone, no root; not in the Google Play edition).
 *  3. GUIDE: no special access at all. The helper's taps appear on this screen as a big "Tap here" pointer and
 *     their typed text as a bubble, and the owner taps themselves. Works on every phone.
 */
object RemoteInput {
    enum class Mode(val label: String) {
        CONTROL_ACCESSIBILITY("Full control (Accessibility)"),
        CONTROL_SHIZUKU("Full control (Shizuku)"),
        GUIDE("Guided: helper points, you tap"),
    }

    // ── Shizuku ────────────────────────────────────────────────────────────────
    private const val SHIZUKU_PKG = "moe.shizuku.privileged.api"
    fun shizukuInstalled(ctx: Context) = runCatching { ctx.packageManager.getPackageInfo(SHIZUKU_PKG, 0); true }.getOrDefault(false)
    fun shizukuRunning() = runCatching { Shizuku.pingBinder() }.getOrDefault(false)
    fun shizukuGranted() = shizukuRunning() && runCatching {
        !Shizuku.isPreV11() && Shizuku.checkSelfPermission() == PackageManager.PERMISSION_GRANTED
    }.getOrDefault(false)
    fun requestShizuku() { runCatching { if (shizukuRunning() && !shizukuGranted()) Shizuku.requestPermission(4711) } }

    fun mode(): Mode = when {
        !app.vigil.security.edition.Edition.FULL -> Mode.GUIDE   // Google Play edition: a helper can point, never tap or type
        RemoteControlService.isOn() -> Mode.CONTROL_ACCESSIBILITY
        shizukuGranted() -> Mode.CONTROL_SHIZUKU
        else -> Mode.GUIDE
    }

    /** Runs a shell command with ADB-shell rights through Shizuku (process API is not public in v13, so reflection). */
    private fun shizukuProcess(vararg cmd: String): Process {
        val m = Shizuku::class.java.getDeclaredMethod("newProcess", Array<String>::class.java, Array<String>::class.java, String::class.java)
        m.isAccessible = true
        return m.invoke(null, arrayOf(*cmd), null, null) as Process
    }
    private fun shizukuExec(vararg cmd: String): Boolean = runCatching {
        val p = shizukuProcess(*cmd)
        p.waitFor(); p.exitValue() == 0
    }.getOrDefault(false)
    /** The same, returning what the command printed (null when it failed). */
    private fun shizukuOutput(vararg cmd: String): String? = runCatching {
        val p = shizukuProcess(*cmd)
        val out = p.inputStream.bufferedReader().use { it.readText() }
        p.waitFor()
        out.takeIf { p.exitValue() == 0 }
    }.getOrNull()

    // Through Shizuku, Vigil cannot look at the fields on screen. Android's own input-method report says what kind of field
    // has the keyboard. It is read fresh before every tap, swipe and piece of typing and never kept: a saved report is
    // from before the last touch, and the last touch may be the one that put the cursor into a password field.
    private fun inputMethodDump(): String? = shizukuOutput("dumpsys", "input_method")

    /** One helper event at a time through Shizuku, so no other touch can slip in between a report and the touch it allowed. */
    private val shizukuLock = Any()

    /** When the last tap or swipe was carried out through Shizuku (elapsed-time clock, so changing the date does nothing). */
    @Volatile private var lastTouchAt = 0L
    private fun sinceLastTouch(): Long = if (lastTouchAt == 0L) Long.MAX_VALUE else SystemClock.elapsedRealtime() - lastTouchAt

    /** A report taken for this one event, after giving the last touch a moment to show its effect (focus moved, for example). */
    private fun freshDump(): String? {
        val gap = RemoteHelpRules.reportDelay(sinceLastTouch())
        if (gap > 0) runCatching { Thread.sleep(gap) }
        return inputMethodDump()
    }

    /** One of Vigil's own screens is in front. Kept by VigilApp for every activity. */
    @Volatile var vigilOnScreen = false

    private enum class ShizukuTouch { GO, PASSWORD, POINT }

    /**
     * May this tap or swipe be carried out through Shizuku? Decided by [RemoteHelpRules.blindTouch] on a report taken
     * for this one touch. When a password field has the cursor and a touch moments ago may have called its keyboard up,
     * Vigil waits until the keyboard has had time to appear and reads the report once more before deciding.
     */
    private fun shizukuTouch(): ShizukuTouch {
        var dump = freshDump()
        var verdict = RemoteHelpRules.blindTouch(dump, sinceLastTouch())
        if (verdict == RemoteHelpRules.BlindTouch.LOOK_AGAIN) {
            val wait = RemoteHelpRules.KEYBOARD_SETTLE_MS - sinceLastTouch()
            if (wait > 0) runCatching { Thread.sleep(wait.coerceAtMost(RemoteHelpRules.KEYBOARD_SETTLE_MS)) }
            dump = inputMethodDump()
            // Asked with "long enough ago", so the answer is final: allowed only if the keyboard is still down.
            verdict = RemoteHelpRules.blindTouch(dump, RemoteHelpRules.KEYBOARD_SETTLE_MS)
        }
        return when {
            verdict == RemoteHelpRules.BlindTouch.ALLOW -> ShizukuTouch.GO
            RemoteHelpRules.focusedField(dump) == RemoteHelpRules.Field.PASSWORD -> ShizukuTouch.PASSWORD
            // No report, or a keyboard is up for a field Vigil cannot identify: a password field cannot be ruled out.
            else -> ShizukuTouch.POINT
        }
    }

    // ── Event handling ─────────────────────────────────────────────────────────
    /**
     * Applies one helper event. x/y are already in this screen's pixels. [control] is what the phone's OWNER allowed for
     * this session on this phone: in a view-only session nothing is acted on, whatever arrives from the server.
     * On every path a helper can never type into a password field or press the keyboard's keys while one has the cursor.
     */
    fun handle(ctx: Context, t: String, x: Float, y: Float, x2: Float, y2: Float, ms: Long, text: String, control: Boolean) {
        if (!RemoteHelpRules.mayAct(control)) return
        if (!app.vigil.security.edition.Edition.FULL) { Guide.show(ctx, t, x, y, x2, y2, text); return }
        // Pointing (Mode.GUIDE) presses nothing, so it is allowed everywhere.
        if (mode() != Mode.GUIDE && !RemoteHelpRules.mayTouchHere(t, vigilOnScreen, app.vigil.security.agent.AgentRunner.status.value.approval != null)) return
        when (mode()) {
            Mode.CONTROL_ACCESSIBILITY -> {
                val svc = RemoteControlService.instance ?: return
                val done = when (t) {
                    "tap" -> svc.tap(x, y)
                    "swipe" -> svc.swipe(x, y, x2, y2, ms)
                    "back" -> svc.global(AccessibilityService.GLOBAL_ACTION_BACK)
                    "home" -> svc.global(AccessibilityService.GLOBAL_ACTION_HOME)
                    "recents" -> svc.global(AccessibilityService.GLOBAL_ACTION_RECENTS)
                    "text" -> svc.typeText(text)
                    else -> true
                }
                // Refused because of a password field: tell the owner why nothing happened.
                if (!done && svc.passwordFocused()) Guide.show(ctx, "password", x, y, x2, y2, "")
            }
            Mode.CONTROL_SHIZUKU -> synchronized(shizukuLock) {
                if (t == "text") {
                    val field = RemoteHelpRules.focusedField(freshDump())
                    if (!RemoteHelpRules.mayType(field)) {
                        // A password field, or Vigil can't tell what the field is: the owner types it themselves.
                        if (field == RemoteHelpRules.Field.PASSWORD) Guide.show(ctx, "password", x, y, x2, y2, "") else Guide.show(ctx, t, x, y, x2, y2, text)
                        return
                    }
                }
                if (t == "tap" || t == "swipe") when (shizukuTouch()) {
                    ShizukuTouch.GO -> Unit
                    // A password field has the cursor and its keyboard is up, or may be: the owner does this part.
                    ShizukuTouch.PASSWORD -> { Guide.show(ctx, "password", x, y, x2, y2, ""); return }
                    // Vigil could not rule a password field out: show the owner where to tap instead of touching.
                    ShizukuTouch.POINT -> { Guide.show(ctx, t, x, y, x2, y2, text); return }
                }
                val ok = when (t) {
                    "tap" -> shizukuExec("input", "tap", x.toInt().toString(), y.toInt().toString()).also { lastTouchAt = SystemClock.elapsedRealtime() }
                    "swipe" -> shizukuExec("input", "swipe", x.toInt().toString(), y.toInt().toString(), x2.toInt().toString(), y2.toInt().toString(), ms.coerceIn(50, 3000).toString())
                        .also { lastTouchAt = SystemClock.elapsedRealtime() }
                    "back" -> shizukuExec("input", "keyevent", "4")
                    "home" -> shizukuExec("input", "keyevent", "3")
                    "recents" -> shizukuExec("input", "keyevent", "187")
                    // `input text` needs spaces as %s and shell-special characters escaped
                    "text" -> shizukuExec("input", "text", text.take(200).replace(" ", "%s").replace(Regex("""([\\'"`$&|;<>()*?!#~])"""), "\\\\$1"))
                    else -> true
                }
                if (!ok) Guide.show(ctx, t, x, y, x2, y2, text)   // Shizuku stopped mid-session: fall back to pointing
            }
            Mode.GUIDE -> Guide.show(ctx, t, x, y, x2, y2, text)
        }
    }

    fun endSession(ctx: Context) = Guide.hide(ctx)

    /** The guided-help pointer drawn over the owner's screen. Needs "Display over other apps". */
    object Guide {
        private val main = Handler(Looper.getMainLooper())
        private var view: View? = null
        private var bubble: TextView? = null
        fun canShow(ctx: Context) = Settings.canDrawOverlays(ctx)

        private class PointerView(ctx: Context) : View(ctx) {
            var x1 = -1f; var y1 = -1f; var x2 = -1f; var y2 = -1f; var born = 0L
            private val ring = Paint(Paint.ANTI_ALIAS_FLAG).apply { style = Paint.Style.STROKE; strokeWidth = 10f; color = Color.parseColor("#FF3D00") }
            private val dot = Paint(Paint.ANTI_ALIAS_FLAG).apply { color = Color.parseColor("#CCFF3D00") }
            private val line = Paint(Paint.ANTI_ALIAS_FLAG).apply { strokeWidth = 12f; color = Color.parseColor("#CCFF3D00"); strokeCap = Paint.Cap.ROUND }
            override fun onDraw(c: Canvas) {
                if (x1 < 0) return
                val age = (System.currentTimeMillis() - born) % 900 / 900f
                if (x2 >= 0) {
                    c.drawLine(x1, y1, x2, y2, line); c.drawCircle(x2, y2, 22f, dot)
                } else {
                    c.drawCircle(x1, y1, 30f + 60f * age, ring.apply { alpha = (255 * (1 - age)).toInt() })
                    c.drawCircle(x1, y1, 24f, dot)
                }
                if (System.currentTimeMillis() - born < 8000) postInvalidateDelayed(30) else { x1 = -1f; invalidate() }
            }
        }

        fun show(ctx: Context, t: String, x: Float, y: Float, x2: Float, y2: Float, text: String) {
            val app = ctx.applicationContext
            if (!canShow(app)) return
            main.post {
                runCatching {
                    ensure(app)
                    val pv = view as PointerView
                    when (t) {
                        "tap" -> { pv.x1 = x; pv.y1 = y; pv.x2 = -1f; pv.y2 = -1f; say("👆 Tap where the red circle is") }
                        "swipe" -> { pv.x1 = x; pv.y1 = y; pv.x2 = x2; pv.y2 = y2; say("👉 Swipe along the red line") }
                        "back" -> say("⬅ Press Back")
                        "home" -> say("⌂ Press Home")
                        "recents" -> say("▢ Open recent apps")
                        "text" -> say("⌨ Type: $text")
                        // No pointer for this one: the helper tried to enter a password, which only the owner may do.
                        "password" -> { pv.x1 = -1f; say("🔒 Type your password yourself. Your helper can't type or tap it for you.") }
                    }
                    pv.born = System.currentTimeMillis(); pv.invalidate()
                }
            }
        }

        private fun say(s: String) { bubble?.apply { text = tr(s); visibility = View.VISIBLE } }

        private fun ensure(app: Context) {
            if (view != null) return
            val wm = app.getSystemService(Context.WINDOW_SERVICE) as WindowManager
            val type = if (Build.VERSION.SDK_INT >= 26) WindowManager.LayoutParams.TYPE_APPLICATION_OVERLAY else @Suppress("DEPRECATION") WindowManager.LayoutParams.TYPE_PHONE
            val flags = WindowManager.LayoutParams.FLAG_NOT_FOCUSABLE or WindowManager.LayoutParams.FLAG_NOT_TOUCHABLE or
                WindowManager.LayoutParams.FLAG_LAYOUT_IN_SCREEN or WindowManager.LayoutParams.FLAG_LAYOUT_NO_LIMITS
            val pv = PointerView(app)
            wm.addView(pv, WindowManager.LayoutParams(WindowManager.LayoutParams.MATCH_PARENT, WindowManager.LayoutParams.MATCH_PARENT, type, flags, PixelFormat.TRANSLUCENT)
                .apply { gravity = Gravity.TOP or Gravity.START })
            view = pv
            val dp = app.resources.displayMetrics.density
            val b = TextView(app).apply {
                textSize = 16f; setTextColor(Color.WHITE); setPadding((14 * dp).toInt(), (10 * dp).toInt(), (14 * dp).toInt(), (10 * dp).toInt())
                background = android.graphics.drawable.GradientDrawable().apply { cornerRadius = 18 * dp; setColor(Color.parseColor("#E6263238")) }
                visibility = View.GONE
                accessibilityLiveRegion = View.ACCESSIBILITY_LIVE_REGION_POLITE   // each step of the guided help is read out
            }
            wm.addView(b, WindowManager.LayoutParams(WindowManager.LayoutParams.WRAP_CONTENT, WindowManager.LayoutParams.WRAP_CONTENT, type, flags, PixelFormat.TRANSLUCENT)
                .apply { gravity = Gravity.BOTTOM or Gravity.CENTER_HORIZONTAL; y = (120 * dp).toInt() })
            bubble = b
        }

        fun hide(ctx: Context) {
            main.post {
                val wm = ctx.applicationContext.getSystemService(Context.WINDOW_SERVICE) as WindowManager
                view?.let { runCatching { wm.removeView(it) } }; bubble?.let { runCatching { wm.removeView(it) } }
                view = null; bubble = null
            }
        }
    }
}
