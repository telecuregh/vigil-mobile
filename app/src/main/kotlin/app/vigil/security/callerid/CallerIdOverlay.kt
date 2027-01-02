package app.vigil.security.callerid

import app.vigil.security.core.CrashReporter
import app.vigil.security.i18n.tr
import android.content.Context
import android.graphics.PixelFormat
import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
import android.os.Build
import android.text.TextUtils
import android.os.Handler
import android.os.Looper
import android.provider.Settings
import android.telephony.PhoneStateListener
import android.telephony.TelephonyManager
import android.view.Gravity
import android.view.View
import android.view.WindowManager
import android.widget.LinearLayout
import androidx.core.view.ViewCompat
import androidx.core.view.accessibility.AccessibilityNodeInfoCompat
import android.widget.TextView

/**
 * Truecaller-style caller card drawn over the incoming-call screen. Needs "Display over other apps".
 * Disappears when the call is answered or ends, when tapped, or after 45 seconds.
 */
object CallerIdOverlay {
    private val main = Handler(Looper.getMainLooper())
    @Volatile private var app: Context? = null
    /** Only touched on the main thread. */
    private val slot = CardSlot<View> { v ->
        val ctx = app ?: return@CardSlot
        runCatching { (ctx.getSystemService(Context.WINDOW_SERVICE) as WindowManager).removeView(v) }
    }
    @Suppress("DEPRECATION") private var listener: PhoneStateListener? = null

    fun canShow(ctx: Context) = Settings.canDrawOverlays(ctx)

    // Only set while Android reports RINGING. A stale or dismissed card is never a caller identity.
    @Volatile internal var ringingNumber: String? = null
        private set

    /** level: "spam", "suspicious", "verified" or "info". */
    fun show(ctx: Context, title: String, subtitle: String, detail: String, level: String) {
        val app = ctx.applicationContext
        this.app = app
        main.post {
            slot.clear()
            stopWatching(app)
            watchCallEnd(app, subtitle)
            if (!canShow(app)) return@post
            runCatching {
                val wm = app.getSystemService(Context.WINDOW_SERVICE) as WindowManager
                val dp = app.resources.displayMetrics.density
                val bg = when (level) { "spam" -> 0xFF981B2C.toInt(); "suspicious" -> 0xFF874400.toInt(); "verified" -> 0xFF115C58.toInt(); else -> 0xFF10234A.toInt() }
                val card = LinearLayout(app).apply {
                    orientation = LinearLayout.VERTICAL
                    setPadding((18 * dp).toInt(), (14 * dp).toInt(), (18 * dp).toInt(), (14 * dp).toInt())
                    background = GradientDrawable().apply { cornerRadius = 20 * dp; setColor(bg) }
                    elevation = 12 * dp
                    fun tv(t: String, size: Float, bold: Boolean, alpha: Float = 1f) = addView(TextView(app).apply {
                        text = tr(t); textSize = size; setTextColor(0xFFFFFFFF.toInt()); this.alpha = alpha
                        maxLines = if (bold) 2 else 1
                        ellipsize = TextUtils.TruncateAt.END
                        if (bold) typeface = Typeface.DEFAULT_BOLD
                    })
                    val heading = listOf("ShieldLark", detail.ifBlank { "Caller ID" }).joinToString("  ·  ") { tr(it) }
                    tv(heading, 14f, true, 0.95f)
                    tv(title, 20f, true)
                    if (subtitle.isNotBlank()) tv(subtitle, 14f, false)
                    setOnClickListener { hide(this) }
                    // One spoken sentence, read out when the card appears; a warning interrupts, a plain name does not.
                    contentDescription = listOf(heading, tr(title), subtitle).joinToString(". ")
                    accessibilityLiveRegion = if (level == "spam" || level == "suspicious") View.ACCESSIBILITY_LIVE_REGION_ASSERTIVE else View.ACCESSIBILITY_LIVE_REGION_POLITE
                    ViewCompat.replaceAccessibilityAction(this, AccessibilityNodeInfoCompat.AccessibilityActionCompat.ACTION_CLICK, "Dismiss", null)
                }
                val type = if (Build.VERSION.SDK_INT >= 26) WindowManager.LayoutParams.TYPE_APPLICATION_OVERLAY else @Suppress("DEPRECATION") WindowManager.LayoutParams.TYPE_PHONE
                val lp = WindowManager.LayoutParams(
                    (app.resources.displayMetrics.widthPixels - 32 * dp).toInt().coerceAtMost((400 * dp).toInt()),
                    WindowManager.LayoutParams.WRAP_CONTENT, type,
                    WindowManager.LayoutParams.FLAG_NOT_FOCUSABLE or WindowManager.LayoutParams.FLAG_SECURE or
                        WindowManager.LayoutParams.FLAG_LAYOUT_IN_SCREEN,
                    PixelFormat.TRANSLUCENT,
                // Android places its Answer/Decline banner above application overlays at the top.
                ).apply { gravity = Gravity.CENTER }
                slot.show(card) { wm.addView(it, lp) }
                main.postDelayed({ slot.clear(card) }, if (listener != null) 45_000L else 12_000L)
            }.onFailure { CrashReporter.recordCaught("CallerIdOverlay.show", it) }
        }
    }

    /** Takes down this card, and never a newer one. */
    private fun hide(card: View) { main.post { slot.clear(card) } }

    @Suppress("DEPRECATION")
    private fun watchCallEnd(ctx: Context, number: String) {
        runCatching {
            val tm = ctx.getSystemService(Context.TELEPHONY_SERVICE) as TelephonyManager
            val end = RingEnd()
            val l = object : PhoneStateListener() {
                override fun onCallStateChanged(state: Int, phoneNumber: String?) {
                    if (listener !== this) return
                    val ringing = state == TelephonyManager.CALL_STATE_RINGING
                    ringingNumber = number.takeIf { ringing }
                    if (end.over(ringing)) {
                        slot.clear()
                        stopWatching(ctx)
                    }
                }
            }
            tm.listen(l, PhoneStateListener.LISTEN_CALL_STATE)
            listener = l
            main.postDelayed({ if (listener === l) stopWatching(ctx) }, 45_000)
        }
    }

    @Suppress("DEPRECATION")
    private fun stopWatching(ctx: Context) {
        ringingNumber = null
        val l = listener ?: return
        listener = null
        runCatching { (ctx.getSystemService(Context.TELEPHONY_SERVICE) as TelephonyManager).listen(l, PhoneStateListener.LISTEN_NONE) }
    }
}
