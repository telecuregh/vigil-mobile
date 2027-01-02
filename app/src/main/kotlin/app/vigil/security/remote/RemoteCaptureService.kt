package app.vigil.security.remote

import app.vigil.security.i18n.tr
import android.app.Notification
import android.app.PendingIntent
import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.graphics.Bitmap
import android.graphics.PixelFormat
import android.hardware.display.DisplayManager
import android.hardware.display.VirtualDisplay
import android.media.ImageReader
import android.media.projection.MediaProjection
import android.media.projection.MediaProjectionManager
import android.os.Build
import android.os.Handler
import android.os.IBinder
import android.os.Looper
import android.accessibilityservice.AccessibilityService
import androidx.core.app.NotificationCompat
import app.vigil.security.R
import app.vigil.security.VigilApp
import app.vigil.security.ui.MainActivity
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.floatOrNull
import kotlinx.serialization.json.jsonPrimitive
import java.io.ByteArrayOutputStream

/**
 * Shares this phone's screen with ONE approved helper for up to 15 minutes. Started only after the owner chooses
 * "View only" or "View and control" and approves Android's screen-sharing dialog. A notification with a Stop button
 * stays up the whole time. Password screens and apps that block screenshots appear blank by Android's own rules.
 *
 * The owner's choice travels with the start request ([EXTRA_CONTROL]) and is enforced here, on the phone: in a
 * view-only session a helper's taps are dropped even if the server were to send them.
 */
class RemoteCaptureService : Service() {
    private var projection: MediaProjection? = null
    private var display: VirtualDisplay? = null
    private var reader: ImageReader? = null
    @Volatile private var running = false
    private var sessionId = 0L
    /** What the owner allowed for this session. False = view only. */
    @Volatile private var control = false

    override fun onBind(i: Intent?): IBinder? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_STOP) { endSession(true); return START_NOT_STICKY }
        if (app.vigil.security.edition.Edition.FULL && intent?.action == ACTION_STOP_UNATTENDED) {
            // The Stop button on the "someone is connected" notice of an unattended session (UnattendedStream).
            UnattendedStream.stop(this)
            if (!running) stopSelf()
            return START_NOT_STICKY
        }
        sessionId = intent?.getLongExtra(EXTRA_SESSION, 0) ?: 0
        control = intent?.getBooleanExtra(EXTRA_CONTROL, false) ?: false
        val helper = intent?.getStringExtra(EXTRA_HELPER).orEmpty().ifBlank { "A family member" }
        val code = intent?.getIntExtra(EXTRA_CODE, 0) ?: 0
        val data = if (Build.VERSION.SDK_INT >= 33) intent?.getParcelableExtra(EXTRA_DATA, Intent::class.java) else @Suppress("DEPRECATION") intent?.getParcelableExtra(EXTRA_DATA)
        if (sessionId == 0L || data == null) { refuse(); stopSelf(); return START_NOT_STICKY }
        val mpm = getSystemService(Context.MEDIA_PROJECTION_SERVICE) as MediaProjectionManager
        projection = runCatching {
            startForegroundCompat(helper)
            mpm.getMediaProjection(code, data)?.also { mp ->
                mp.registerCallback(object : MediaProjection.Callback() {
                    override fun onStop() { endSession(true) }
                    override fun onCapturedContentResize(width: Int, height: Int) {
                        if (running && !sameScreen(width, height)) endSession(true)
                    }
                }, Handler(Looper.getMainLooper()))
            }
        }.onFailure { app.vigil.security.core.CrashReporter.recordCaught("RemoteCaptureService.start", it) }.getOrNull()
        if (projection == null) { refuse(); endSession(true); return START_NOT_STICKY }
        running = true; active = true
        Thread { try { loop() } catch (t: Throwable) { app.vigil.security.core.CrashReporter.recordCaught("RemoteCaptureService.loop", t); Handler(Looper.getMainLooper()).post { endSession(true) } } }.apply { isDaemon = true }.start()
        return START_NOT_STICKY
    }

    private fun refuse() = app.vigil.security.core.ForegroundStart.satisfy(this, NOTIF_ID) {
        NotificationCompat.Builder(this, VigilApp.CH_ALERTS).setSmallIcon(R.drawable.ic_notif).setContentTitle(tr("Remote help")).build()
    }

    private fun startForegroundCompat(helper: String) {
        val stop = PendingIntent.getService(this, 1, Intent(this, RemoteCaptureService::class.java).setAction(ACTION_STOP), PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT)
        val open = PendingIntent.getActivity(this, 2, Intent(this, MainActivity::class.java).putExtra("route", "remotehelp").addFlags(Intent.FLAG_ACTIVITY_NEW_TASK), PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT)
        val n: Notification = NotificationCompat.Builder(this, VigilApp.CH_ALERTS)
            .setSmallIcon(R.drawable.ic_notif).setContentTitle(tr(if (control && app.vigil.security.edition.Edition.FULL) "$helper can see and control this phone" else "$helper can see your screen"))
            .setContentText(tr(if (control && !app.vigil.security.edition.Edition.FULL) "Remote help is on. They can point at things on your screen. Tap Stop at any time." else if (control) "Remote help is on. They can tap and type for you. Tap Stop at any time." else "Remote help is on (view only). Tap Stop at any time."))
            .setOngoing(true).setOnlyAlertOnce(true).setPriority(NotificationCompat.PRIORITY_HIGH).setContentIntent(open)
            .addAction(0, tr("Stop"), stop).build()
        if (Build.VERSION.SDK_INT >= 29) startForeground(NOTIF_ID, n, ServiceInfo.FOREGROUND_SERVICE_TYPE_MEDIA_PROJECTION) else startForeground(NOTIF_ID, n)
    }

    private fun sameScreen(w: Int, h: Int) = resources.displayMetrics.let { it.widthPixels == w && it.heightPixels == h }

    override fun onConfigurationChanged(newConfig: android.content.res.Configuration) {
        super.onConfigurationChanged(newConfig)
        if (running) endSession(true)
    }

    private fun loop() {
        val m = resources.displayMetrics
        val realW = m.widthPixels; val realH = m.heightPixels
        val w = 540; val h = (540f * realH / realW.coerceAtLeast(1)).toInt().coerceIn(2, 2400)
        val ir = ImageReader.newInstance(w, h, PixelFormat.RGBA_8888, 2); reader = ir
        display = projection?.createVirtualDisplay("vigil-help", w, h, m.densityDpi, DisplayManager.VIRTUAL_DISPLAY_FLAG_AUTO_MIRROR, ir.surface, null, null)
        val started = System.currentTimeMillis()
        var bmp: Bitmap? = null
        var lastJpeg: ByteArray? = null
        var lastSent = 0L
        try {
            while (running && sameScreen(realW, realH) && System.currentTimeMillis() - started < 15 * 60_000L) {
                val img = ir.acquireLatestImage()
                if (img == null) {
                    // Nothing changed on screen. The last picture is sent again every two seconds anyway: that is how the
                    // helper's taps are collected, and how the server knows this phone is still there (it closes a silent session).
                    val again = lastJpeg
                    if (again != null && System.currentTimeMillis() - lastSent > 2_000) {
                        val events = runCatching { RemoteHelp.uploadFrame(sessionId, again, realW, realH) }.getOrNull() ?: break
                        lastSent = System.currentTimeMillis()
                        events.forEach { handle(it, realW, realH) }
                    }
                    Thread.sleep(150); continue
                }
                val pl = img.planes[0]; val rowPad = pl.rowStride - pl.pixelStride * w
                if (bmp == null) bmp = Bitmap.createBitmap(w + rowPad / pl.pixelStride, h, Bitmap.Config.ARGB_8888)
                bmp.copyPixelsFromBuffer(pl.buffer); img.close()
                val out = ByteArrayOutputStream(60_000)
                Bitmap.createBitmap(bmp, 0, 0, w, h).compress(Bitmap.CompressFormat.JPEG, 55, out)
                val jpeg = out.toByteArray()
                val events = runCatching { RemoteHelp.uploadFrame(sessionId, jpeg, realW, realH) }.getOrNull()
                if (events == null) break
                lastJpeg = jpeg; lastSent = System.currentTimeMillis()
                events.forEach { handle(it, realW, realH) }
                Thread.sleep(if (events.isEmpty()) 350 else 120)
            }
        } finally { endSession(true) }
    }

    private fun handle(e: kotlinx.serialization.json.JsonObject, w: Int, h: Int) {
        if (!running || !sameScreen(w, h)) return
        fun f(k: String) = e[k]?.jsonPrimitive?.floatOrNull ?: 0f
        val t = e["t"]?.jsonPrimitive?.contentOrNull ?: return
        // Accessibility, Shizuku, or (with neither) an on-screen "tap here" pointer: see RemoteInput.
        RemoteInput.handle(this, t, f("x") * w, f("y") * h, f("x2") * w, f("y2") * h,
            (e["ms"]?.jsonPrimitive?.floatOrNull ?: 300f).toLong(), e["s"]?.jsonPrimitive?.contentOrNull ?: "", control)
    }

    private var ended = false
    private fun endSession(tellServer: Boolean) {
        synchronized(this) { if (ended) return; ended = true }
        running = false; active = false
        RemoteInput.endSession(this)
        runCatching { display?.release() }; runCatching { reader?.close() }; runCatching { projection?.stop() }
        if (tellServer && sessionId != 0L) { val id = sessionId; Thread { runCatching { kotlinx.coroutines.runBlocking { RemoteHelp.stop(id) } } }.start() }
        stopForeground(STOP_FOREGROUND_REMOVE); stopSelf()
    }

    override fun onDestroy() { running = false; active = false; super.onDestroy() }

    companion object {
        const val ACTION_STOP = "app.vigil.security.REMOTE_STOP"
        const val ACTION_STOP_UNATTENDED = "app.vigil.security.REMOTE_STOP_UNATTENDED"
        const val EXTRA_SESSION = "session"; const val EXTRA_CODE = "code"; const val EXTRA_DATA = "data"
        const val EXTRA_CONTROL = "control"; const val EXTRA_HELPER = "helper"
        private const val NOTIF_ID = app.vigil.security.core.NoticeIds.REMOTE_CAPTURE
        @Volatile var active = false
        /** [control] is the owner's choice on the Allow screen (false = view only); [helper] is shown in the notification. */
        fun start(ctx: Context, session: Long, code: Int, data: Intent, control: Boolean, helper: String) {
            ctx.startForegroundService(Intent(ctx, RemoteCaptureService::class.java).putExtra(EXTRA_SESSION, session).putExtra(EXTRA_CODE, code).putExtra(EXTRA_DATA, data)
                .putExtra(EXTRA_CONTROL, control).putExtra(EXTRA_HELPER, helper))
        }
        fun stop(ctx: Context) { ctx.startService(Intent(ctx, RemoteCaptureService::class.java).setAction(ACTION_STOP)) }
    }
}
