package app.vigil.security.looking

import android.Manifest
import android.content.Context
import android.content.pm.PackageManager
import android.graphics.Bitmap
import android.graphics.ImageFormat
import android.hardware.camera2.CameraCaptureSession
import android.hardware.camera2.CameraCharacteristics
import android.hardware.camera2.CameraDevice
import android.hardware.camera2.CameraManager
import android.hardware.camera2.CaptureRequest
import android.hardware.camera2.params.OutputConfiguration
import android.hardware.camera2.params.SessionConfiguration
import android.hardware.display.DisplayManager
import android.media.FaceDetector
import android.media.Image
import android.media.ImageReader
import android.os.Handler
import android.os.HandlerThread
import android.os.Looper
import android.os.SystemClock
import android.view.Display
import android.view.Surface
import androidx.core.content.ContextCompat
import app.vigil.security.core.CrashReporter
import java.util.concurrent.Executor

/**
 * Counts faces seen by the front camera, a few times a second, with Android's built-in face finder. Each frame lives in
 * memory only and is overwritten by the next; nothing is saved, shown or sent.
 *
 * [onFrame] and [onFailed] run on the main thread. [onFrame] gets null for a frame too dark to judge.
 * One use only: [start] once, [stop] when the screen goes away.
 */
class FaceWatch(
    private val ctx: Context,
    private val displayRotation: Int,
    private val onFrame: (faces: Int?, at: Long) -> Unit,
    private val onFailed: () -> Unit,
) {
    private companion object {
        const val EVERY_MS = 300L
        const val MAX_FACES = 4
    }

    private val main = Handler(Looper.getMainLooper())
    private val thread = HandlerThread("vigil-looking")
    private lateinit var handler: Handler
    @Volatile private var stopped = false
    // Touched only on the camera thread.
    private var device: CameraDevice? = null
    private var session: CameraCaptureSession? = null
    private var reader: ImageReader? = null
    private var lastAt = 0L
    private var turn = 0
    private var sensor = 270
    private var rotation = displayRotation
    /** openCamera was called and has not answered yet. The thread must stay alive, or that camera is never closed. */
    private var opening = false

    // A half turn from one landscape to the other does not rebuild the screen, so the display is listened to.
    private val displays = ctx.getSystemService(DisplayManager::class.java)
    private val turns = object : DisplayManager.DisplayListener {
        override fun onDisplayAdded(id: Int) {}
        override fun onDisplayRemoved(id: Int) {}
        override fun onDisplayChanged(id: Int) {
            if (id != Display.DEFAULT_DISPLAY || stopped) return
            rotation = displays.getDisplay(id)?.rotation ?: return
            aim()
        }
    }

    private fun aim() {
        val degrees = when (rotation) { Surface.ROTATION_90 -> 90; Surface.ROTATION_180 -> 180; Surface.ROTATION_270 -> 270; else -> 0 }
        turn = Frames.frontRotation(sensor, degrees)
    }

    private fun quitIfDone() { if (stopped && !opening) thread.quitSafely() }

    fun start() {
        thread.start()
        handler = Handler(thread.looper)
        displays.registerDisplayListener(turns, handler)
        handler.post { if (!stopped) runCatching { open() }.onFailure { fail(it) } }
    }

    fun stop() {
        if (stopped) return
        stopped = true
        displays.unregisterDisplayListener(turns)
        handler.post {
            release()
            quitIfDone()
        }
    }

    private fun release() {
        runCatching { session?.close() }
        runCatching { device?.close() }
        runCatching { reader?.close() }
        session = null; device = null; reader = null
    }

    private fun fail(t: Throwable?) {
        if (t != null) CrashReporter.recordCaught("FaceWatch", t)
        release()
        main.post { if (!stopped) onFailed() }
    }

    private fun open() {
        if (ContextCompat.checkSelfPermission(ctx, Manifest.permission.CAMERA) != PackageManager.PERMISSION_GRANTED) return fail(null)
        val manager = ctx.getSystemService(CameraManager::class.java)
        val id = manager.cameraIdList.firstOrNull {
            manager.getCameraCharacteristics(it).get(CameraCharacteristics.LENS_FACING) == CameraCharacteristics.LENS_FACING_FRONT
        } ?: return fail(null)
        val facts = manager.getCameraCharacteristics(id)
        sensor = facts.get(CameraCharacteristics.SENSOR_ORIENTATION) ?: 270
        aim()
        val sizes = facts.get(CameraCharacteristics.SCALER_STREAM_CONFIGURATION_MAP)?.getOutputSizes(ImageFormat.YUV_420_888) ?: return fail(null)
        // Faces behind the person are small, so no smaller than 640x480; larger only costs battery.
        val size = sizes.filter { it.width >= 640 && it.height >= 480 }.minByOrNull { it.width * it.height }
            ?: sizes.maxByOrNull { it.width * it.height } ?: return fail(null)
        val images = ImageReader.newInstance(size.width, size.height, ImageFormat.YUV_420_888, 2)
        reader = images
        images.setOnImageAvailableListener({ r ->
            if (stopped) return@setOnImageAvailableListener
            runCatching {
                r.acquireLatestImage()?.use { image ->
                    val now = SystemClock.elapsedRealtime()
                    if (now - lastAt >= EVERY_MS) {
                        lastAt = now
                        val faces = count(image)
                        main.post { if (!stopped) onFrame(faces, now) }
                    }
                }
            }.onFailure { fail(it) }
        }, handler)

        manager.openCamera(id, object : CameraDevice.StateCallback() {
            override fun onOpened(camera: CameraDevice) {
                opening = false
                if (stopped) { camera.close(); quitIfDone(); return }
                device = camera
                runCatching { begin(camera, images) }.onFailure { fail(it) }
            }
            override fun onDisconnected(camera: CameraDevice) = lost(camera)
            override fun onError(camera: CameraDevice, error: Int) = lost(camera)
            private fun lost(camera: CameraDevice) { opening = false; camera.close(); fail(null); quitIfDone() }
        }, handler)
        opening = true   // the callbacks run on this thread, so none can have run yet
    }

    private fun begin(camera: CameraDevice, images: ImageReader) {
        val request = camera.createCaptureRequest(CameraDevice.TEMPLATE_PREVIEW).apply { addTarget(images.surface) }.build()
        val onCameraThread = Executor { handler.post(it) }
        camera.createCaptureSession(SessionConfiguration(SessionConfiguration.SESSION_REGULAR, listOf(OutputConfiguration(images.surface)), onCameraThread,
            object : CameraCaptureSession.StateCallback() {
                override fun onConfigured(s: CameraCaptureSession) {
                    if (stopped) { s.close(); return }
                    session = s
                    runCatching { s.setRepeatingRequest(request, null, handler) }.onFailure { fail(it) }
                }
                override fun onConfigureFailed(s: CameraCaptureSession) = fail(null)
            }))
    }

    private fun count(image: Image): Int? {
        val w = image.width
        val h = image.height
        val plane = image.planes[0]
        val buffer = plane.buffer
        val luma = ByteArray(w * h)
        for (y in 0 until h) {
            buffer.position(y * plane.rowStride)
            buffer.get(luma, y * w, w)
        }
        if (Frames.tooDark(luma)) return null
        val upright = Frames.rotate(luma, w, h, turn)
        val sideways = turn == 90 || turn == 270
        val uw = if (sideways) h else w
        val uh = if (sideways) w else h
        // The face finder needs an RGB_565 picture with an even width.
        val even = uw and 1.inv()
        val pixels = IntArray(even * uh)
        for (y in 0 until uh) for (x in 0 until even) {
            val v = upright[y * uw + x].toInt() and 0xff
            pixels[y * even + x] = (0xff shl 24) or (v shl 16) or (v shl 8) or v
        }
        val bitmap = Bitmap.createBitmap(pixels, even, uh, Bitmap.Config.RGB_565)
        return try {
            FaceDetector(even, uh, MAX_FACES).findFaces(bitmap, arrayOfNulls<FaceDetector.Face>(MAX_FACES))
        } finally {
            bitmap.recycle()
            luma.fill(0); upright.fill(0); pixels.fill(0)
        }
    }
}
