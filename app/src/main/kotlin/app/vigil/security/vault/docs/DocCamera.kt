package app.vigil.security.vault.docs

import android.annotation.SuppressLint
import android.content.Context
import android.graphics.ImageFormat
import android.hardware.camera2.CameraCaptureSession
import android.hardware.camera2.CameraCharacteristics
import android.hardware.camera2.CameraDevice
import android.hardware.camera2.CameraManager
import android.hardware.camera2.CameraMetadata
import android.hardware.camera2.CaptureFailure
import android.hardware.camera2.CaptureRequest
import android.hardware.camera2.CaptureResult
import android.hardware.camera2.TotalCaptureResult
import android.hardware.camera2.params.OutputConfiguration
import android.hardware.camera2.params.SessionConfiguration
import android.media.ImageReader
import android.os.Handler
import android.os.HandlerThread
import android.os.Looper
import android.util.Size
import android.view.Surface
import android.view.SurfaceHolder
import app.vigil.security.core.CrashReporter
import java.util.concurrent.Executor
import kotlin.math.abs

/**
 * The back camera for a document: a live picture on [surface] and one photo at a time, handed over as bytes in memory. There is no
 * camera app in between and no file, so nothing can reach the gallery. One use: [start] once, [close] when the screen goes away.
 * The callbacks run on the main thread.
 */
internal class DocCamera(
    ctx: Context, private val choice: Choice, private val surface: Surface, displayDegrees: Int,
    private val onReady: () -> Unit, private val onPhoto: (ByteArray) -> Unit, private val onError: (String) -> Unit,
) {
    class Choice(val id: String, val preview: Size, val photo: Size, val sensor: Int, val light: Boolean, val focus: Int?) {
        /** Width over height of the live picture on a screen turned by [displayDegrees]. */
        fun aspect(displayDegrees: Int) = if ((sensor - displayDegrees + 360) % 180 == 0) preview.width.toFloat() / preview.height else preview.height.toFloat() / preview.width
    }

    companion object {
        /** Enough for small print on a letter-size page; more only costs memory. */
        private const val PHOTO_DOTS = 12_500_000L

        /** Null when the phone has no usable back camera. Asks the camera service: not on the main thread. */
        fun choose(ctx: Context): Choice? = try {
            val m = ctx.getSystemService(CameraManager::class.java)
            m.cameraIdList.firstNotNullOfOrNull { id ->
                val c = m.getCameraCharacteristics(id)
                if (c[CameraCharacteristics.LENS_FACING] != CameraCharacteristics.LENS_FACING_BACK) return@firstNotNullOfOrNull null
                val map = c[CameraCharacteristics.SCALER_STREAM_CONFIGURATION_MAP] ?: return@firstNotNullOfOrNull null
                val photos = map.getOutputSizes(ImageFormat.JPEG).orEmpty().filter { it.width.toLong() * it.height <= PHOTO_DOTS }
                val previews = map.getOutputSizes(SurfaceHolder::class.java).orEmpty().filter { it.width <= 1920 && it.height <= 1440 }
                fun shape(s: Size) = s.width.toFloat() / s.height
                // 4 to 3 is the whole sensor. The live picture must have the photo's shape, or the photo would show more than the person saw.
                val photo = photos.filter { p -> previews.any { abs(shape(it) - shape(p)) < 0.02f } }
                    .maxWithOrNull(compareBy({ abs(shape(it) - 4f / 3) < 0.02f }, { it.width.toLong() * it.height })) ?: return@firstNotNullOfOrNull null
                val preview = previews.filter { abs(shape(it) - shape(photo)) < 0.02f }.maxBy { it.width * it.height }
                val modes = c[CameraCharacteristics.CONTROL_AF_AVAILABLE_MODES] ?: intArrayOf()
                Choice(id, preview, photo, c[CameraCharacteristics.SENSOR_ORIENTATION] ?: 90, c[CameraCharacteristics.FLASH_INFO_AVAILABLE] == true,
                    listOf(CameraMetadata.CONTROL_AF_MODE_CONTINUOUS_PICTURE, CameraMetadata.CONTROL_AF_MODE_AUTO).firstOrNull { it in modes })
            }
        } catch (e: Exception) { CrashReporter.recordCaught("DocCamera.choose", e); null }

        private const val BUSY = "The camera is not available right now. Close other apps that use it and try again."
        private const val FOCUS_MS = 1500L
        private const val PHOTO_MS = 8000L
    }

    private val manager = ctx.getSystemService(CameraManager::class.java)
    private val thread = HandlerThread("vigil-doc-camera").apply { start() }
    private val handler = Handler(thread.looper)
    private val main = Handler(Looper.getMainLooper())
    private val turn = (choice.sensor - displayDegrees + 360) % 360

    // From here on touched only on the camera thread, except [closed].
    @Volatile private var closed = false
    /** openCamera has not answered yet: the thread must live until it does, or that camera is never closed. */
    private var opening = false
    private var device: CameraDevice? = null
    private var session: CameraCaptureSession? = null
    private var reader: ImageReader? = null
    private var light = false
    /** Waiting for the lens to settle before the photo. */
    private var focusing = false
    private var taking = false

    private fun fail(why: String) { main.post { if (!closed) onError(why) } }
    private val slowPhoto = Runnable { if (taking) { taking = false; focusing = false; fail("The photo did not arrive. Try again.") } }
    private val slowFocus = Runnable { if (focusing) shoot() }

    @SuppressLint("MissingPermission")   // the screen asks first; a permission taken away meanwhile ends in the catch
    fun start() = handler.post {
        if (closed) return@post
        try {
            val r = ImageReader.newInstance(choice.photo.width, choice.photo.height, ImageFormat.JPEG, 2); reader = r
            r.setOnImageAvailableListener({ from ->
                try {
                    from.acquireLatestImage()?.use { image ->
                        val b = image.planes[0].buffer; val bytes = ByteArray(b.remaining()); b.get(bytes)
                        handler.removeCallbacks(slowPhoto); taking = false
                        main.post { if (closed) bytes.fill(0) else onPhoto(bytes) }
                    }
                } catch (e: Exception) { taking = false; fail("The photo could not be read. Try again.") } catch (e: OutOfMemoryError) { taking = false; fail(DocImages.NO_MEMORY) }
            }, handler)
            opening = true
            manager.openCamera(choice.id, object : CameraDevice.StateCallback() {
                override fun onOpened(camera: CameraDevice) { opening = false; if (closed) { camera.close(); thread.quitSafely(); return }; device = camera; configure(camera, r) }
                override fun onDisconnected(camera: CameraDevice) = gone(camera)
                override fun onError(camera: CameraDevice, error: Int) = gone(camera)
                private fun gone(camera: CameraDevice) { opening = false; camera.close(); device = null; session = null; if (closed) thread.quitSafely() else fail(BUSY) }
            }, handler)
        } catch (e: Exception) { opening = false; fail(BUSY) }
    }

    private fun configure(camera: CameraDevice, r: ImageReader) = try {
        camera.createCaptureSession(SessionConfiguration(SessionConfiguration.SESSION_REGULAR, listOf(OutputConfiguration(surface), OutputConfiguration(r.surface)), Executor { handler.post(it) },
            object : CameraCaptureSession.StateCallback() {
                override fun onConfigured(s: CameraCaptureSession) { if (closed) return; session = s; if (live()) main.post { if (!closed) onReady() } }
                override fun onConfigureFailed(s: CameraCaptureSession) = fail(BUSY)
            }))
    } catch (e: Exception) { fail(BUSY) }

    private fun request(template: Int, target: Surface) = device!!.createCaptureRequest(template).apply {
        addTarget(target)
        choice.focus?.let { set(CaptureRequest.CONTROL_AF_MODE, it) }
        set(CaptureRequest.CONTROL_AE_MODE, CameraMetadata.CONTROL_AE_MODE_ON)
        if (light) set(CaptureRequest.FLASH_MODE, CameraMetadata.FLASH_MODE_TORCH)
    }

    private val watch = object : CameraCaptureSession.CaptureCallback() {
        override fun onCaptureCompleted(s: CameraCaptureSession, q: CaptureRequest, result: TotalCaptureResult) {
            if (!focusing) return
            val af = result[CaptureResult.CONTROL_AF_STATE]
            if (af == CaptureResult.CONTROL_AF_STATE_FOCUSED_LOCKED || af == CaptureResult.CONTROL_AF_STATE_NOT_FOCUSED_LOCKED) shoot()
        }
    }
    private fun live(): Boolean = try { session!!.setRepeatingRequest(request(CameraDevice.TEMPLATE_PREVIEW, surface).build(), watch, handler); true } catch (e: Exception) { fail(BUSY); false }

    fun light(on: Boolean) { handler.post { if (closed || session == null || !choice.light) return@post; light = on; if (!taking) live() } }

    /** Focuses, then takes one photo. More taps while one is on its way do nothing. */
    fun take() { handler.post {
        val s = session
        if (closed || s == null || taking) return@post
        taking = true; handler.postDelayed(slowPhoto, PHOTO_MS)
        if (choice.focus == null) { shoot(); return@post }
        try {
            focusing = true; handler.postDelayed(slowFocus, FOCUS_MS)
            s.capture(request(CameraDevice.TEMPLATE_PREVIEW, surface).apply { set(CaptureRequest.CONTROL_AF_TRIGGER, CameraMetadata.CONTROL_AF_TRIGGER_START) }.build(), watch, handler)
        } catch (e: Exception) { shoot() }
    } }

    private fun shoot() {
        focusing = false; handler.removeCallbacks(slowFocus)
        try {
            val s = session!!
            s.capture(request(CameraDevice.TEMPLATE_STILL_CAPTURE, reader!!.surface).apply { set(CaptureRequest.JPEG_ORIENTATION, turn); set(CaptureRequest.JPEG_QUALITY, 95) }.build(), object : CameraCaptureSession.CaptureCallback() {
                override fun onCaptureFailed(s: CameraCaptureSession, q: CaptureRequest, f: CaptureFailure) { handler.removeCallbacks(slowPhoto); taking = false; fail("The photo did not work. Try again.") }
            }, handler)
            // Lets the lens follow again for the next page.
            if (choice.focus != null) s.capture(request(CameraDevice.TEMPLATE_PREVIEW, surface).apply { set(CaptureRequest.CONTROL_AF_TRIGGER, CameraMetadata.CONTROL_AF_TRIGGER_CANCEL) }.build(), null, handler)
        } catch (e: Exception) { handler.removeCallbacks(slowPhoto); taking = false; fail(BUSY) }
    }

    fun close() {
        closed = true
        handler.post {
            handler.removeCallbacks(slowPhoto); handler.removeCallbacks(slowFocus)
            runCatching { session?.close() }; runCatching { device?.close() }; runCatching { reader?.close() }
            session = null; device = null; reader = null
            if (!opening) thread.quitSafely()
        }
    }
}
