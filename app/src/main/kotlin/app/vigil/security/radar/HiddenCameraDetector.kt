package app.vigil.security.radar

import android.Manifest
import android.content.Context
import android.content.pm.PackageManager
import android.graphics.ImageFormat
import android.hardware.camera2.CameraAccessException
import android.hardware.camera2.CameraCaptureSession
import android.hardware.camera2.CameraCharacteristics
import android.hardware.camera2.CameraDevice
import android.hardware.camera2.CameraManager
import android.hardware.camera2.CaptureRequest
import android.media.ImageReader
import android.os.Handler
import android.os.HandlerThread
import android.util.Size
import android.view.Surface
import android.view.WindowManager
import androidx.core.content.ContextCompat
import app.vigil.security.core.EventKind
import app.vigil.security.core.EventLog
import app.vigil.security.core.Severity
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import java.nio.ByteBuffer
import kotlin.math.abs
import kotlin.math.max
import kotlin.math.min
import kotlin.math.sqrt

/**
 * Detects hidden surveillance cameras using two methods:
 *
 * 1. **IR Detection**: Spy cameras use infrared illuminators for night vision. Many phone camera
 *    sensors pick up near-IR light that is invisible to the human eye. In a dark room, IR LEDs
 *    appear as bright point sources on the camera preview. Phones with a strong IR-cut filter
 *    cannot see this at all, so run the remote-control self test first.
 *
 * 2. **Lens Reflection**: Camera lenses produce characteristic specular reflections when hit
 *    by a directed light source (phone flashlight). The detector spots small, round, very bright
 *    highlights. Shiny screws, chrome and glass also do this, so treat hits as "look closer",
 *    not as proof.
 *
 * A detection is only reported after it persists at the same spot for several analysed frames.
 * All processing runs locally on-device. No images are stored or transmitted.
 */
object HiddenCameraDetector {

    enum class ScanMode { IR, LENS_REFLECTION }
    enum class AnomalyType { IR_SOURCE, LENS_REFLECTION }

    data class Anomaly(
        val type: AnomalyType,
        val x: Float,           // 0..1, in the upright preview as the user sees it
        val y: Float,           // 0..1, in the upright preview as the user sees it
        val confidence: Float,  // 0..1
        val intensity: Int,     // raw brightness value 0-255
        val radius: Float,      // estimated size in normalised units
        val frames: Int = 1     // consecutive analysed frames this spot has been seen
    )

    data class ScanResult(
        val mode: ScanMode,
        val anomalies: List<Anomaly>,
        val frameWidth: Int,
        val frameHeight: Int,
        val timestampMs: Long = System.currentTimeMillis()
    )

    /** What the preview view needs: the buffer size to request and the upright aspect ratio (width / height). */
    data class PreviewConfig(val bufferWidth: Int, val bufferHeight: Int, val uprightAspect: Float)

    // ── Public state ────────────────────────────────────────────────────────
    private val _scanning = MutableStateFlow(false)
    val scanning: StateFlow<Boolean> = _scanning

    private val _currentMode = MutableStateFlow(ScanMode.IR)
    val currentMode: StateFlow<ScanMode> = _currentMode

    private val _latestResult = MutableStateFlow<ScanResult?>(null)
    val latestResult: StateFlow<ScanResult?> = _latestResult

    private val _history = MutableStateFlow<List<ScanResult>>(emptyList())
    val history: StateFlow<List<ScanResult>> = _history

    private val _status = MutableStateFlow("Not scanning")
    /** Human-readable state: "Camera starting", "Scanning", "Scene too bright...", or an error. */
    val status: StateFlow<String> = _status

    private val _framesAnalysed = MutableStateFlow(0)
    /** Number of frames that have really been analysed in this session. */
    val framesAnalysed: StateFlow<Int> = _framesAnalysed

    // ── Camera internals ────────────────────────────────────────────────────
    private val lock = Any()
    private var cameraDevice: CameraDevice? = null
    private var captureSession: CameraCaptureSession? = null
    private var imageReader: ImageReader? = null
    private var bgThread: HandlerThread? = null
    private var bgHandler: Handler? = null
    private var previewSurface: Surface? = null
    private var sessionToken = 0

    // Characteristics of the opened camera, used to map sensor coordinates onto the upright preview
    @Volatile private var rotationDeg = 0
    private var isoRange: android.util.Range<Int>? = null
    private var exposureRange: android.util.Range<Long>? = null
    private var manualSensor = false
    private var torchAvailable = false

    // ── Detection thresholds ────────────────────────────────────────────────

    private const val IR_BRIGHTNESS_THRESHOLD = 220
    private const val IR_CLUSTER_MIN_PIXELS = 3
    private const val IR_CLUSTER_MAX_RADIUS = 40
    private const val LENS_BRIGHTNESS_THRESHOLD = 235
    private const val LENS_CLUSTER_MAX_RADIUS = 30

    /** Frame analysis runs every N-th frame to save battery. */
    private const val ANALYSE_EVERY_N_FRAMES = 3

    /** A spot must persist this many analysed frames before it is reported. */
    internal const val CONFIRM_FRAMES = 3

    /** If more than this share of the frame is bright, the scene is washed out and no point source can be told apart. */
    private const val MAX_BRIGHT_SHARE = 0.04f

    private const val MAX_COMPONENTS = 150
    private const val DOWNSAMPLE = 2

    private var frameCounter = 0
    private var tracked = listOf<Anomaly>()

    // ── Scanning tips ───────────────────────────────────────────────────────

    val irScanTips = listOf(
        "Turn off all lights in the room",
        "Close curtains and blinds",
        "Slowly pan your phone camera around the room",
        "Look for small bright dots on the screen",
        "Pay special attention to: smoke detectors, clocks, picture frames, power outlets, and air vents",
        "Check behind mirrors and in bathroom fixtures"
    )

    val lensScanTips = listOf(
        "Turn on your phone's flashlight",
        "Hold the phone at arm's length",
        "Slowly sweep the flashlight across surfaces",
        "Look for small bright circular reflections",
        "A camera lens produces a distinctive round glint different from flat surfaces",
        "Check: USB chargers, alarm clocks, TV bezels, shower heads, light fixtures"
    )

    // ── Public API ──────────────────────────────────────────────────────────

    fun hasCameraPermission(ctx: Context): Boolean =
        ContextCompat.checkSelfPermission(ctx, Manifest.permission.CAMERA) == PackageManager.PERMISSION_GRANTED

    /** Picks the buffer size and tells the UI the upright aspect ratio so the preview is not stretched. Null if there is no rear camera. */
    fun previewConfig(ctx: Context): PreviewConfig? {
        val cm = ctx.getSystemService(Context.CAMERA_SERVICE) as? CameraManager ?: return null
        return try {
            val id = rearCameraId(cm) ?: return null
            val chars = cm.getCameraCharacteristics(id)
            val size = chooseSize(chars)
            val rot = computeRotation(ctx, chars)
            val swap = rot == 90 || rot == 270
            PreviewConfig(size.width, size.height, if (swap) size.height.toFloat() / size.width else size.width.toFloat() / size.height)
        } catch (_: Exception) { null }
    }

    /**
     * Start a scan session. The caller provides a [preview] surface for the camera
     * viewfinder (from a SurfaceView in the Compose UI). Safe to call from the main thread.
     */
    fun startScan(ctx: Context, mode: ScanMode, preview: Surface) {
        synchronized(lock) {
            if (_scanning.value) return
            if (!hasCameraPermission(ctx)) {
                _status.value = "Camera permission is not granted"
                EventLog.add(EventKind.RADAR, Severity.LOW, "Camera permission not granted", "Hidden camera scan could not start")
                return
            }
            _currentMode.value = mode
            _scanning.value = true
            _status.value = "Camera starting"
            _framesAnalysed.value = 0
            _latestResult.value = null
            previewSurface = preview
            frameCounter = 0
            tracked = emptyList()
            sessionToken++

            val t = HandlerThread("CameraRadar").also { it.start() }
            bgThread = t
            bgHandler = Handler(t.looper)

            openCamera(ctx.applicationContext, sessionToken)
        }
    }

    fun stopScan() {
        synchronized(lock) {
            val wasScanning = _scanning.value
            _scanning.value = false
            sessionToken++
            try { captureSession?.stopRepeating() } catch (_: Exception) {}
            try { captureSession?.close() } catch (_: Exception) {}
            try { cameraDevice?.close() } catch (_: Exception) {}
            try { imageReader?.close() } catch (_: Exception) {}
            try { bgThread?.quitSafely() } catch (_: Exception) {}
            captureSession = null
            cameraDevice = null
            imageReader = null
            bgThread = null
            bgHandler = null
            previewSurface = null
            tracked = emptyList()
            if (wasScanning && !_status.value.startsWith("Error") && !_status.value.startsWith("Camera permission")) _status.value = "Not scanning"
        }
    }

    fun switchMode(mode: ScanMode) {
        synchronized(lock) {
            _currentMode.value = mode
            tracked = emptyList()
            if (_scanning.value) rebuildCaptureRequest()
        }
    }

    fun clearHistory() { _history.value = emptyList() }

    private class ShotAsk {
        private val ready = java.util.concurrent.CountDownLatch(1)
        @Volatile private var shot: CameraShot? = null
        fun fill(s: CameraShot) { shot = s; ready.countDown() }
        fun await(ms: Long): CameraShot? { ready.await(ms, java.util.concurrent.TimeUnit.MILLISECONDS); return shot }
    }
    private val shotAsked = java.util.concurrent.atomic.AtomicReference<ShotAsk?>(null)

    /**
     * What the camera sees at this moment, small and upright, or null when no scan runs. Made only when asked for, kept
     * nowhere, and turned into colors on the caller's thread. Blocks for up to half a second: never call it on the main thread.
     */
    fun snapshot(): android.graphics.Bitmap? {
        if (!_scanning.value) return null
        val ask = ShotAsk()
        shotAsked.set(ask)
        val shot = try { ask.await(500) } finally { shotAsked.compareAndSet(ask, null) } ?: return null
        return android.graphics.Bitmap.createBitmap(shot.argb(), shot.width, shot.height, android.graphics.Bitmap.Config.ARGB_8888)
    }

    // ── Camera setup ────────────────────────────────────────────────────────

    private fun rearCameraId(cm: CameraManager): String? =
        cm.cameraIdList.firstOrNull { id ->
            cm.getCameraCharacteristics(id).get(CameraCharacteristics.LENS_FACING) == CameraCharacteristics.LENS_FACING_BACK
        }

    private fun chooseSize(chars: CameraCharacteristics): Size {
        val map = chars.get(CameraCharacteristics.SCALER_STREAM_CONFIGURATION_MAP)
        return map?.getOutputSizes(ImageFormat.YUV_420_888)
            ?.filter { it.width <= 1280 && it.height <= 960 }
            ?.maxByOrNull { it.width * it.height }
            ?: Size(640, 480)
    }

    /** Clockwise rotation (degrees) needed to turn the sensor image into what the user sees on screen. */
    @Suppress("DEPRECATION")
    private fun computeRotation(ctx: Context, chars: CameraCharacteristics): Int {
        val sensor = chars.get(CameraCharacteristics.SENSOR_ORIENTATION) ?: 90
        val wm = ctx.getSystemService(Context.WINDOW_SERVICE) as? WindowManager
        val display = when (wm?.defaultDisplay?.rotation) {
            Surface.ROTATION_90 -> 90
            Surface.ROTATION_180 -> 180
            Surface.ROTATION_270 -> 270
            else -> 0
        }
        return ((sensor - display) % 360 + 360) % 360
    }

    private fun fail(msg: String) {
        _status.value = "Error: $msg"
        EventLog.add(EventKind.RADAR, Severity.LOW, "Hidden camera scan failed", msg)
        stopScan()
    }

    private fun openCamera(ctx: Context, token: Int) {
        val cm = ctx.getSystemService(Context.CAMERA_SERVICE) as CameraManager
        val pair = try {
            val id = rearCameraId(cm)
            if (id == null) null else id to cm.getCameraCharacteristics(id)
        } catch (e: CameraAccessException) {
            fail("Camera is unavailable (${e.message})"); return
        }
        if (pair == null) { fail("No rear camera found"); return }
        val cameraId = pair.first
        val chars = pair.second

        val previewSize = chooseSize(chars)
        rotationDeg = computeRotation(ctx, chars)
        isoRange = chars.get(CameraCharacteristics.SENSOR_INFO_SENSITIVITY_RANGE)
        exposureRange = chars.get(CameraCharacteristics.SENSOR_INFO_EXPOSURE_TIME_RANGE)
        manualSensor = chars.get(CameraCharacteristics.REQUEST_AVAILABLE_CAPABILITIES)
            ?.contains(CameraCharacteristics.REQUEST_AVAILABLE_CAPABILITIES_MANUAL_SENSOR) == true
        torchAvailable = chars.get(CameraCharacteristics.FLASH_INFO_AVAILABLE) == true

        imageReader = ImageReader.newInstance(previewSize.width, previewSize.height, ImageFormat.YUV_420_888, 2).apply {
            setOnImageAvailableListener({ reader ->
                val image = try { reader.acquireLatestImage() } catch (_: Exception) { null } ?: return@setOnImageAvailableListener
                try {
                    frameCounter++
                    if (frameCounter % ANALYSE_EVERY_N_FRAMES == 0 && _scanning.value) {
                        val p = image.planes
                        analyseFrame(p[0].buffer, p[1].buffer, p[2].buffer, image.width, image.height, p[0].rowStride, p[1].rowStride, p[1].pixelStride)
                    } else shotAsked.getAndSet(null)?.let { ask ->
                        // Between two analyzed frames, so the detector never waits for it.
                        val p = image.planes
                        ask.fill(CameraShot.copy(p[0].buffer, p[1].buffer, p[2].buffer, image.width, image.height, p[0].rowStride, p[1].rowStride, p[1].pixelStride, rotationDeg))
                    }
                } catch (_: Exception) {
                } finally {
                    image.close()
                }
            }, bgHandler)
        }

        try {
            @Suppress("MissingPermission")
            cm.openCamera(cameraId, object : CameraDevice.StateCallback() {
                override fun onOpened(camera: CameraDevice) {
                    synchronized(lock) {
                        if (token != sessionToken || !_scanning.value) { camera.close(); return }
                        cameraDevice = camera
                        createCaptureSession(camera, token)
                    }
                }
                override fun onDisconnected(camera: CameraDevice) {
                    camera.close()
                    if (token == sessionToken) { _status.value = "Error: camera was taken by another app"; stopScan() }
                }
                override fun onError(camera: CameraDevice, error: Int) {
                    camera.close()
                    if (token == sessionToken) fail("camera error $error")
                }
            }, bgHandler)
        } catch (e: SecurityException) {
            fail("camera permission denied")
        } catch (e: CameraAccessException) {
            fail("camera unavailable (${e.message})")
        }
    }

    @Suppress("DEPRECATION")
    private fun createCaptureSession(camera: CameraDevice, token: Int) {
        val surfaces = mutableListOf<Surface>()
        imageReader?.surface?.let { surfaces.add(it) }
        previewSurface?.takeIf { it.isValid }?.let { surfaces.add(it) }
        if (surfaces.isEmpty()) { fail("no surface to draw the preview on"); return }

        try {
            camera.createCaptureSession(surfaces, object : CameraCaptureSession.StateCallback() {
                override fun onConfigured(session: CameraCaptureSession) {
                    synchronized(lock) {
                        if (token != sessionToken || !_scanning.value) { session.close(); return }
                        captureSession = session
                        rebuildCaptureRequest()
                    }
                }
                override fun onConfigureFailed(session: CameraCaptureSession) { if (token == sessionToken) fail("could not configure the camera") }
            }, bgHandler)
        } catch (e: Exception) {
            fail("could not start the camera session (${e.message})")
        }
    }

    private fun rebuildCaptureRequest() {
        val camera = cameraDevice ?: return
        val session = captureSession ?: return
        try {
            val builder = camera.createCaptureRequest(CameraDevice.TEMPLATE_PREVIEW)
            imageReader?.surface?.let { builder.addTarget(it) }
            previewSurface?.takeIf { it.isValid }?.let { builder.addTarget(it) }

            when (_currentMode.value) {
                ScanMode.IR -> {
                    builder.set(CaptureRequest.FLASH_MODE, CaptureRequest.FLASH_MODE_OFF)
                    val iso = isoRange
                    val exp = exposureRange
                    if (manualSensor && iso != null && exp != null) {
                        // Long-ish exposure and high ISO to pull in faint IR, clamped to what this sensor supports
                        builder.set(CaptureRequest.CONTROL_AE_MODE, CaptureRequest.CONTROL_AE_MODE_OFF)
                        builder.set(CaptureRequest.SENSOR_SENSITIVITY, 3200.coerceIn(iso.lower, iso.upper))
                        builder.set(CaptureRequest.SENSOR_EXPOSURE_TIME, 33_333_333L.coerceIn(exp.lower, exp.upper))
                    }
                    // Without manual sensor control the camera stays on auto exposure; detection still runs.
                }
                ScanMode.LENS_REFLECTION -> {
                    builder.set(CaptureRequest.CONTROL_AE_MODE, CaptureRequest.CONTROL_AE_MODE_ON)
                    builder.set(CaptureRequest.FLASH_MODE, if (torchAvailable) CaptureRequest.FLASH_MODE_TORCH else CaptureRequest.FLASH_MODE_OFF)
                }
            }
            session.setRepeatingRequest(builder.build(), null, bgHandler)
            _status.value = when {
                _currentMode.value == ScanMode.LENS_REFLECTION && !torchAvailable -> "Scanning (this phone has no flash, so reflections will be weak)"
                _currentMode.value == ScanMode.IR && !manualSensor -> "Scanning (this phone cannot lock exposure, IR sensitivity is limited)"
                else -> "Scanning"
            }
        } catch (e: Exception) {
            _status.value = "Error: ${e.message ?: "could not start the preview"}"
        }
    }

    // ── Frame analysis ──────────────────────────────────────────────────────

    /**
     * Analyse a single Y-plane (luminance) frame for bright point sources using connected components
     * on a down-sampled brightness mask (linear in the number of pixels). Runs on the camera thread.
     */
    private fun analyseFrame(yBuffer: ByteBuffer, uBuffer: ByteBuffer, vBuffer: ByteBuffer, width: Int, height: Int, rowStride: Int,
                             uvRowStride: Int, uvPixelStride: Int) {
        val mode = _currentMode.value
        val threshold = if (mode == ScanMode.IR) IR_BRIGHTNESS_THRESHOLD else LENS_BRIGHTNESS_THRESHOLD
        val maxRadius = if (mode == ScanMode.IR) IR_CLUSTER_MAX_RADIUS else LENS_CLUSTER_MAX_RADIUS

        val gw = width / DOWNSAMPLE
        val gh = height / DOWNSAMPLE
        val mask = BooleanArray(gw * gh)
        var brightCount = 0
        val cap = yBuffer.limit()
        for (gy in 0 until gh) {
            val rowBase = gy * DOWNSAMPLE * rowStride
            for (gx in 0 until gw) {
                val idx = rowBase + gx * DOWNSAMPLE
                if (idx >= cap) continue
                if ((yBuffer.get(idx).toInt() and 0xFF) >= threshold) { mask[gy * gw + gx] = true; brightCount++ }
            }
        }
        _framesAnalysed.value = _framesAnalysed.value + 1

        if (brightCount.toFloat() / (gw * gh) > MAX_BRIGHT_SHARE) {
            _status.value = "Scene too bright: turn the lights off or point at a darker area"
            tracked = emptyList()
            publishResult(mode, emptyList(), width, height)
            return
        } else if (_status.value.startsWith("Scene too bright")) {
            _status.value = "Scanning"
        }
        if (brightCount == 0) { tracked = emptyList(); publishResult(mode, emptyList(), width, height); return }

        // Connected components (8-neighbourhood) with an explicit int stack
        val visited = BooleanArray(gw * gh)
        val stack = IntArray(gw * gh)
        val found = mutableListOf<Anomaly>()
        var components = 0
        var spots = 0   // bright spots big enough to judge: a screen or keyboard makes dozens, a camera's IR light a few
        val uCap = uBuffer.limit(); val vCap = vBuffer.limit()
        for (start in mask.indices) {
            if (!mask[start] || visited[start]) continue
            if (++components > MAX_COMPONENTS) break
            var sp = 0
            stack[sp++] = start; visited[start] = true
            var count = 0
            var sumX = 0L; var sumY = 0L; var sumLum = 0L; var sumU = 0L; var sumV = 0L; var chroma = 0
            var minX = Int.MAX_VALUE; var maxX = -1; var minY = Int.MAX_VALUE; var maxY = -1
            while (sp > 0) {
                val cur = stack[--sp]
                val cx = cur % gw; val cy = cur / gw
                count++; sumX += cx; sumY += cy
                val idx = cy * DOWNSAMPLE * rowStride + cx * DOWNSAMPLE
                if (idx < cap) sumLum += yBuffer.get(idx).toInt() and 0xFF
                // Color (the chroma planes are half size, the same grid as this down-sampled mask)
                val ci = cy * uvRowStride + cx * uvPixelStride
                if (ci < uCap && ci < vCap) { sumU += uBuffer.get(ci).toInt() and 0xFF; sumV += vBuffer.get(ci).toInt() and 0xFF; chroma++ }
                if (cx < minX) minX = cx; if (cx > maxX) maxX = cx
                if (cy < minY) minY = cy; if (cy > maxY) maxY = cy
                for (dy in -1..1) for (dx in -1..1) {
                    if (dx == 0 && dy == 0) continue
                    val nx = cx + dx; val ny = cy + dy
                    if (nx < 0 || ny < 0 || nx >= gw || ny >= gh) continue
                    val ni = ny * gw + nx
                    if (mask[ni] && !visited[ni]) { visited[ni] = true; stack[sp++] = ni }
                }
            }
            if (count < IR_CLUSTER_MIN_PIXELS) continue
            spots++

            val bw = (maxX - minX + 1) * DOWNSAMPLE
            val bh = (maxY - minY + 1) * DOWNSAMPLE
            val radiusPx = max(bw, bh) / 2f
            if (radiusPx > maxRadius) continue // too large: probably a lamp or window

            val cxPx = (sumX.toFloat() / count) * DOWNSAMPLE
            val cyPx = (sumY.toFloat() / count) * DOWNSAMPLE
            val avgIntensity = (sumLum / count).toInt()

            // Roundness: bounding box close to square and the blob filling a circle's worth of the box
            val aspect = min(bw, bh).toFloat() / max(bw, bh)
            val fill = (count * DOWNSAMPLE * DOWNSAMPLE).toFloat() / (Math.PI.toFloat() * radiusPx * radiusPx).coerceAtLeast(1f)
            val circularity = (aspect * (1f - abs(1f - fill).coerceAtMost(1f))).coerceIn(0f, 1f)

            // Shape and color decide what it can be (see LightSpots): letters and pictures on a TV, keyboard keys and colored
            // indicator lights are visible light, not a camera's round infrared dot or a lens glinting in the flash.
            val spot = LightSpots.Spot(count, radiusPx, circularity, avgIntensity,
                if (chroma > 0) (sumU / chroma).toInt() else 128, if (chroma > 0) (sumV / chroma).toInt() else 128)
            val type = if (mode == ScanMode.LENS_REFLECTION) AnomalyType.LENS_REFLECTION else AnomalyType.IR_SOURCE
            val confidence = (if (mode == ScanMode.LENS_REFLECTION) LightSpots.lensConfidence(spot, maxRadius)
                else LightSpots.irConfidence(spot, threshold, maxRadius)) ?: continue
            if (confidence < 0.3f) continue

            val (ux, uy) = toUpright(cxPx / width, cyPx / height)
            found.add(Anomaly(type, ux, uy, confidence, avgIntensity, radiusPx / max(width, height)))
        }

        // A screen, keyboard or string of lights fills the view with bright spots: nothing in it can be told apart.
        if (LightSpots.crowded(spots) || components > MAX_COMPONENTS) {
            _status.value = "Too many lights in view (a screen, keyboard or lamp): point away from them and scan one area at a time"
            tracked = emptyList()
            publishResult(mode, emptyList(), width, height)
            return
        } else if (_status.value.startsWith("Too many lights")) {
            _status.value = "Scanning"
        }

        // Temporal confirmation: only spots that persist across several analysed frames are reported
        val confirmed = mutableListOf<Anomaly>()
        val next = mutableListOf<Anomaly>()
        for (a in found) {
            val prev = tracked.firstOrNull { it.type == a.type && abs(it.x - a.x) < 0.04f && abs(it.y - a.y) < 0.04f }
            val withCount = a.copy(frames = (prev?.frames ?: 0) + 1)
            next.add(withCount)
            if (withCount.frames >= CONFIRM_FRAMES) confirmed.add(withCount)
        }
        tracked = next
        publishResult(mode, confirmed, width, height)
    }

    /** Rotates normalised sensor coordinates clockwise by [rotationDeg] so they match the upright preview. */
    private fun toUpright(nx: Float, ny: Float): Pair<Float, Float> = when (rotationDeg) {
        90 -> (1f - ny) to nx
        180 -> (1f - nx) to (1f - ny)
        270 -> ny to (1f - nx)
        else -> nx to ny
    }

    private fun publishResult(mode: ScanMode, anomalies: List<Anomaly>, w: Int, h: Int) {
        val now = System.currentTimeMillis()
        val result = ScanResult(mode, anomalies, w, h, now)
        _latestResult.value = result

        if (anomalies.isNotEmpty()) {
            // Add to history only when a new spot is confirmed, dedup by proximity + time
            val hist = _history.value.toMutableList()
            val isDuplicate = hist.any { prev ->
                prev.mode == mode &&
                    now - prev.timestampMs < 8_000 &&
                    prev.anomalies.any { pa -> anomalies.any { na -> abs(pa.x - na.x) < 0.06f && abs(pa.y - na.y) < 0.06f } }
            }
            if (!isDuplicate) {
                hist.add(0, result)
                if (hist.size > 100) hist.removeAt(hist.lastIndex)
                _history.value = hist
                EventLog.add(
                    EventKind.RADAR, Severity.MEDIUM,
                    "Possible hidden camera signature",
                    "${anomalies.size} ${if (mode == ScanMode.IR) "infrared light source" else "lens-like reflection"}" +
                        "${if (anomalies.size == 1) "" else "s"} confirmed over $CONFIRM_FRAMES frames. Inspect the spot; this is not proof."
                )
            }
        }
    }

    // ── Utility ─────────────────────────────────────────────────────────────

    /**
     * No API reports whether a phone's camera filters out near-IR, so this cannot be answered by code.
     * Use [irSelfTestInstructions] to check with a TV remote.
     */
    val irCapabilityNote = "Whether this phone's camera can see infrared is not reported by Android. Run the remote-control test below to find out."

    /** A self-test instruction: user points phone at a TV remote pressing a button. */
    val irSelfTestInstructions = "Point your phone camera at a TV remote control. " +
        "Press and hold any button on the remote. You should see a bright purple/white " +
        "light from the remote's IR LED on your phone screen. If you can see it, your " +
        "phone can detect hidden IR cameras. If you cannot, this phone's camera blocks infrared " +
        "and IR scanning will find nothing."
}
