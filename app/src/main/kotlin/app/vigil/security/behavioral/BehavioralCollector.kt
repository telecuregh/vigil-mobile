package app.vigil.security.behavioral

import android.app.Activity
import android.content.Context
import android.hardware.Sensor
import android.hardware.SensorEvent
import android.hardware.SensorEventListener
import android.hardware.SensorManager
import android.os.SystemClock
import android.view.KeyEvent
import android.view.MotionEvent
import android.view.Window
import app.vigil.security.core.Prefs
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.atomic.AtomicLong
import kotlin.math.abs
import kotlin.math.atan2
import kotlin.math.sqrt

/**
 * Collects behavioral biometric data from multiple sensor sources:
 * accelerometer, gyroscope, touch events, typing timings, and usage
 * patterns.  All data stays on-device and is consumed by
 * [BehavioralEngine] to build the 32-dimensional feature vector used
 * for continuous authentication.
 */
object BehavioralCollector : SensorEventListener {

    // ── Data classes ─────────────────────────────────────────────────────────

    data class SensorSample(
        val timestamp: Long,
        val ax: Float, val ay: Float, val az: Float,
        val gx: Float, val gy: Float, val gz: Float
    )

    data class TouchSample(
        val x: Float,
        val y: Float,
        val pressure: Float,
        val size: Float,
        val velocity: Float,
        val timestamp: Long
    )

    data class KeyTimingSample(
        val keyDownTime: Long,
        val keyUpTime: Long,
        val digraphLatency: Long
    )

    // ── Internal event types consumed by BehavioralEngine ─────────────────────

    data class TouchEvent(
        val timestamp: Long,
        val pressure: Float,
        val touchArea: Float,
        val swipeVelocity: Float?,
        val swipeAngle: Float?
    )

    data class TypingEvent(
        val timestamp: Long,
        val keyPressDurationMs: Long?,
        val isDigraph: Boolean,
        val isDelete: Boolean
    )

    data class AccelPoint(
        val timestamp: Long,
        val x: Float, val y: Float, val z: Float
    )

    data class GyroPoint(
        val timestamp: Long,
        val x: Float, val y: Float, val z: Float
    )

    data class UsageEvent(
        val timestamp: Long,
        val category: String,
        val packageName: String
    )

    data class ScrollEvent(
        val timestamp: Long,
        val velocityY: Float
    )

    // ── Configuration ────────────────────────────────────────────────────────

    private const val MAX_TOUCH_EVENTS = 500
    private const val MAX_TYPING_EVENTS = 500
    private const val MAX_ACCEL_POINTS = 2000
    private const val MAX_GYRO_POINTS = 2000
    private const val MAX_USAGE_EVENTS = 200
    private const val MAX_SCROLL_EVENTS = 200
    private const val SENSOR_DELAY = SensorManager.SENSOR_DELAY_UI // ~16 Hz is plenty for gait/grip statistics and cheap on battery

    // ── State ────────────────────────────────────────────────────────────────

    private var sensorManager: SensorManager? = null
    @Volatile private var collecting = false
    private var sessionStartMs = 0L

    /** Bumped on every real touch / key / text interaction so the engine only learns when the user actually did something. */
    private val interactionSerial = AtomicLong(0)
    val interactions: Long get() = interactionSerial.get()

    /** True while sensor listeners are registered. */
    val isCollecting: Boolean get() = collecting

    private val touchEvents = CopyOnWriteArrayList<TouchEvent>()
    private val typingEvents = CopyOnWriteArrayList<TypingEvent>()
    private val accelPoints = CopyOnWriteArrayList<AccelPoint>()
    private val gyroPoints = CopyOnWriteArrayList<GyroPoint>()
    private val usageEvents = CopyOnWriteArrayList<UsageEvent>()
    private val scrollEvents = CopyOnWriteArrayList<ScrollEvent>()

    // Track previous touch for velocity/angle calculation
    private var lastTouchX = 0f
    private var lastTouchY = 0f
    private var lastTouchTime = 0L

    // Track previous key time for digraph latency
    private var lastKeyUpTime = 0L

    // ── Lifecycle ────────────────────────────────────────────────────────────

    /**
     * Start collecting sensor data.  Registers accelerometer and gyroscope
     * listeners and initializes the session clock.
     */
    @Synchronized
    fun startCollection(ctx: Context) {
        if (collecting) return
        val sm = ctx.applicationContext.getSystemService(Context.SENSOR_SERVICE) as? SensorManager ?: return
        collecting = true
        sessionStartMs = System.currentTimeMillis()
        sensorManager = sm
        sm.getDefaultSensor(Sensor.TYPE_ACCELEROMETER)?.let { sensor ->
            sm.registerListener(this, sensor, SENSOR_DELAY)
        }
        sm.getDefaultSensor(Sensor.TYPE_GYROSCOPE)?.let { sensor ->
            sm.registerListener(this, sensor, SENSOR_DELAY)
        }
    }

    /**
     * Stop collecting sensor data and unregister listeners.
     */
    @Synchronized
    fun stopCollection() {
        if (!collecting) return
        collecting = false
        try { sensorManager?.unregisterListener(this) } catch (_: Exception) {}
        sensorManager = null
    }

    /** Whether this phone has the motion sensors the gait/grip features need. */
    fun hasMotionSensors(ctx: Context): Boolean {
        val sm = ctx.getSystemService(Context.SENSOR_SERVICE) as? SensorManager ?: return false
        return sm.getDefaultSensor(Sensor.TYPE_ACCELEROMETER) != null
    }

    /**
     * Master switch used by the UI: persists the setting and starts or stops the sensors, the engine and the
     * trust manager together.
     */
    fun setEnabled(ctx: Context, enabled: Boolean) {
        Prefs.behavioralEnabled = enabled
        val app = ctx.applicationContext
        if (enabled) {
            BehavioralEngine.init(app)
            startCollection(app)
            BehavioralEngine.start()
            TrustManager.startMonitoring()
        } else {
            BehavioralEngine.stop()
            TrustManager.stopMonitoring()
            stopCollection()
            ProfileStore.flush()
        }
    }

    /**
     * Call from the host activity's onResume. Starts sensor sampling, and (if the user enabled behavioral auth)
     * the engine and trust manager.
     */
    fun activate(ctx: Context) {
        if (!Prefs.behavioralEnabled || !app.vigil.security.license.Licensing.has(app.vigil.security.license.Licensing.Feature.BEHAVIORAL)) return
        val app = ctx.applicationContext
        BehavioralEngine.init(app)
        startCollection(app)
        BehavioralEngine.start()
        TrustManager.startMonitoring()
    }

    /** Call from the host activity's onPause so no sensor listener outlives the foreground UI. */
    fun deactivate() {
        stopCollection()
        ProfileStore.flush()
    }

    // ── Window hook (real touch and key input) ───────────────────────────────

    private class InputCallback(private val base: Window.Callback) : Window.Callback by base {
        override fun dispatchTouchEvent(event: MotionEvent?): Boolean {
            if (event == null) return false
            try { BehavioralCollector.onMotionEvent(event) } catch (_: Exception) {}
            return base.dispatchTouchEvent(event)
        }

        override fun dispatchKeyEvent(event: KeyEvent?): Boolean {
            if (event == null) return false
            try { BehavioralCollector.onKeyEvent(event) } catch (_: Exception) {}
            return base.dispatchKeyEvent(event)
        }
    }

    /**
     * Wraps the activity window's callback so every touch and hardware key event in this app feeds the profile.
     * Idempotent. Call once from Activity.onCreate. Only input delivered to this app's own windows is visible;
     * Android does not let an app read touches that go to other apps.
     */
    fun attach(activity: Activity) {
        val window = activity.window ?: return
        val current = window.callback ?: return
        if (current is InputCallback) return
        window.callback = InputCallback(current)
    }

    // Gesture tracking for the primary pointer
    private var downX = 0f
    private var downY = 0f
    private var downTime = 0L
    private var downPressure = 0f
    private var downSize = 0f
    private var maxPressure = 0f
    private var tracking = false
    private val keyDowns = HashMap<Int, Long>()

    private const val SWIPE_MIN_PX = 40f

    /** Feed a real motion event. Taps record pressure/area/timing; swipes also record velocity and angle; vertical swipes count as scrolls. */
    fun onMotionEvent(e: MotionEvent) {
        if (!collecting) return
        when (e.actionMasked) {
            MotionEvent.ACTION_DOWN -> {
                downX = e.x; downY = e.y
                downTime = e.eventTime
                downPressure = e.pressure
                downSize = e.size
                maxPressure = e.pressure
                tracking = true
            }
            MotionEvent.ACTION_MOVE -> if (tracking) maxPressure = maxOf(maxPressure, e.pressure)
            MotionEvent.ACTION_UP -> if (tracking) {
                tracking = false
                val dx = e.x - downX
                val dy = e.y - downY
                val dist = sqrt(dx * dx + dy * dy)
                val durMs = (e.eventTime - downTime).coerceAtLeast(1L)
                val now = System.currentTimeMillis()
                val swipe = dist >= SWIPE_MIN_PX
                val velocity = if (swipe) dist / durMs * 1000f else null
                val angle = if (swipe) Math.toDegrees(atan2(dy.toDouble(), dx.toDouble())).toFloat() else null
                touchEvents.add(TouchEvent(now, (downPressure + maxPressure) / 2f, downSize, velocity, angle))
                trimList(touchEvents, MAX_TOUCH_EVENTS)
                if (swipe && abs(dy) > abs(dx)) {
                    scrollEvents.add(ScrollEvent(now, dy / durMs * 1000f))
                    trimList(scrollEvents, MAX_SCROLL_EVENTS)
                }
                interactionSerial.incrementAndGet()
            }
            MotionEvent.ACTION_CANCEL -> tracking = false
        }
    }

    /** Wall-clock time for an event stamped with uptimeMillis. */
    private fun wall(eventTime: Long) = System.currentTimeMillis() - (SystemClock.uptimeMillis() - eventTime)

    /** Feed a real hardware key event (down/up pairs give hold time and flight time). */
    fun onKeyEvent(e: KeyEvent) {
        if (!collecting) return
        when (e.action) {
            KeyEvent.ACTION_DOWN -> if (e.repeatCount == 0) synchronized(keyDowns) { keyDowns[e.keyCode] = wall(e.eventTime) }
            KeyEvent.ACTION_UP -> {
                val down = synchronized(keyDowns) { keyDowns.remove(e.keyCode) } ?: return
                recordKeyPress(down, wall(e.eventTime), isDelete = e.keyCode == KeyEvent.KEYCODE_DEL)
            }
        }
    }

    /**
     * Typing on a soft keyboard does not produce key events, so text fields report length changes instead.
     * Hold time is unknown (recorded as absent); flight time between characters is real.
     */
    fun recordTextInput(newLength: Int, oldLength: Int) {
        if (!collecting || newLength == oldLength) return
        val now = System.currentTimeMillis()
        recordKeyPress(now, now, isDelete = newLength < oldLength)
    }

    /** Counts for the UI: what has really been captured so far. */
    data class Counts(val touch: Int, val typing: Int, val accel: Int, val gyro: Int, val usage: Int, val scroll: Int, val sensorsActive: Boolean)

    fun snapshotCounts() = Counts(
        touchEvents.size, typingEvents.size, accelPoints.size, gyroPoints.size, usageEvents.size, scrollEvents.size, collecting
    )

    // ── SensorEventListener ──────────────────────────────────────────────────

    override fun onSensorChanged(event: SensorEvent) {
        val now = System.currentTimeMillis()
        when (event.sensor.type) {
            Sensor.TYPE_ACCELEROMETER -> {
                val point = AccelPoint(now, event.values[0], event.values[1], event.values[2])
                accelPoints.add(point)
                trimList(accelPoints, MAX_ACCEL_POINTS)
            }
            Sensor.TYPE_GYROSCOPE -> {
                val point = GyroPoint(now, event.values[0], event.values[1], event.values[2])
                gyroPoints.add(point)
                trimList(gyroPoints, MAX_GYRO_POINTS)
            }
        }
    }

    override fun onAccuracyChanged(sensor: Sensor?, accuracy: Int) {
        // Not used
    }

    // ── Touch input ──────────────────────────────────────────────────────────

    /**
     * Record a touch event.  Called from the accessibility service or
     * activity's touch interceptor.
     */
    fun recordTouch(x: Float, y: Float, pressure: Float, size: Float) {
        val now = System.currentTimeMillis()

        var velocity: Float? = null
        var angle: Float? = null

        if (lastTouchTime > 0) {
            val dt = (now - lastTouchTime).toFloat().coerceAtLeast(1f)
            val dx = x - lastTouchX
            val dy = y - lastTouchY
            velocity = kotlin.math.sqrt(dx * dx + dy * dy) / dt * 1000f  // px/sec
            angle = Math.toDegrees(kotlin.math.atan2(dy.toDouble(), dx.toDouble())).toFloat()
        }

        touchEvents.add(TouchEvent(now, pressure, size, velocity, angle))
        trimList(touchEvents, MAX_TOUCH_EVENTS)
        interactionSerial.incrementAndGet()

        lastTouchX = x
        lastTouchY = y
        lastTouchTime = now
    }

    /**
     * Record a raw [TouchSample] from external callers.
     */
    fun recordTouchSample(sample: TouchSample) {
        recordTouch(sample.x, sample.y, sample.pressure, sample.size)
    }

    // ── Typing input ─────────────────────────────────────────────────────────

    /**
     * Record a key press event.
     *
     * @param keyDownTime  Timestamp of key-down in millis.
     * @param keyUpTime    Timestamp of key-up in millis.
     * @param isDelete     True if this was a backspace/delete key.
     */
    fun recordKeyPress(keyDownTime: Long, keyUpTime: Long, isDelete: Boolean = false) {
        val duration = keyUpTime - keyDownTime
        val digraphLatency = if (lastKeyUpTime > 0) keyDownTime - lastKeyUpTime else 0L
        val isDigraph = lastKeyUpTime > 0 && digraphLatency in 0..2000

        typingEvents.add(TypingEvent(
            timestamp = keyDownTime,
            keyPressDurationMs = if (duration > 0) duration else null,
            isDigraph = isDigraph,
            isDelete = isDelete
        ))
        trimList(typingEvents, MAX_TYPING_EVENTS)
        interactionSerial.incrementAndGet()

        lastKeyUpTime = keyUpTime
    }

    /**
     * Record a [KeyTimingSample] from external callers.
     */
    fun recordKeyTimingSample(sample: KeyTimingSample) {
        recordKeyPress(sample.keyDownTime, sample.keyUpTime, isDelete = false)
    }

    // ── Usage patterns ───────────────────────────────────────────────────────

    /**
     * Record an app foreground transition.
     */
    fun recordAppSwitch(packageName: String, category: String = "unknown") {
        if (!Prefs.behavioralEnabled) return
        usageEvents.add(UsageEvent(System.currentTimeMillis(), category, packageName))
        trimList(usageEvents, MAX_USAGE_EVENTS)
    }

    /**
     * Record a scroll event (vertical scroll velocity).
     */
    fun recordScroll(velocityY: Float) {
        scrollEvents.add(ScrollEvent(System.currentTimeMillis(), velocityY))
        trimList(scrollEvents, MAX_SCROLL_EVENTS)
    }

    // ── Query methods (consumed by BehavioralEngine) ─────────────────────────

    /**
     * Return the last [count] touch events.
     */
    fun recentTouchEvents(count: Int): List<TouchEvent> {
        return touchEvents.takeLast(count)
    }

    /**
     * Return the last [count] typing events.
     */
    fun recentTypingEvents(count: Int): List<TypingEvent> {
        return typingEvents.takeLast(count)
    }

    /**
     * Return accelerometer data from the last [windowMs] milliseconds.
     */
    fun recentAccelData(windowMs: Long): List<AccelPoint> {
        val cutoff = System.currentTimeMillis() - windowMs
        return accelPoints.filter { it.timestamp >= cutoff }
    }

    /**
     * Return gyroscope data from the last [windowMs] milliseconds.
     */
    fun recentGyroData(windowMs: Long): List<GyroPoint> {
        val cutoff = System.currentTimeMillis() - windowMs
        return gyroPoints.filter { it.timestamp >= cutoff }
    }

    /**
     * Return recent app-usage events.
     */
    fun recentUsageEvents(): List<UsageEvent> {
        return usageEvents.toList()
    }

    /**
     * Return the last [count] scroll events.
     */
    fun recentScrollEvents(count: Int): List<ScrollEvent> {
        return scrollEvents.takeLast(count)
    }

    /**
     * Minutes elapsed since [startCollection] was called.
     */
    fun sessionDurationMinutes(): Double {
        if (sessionStartMs == 0L) return 0.0
        return (System.currentTimeMillis() - sessionStartMs) / 60_000.0
    }

    // ── Feature extraction (convenience for BehavioralEngine) ────────────────

    /**
     * Produce a 32-dimensional feature vector by delegating to
     * [BehavioralEngine.extractFeatures].
     */
    fun extractFeatureVector(): FloatArray {
        val doubles = BehavioralEngine.extractFeatures()
        return FloatArray(doubles.size) { doubles[it].toFloat() }
    }

    // ── Utilities ────────────────────────────────────────────────────────────

    private fun <T> trimList(list: CopyOnWriteArrayList<T>, maxSize: Int) {
        while (list.size > maxSize) {
            list.removeAt(0)
        }
    }

    /**
     * Clear all collected data (e.g. on session reset or user request).
     */
    fun clearAll() {
        touchEvents.clear()
        typingEvents.clear()
        accelPoints.clear()
        gyroPoints.clear()
        usageEvents.clear()
        scrollEvents.clear()
        lastTouchX = 0f
        lastTouchY = 0f
        lastTouchTime = 0L
        lastKeyUpTime = 0L
        sessionStartMs = 0L
    }
}
