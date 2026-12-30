package app.vigil.security.radar

import java.nio.ByteBuffer
import kotlin.math.max

/**
 * One camera frame, shrunk while it is copied and turned upright. The copy is quick because only the needed points are
 * read, so it can be made on the camera's own thread; [argb] does the slower color math later, on another thread.
 */
internal class CameraShot(val width: Int, val height: Int, private val y: ByteArray, private val u: ByteArray, private val v: ByteArray) {

    fun argb(): IntArray = IntArray(width * height) { i ->
        val l = y[i].toInt() and 0xFF
        val cb = (u[i].toInt() and 0xFF) - 128
        val cr = (v[i].toInt() and 0xFF) - 128
        fun c(x: Float) = x.toInt().coerceIn(0, 255)
        (0xFF shl 24) or (c(l + 1.402f * cr) shl 16) or (c(l - 0.344f * cb - 0.714f * cr) shl 8) or c(l + 1.772f * cb)
    }

    companion object {
        /** Longest side of the copy: enough to tell a lens from a lamp, little enough to copy in a few milliseconds. */
        const val MAX_SIDE = 640

        /** [rotation]: clockwise degrees from the sensor to what the person sees, as in [HiddenCameraDetector]. */
        fun copy(yBuf: ByteBuffer, uBuf: ByteBuffer, vBuf: ByteBuffer, w: Int, h: Int, yRow: Int, uvRow: Int, uvPixel: Int, rotation: Int, maxSide: Int = MAX_SIDE): CameraShot {
            val step = max(1, (max(w, h) + maxSide - 1) / maxSide)
            val sw = w / step
            val sh = h / step
            val turned = rotation == 90 || rotation == 270
            val ow = if (turned) sh else sw
            val oh = if (turned) sw else sh
            val y = ByteArray(ow * oh); val u = ByteArray(ow * oh); val v = ByteArray(ow * oh)
            val yCap = yBuf.limit(); val uCap = uBuf.limit(); val vCap = vBuf.limit()
            for (oy in 0 until oh) for (ox in 0 until ow) {
                val sx: Int; val sy: Int
                when (rotation) {
                    90 -> { sx = oy; sy = sh - 1 - ox }
                    180 -> { sx = sw - 1 - ox; sy = sh - 1 - oy }
                    270 -> { sx = sw - 1 - oy; sy = ox }
                    else -> { sx = ox; sy = oy }
                }
                val px = sx * step; val py = sy * step
                val o = oy * ow + ox
                val yi = py * yRow + px
                val ci = (py / 2) * uvRow + (px / 2) * uvPixel
                if (yi < yCap) y[o] = yBuf.get(yi)
                u[o] = if (ci < uCap) uBuf.get(ci) else 128.toByte()
                v[o] = if (ci < vCap) vBuf.get(ci) else 128.toByte()
            }
            return CameraShot(ow, oh, y, u, v)
        }
    }
}
