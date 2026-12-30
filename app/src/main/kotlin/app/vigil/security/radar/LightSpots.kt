package app.vigil.security.radar

import kotlin.math.min

/**
 * What a bright spot in the camera picture can and can't be, from its shape and color. Pure, so it is unit-tested.
 *
 * A hidden camera's night-vision light is one small round dot, or a small ring of them, and a phone camera usually shows it
 * purple-pink or white. Letters and pictures on a TV, keyboard keys, phone screens and colored indicator lights are visible
 * light the eye can see: they are not round dots, they are colored, or they fill the view with many spots.
 */
object LightSpots {
    /** [u]/[v]: average chroma (Cb/Cr, 128 = no color) of the spot's pixels. [radiusPx] in camera pixels. */
    data class Spot(val pixels: Int, val radiusPx: Float, val circularity: Float, val lum: Int, val u: Int, val v: Int)

    enum class Tint { NEUTRAL, IR_LIKE, OTHER_COLOR }

    /** More bright spots than this in view: a screen, keyboard or string of lights, not a camera's few IR dots. */
    const val CROWD = 14

    fun tint(u: Int, v: Int): Tint {
        val du = u - 128; val dv = v - 128
        return when {
            du * du + dv * dv < 8 * 8 -> Tint.NEUTRAL
            dv >= 3 && du >= -0.2f * dv -> Tint.IR_LIKE       // pink through magenta to violet: how phone cameras show infrared
            else -> Tint.OTHER_COLOR                          // red, orange, yellow, green, cyan, blue: visible light
        }
    }

    /** Confidence (0..1) that the spot is an infrared light, or null when it can't be one. */
    fun irConfidence(s: Spot, threshold: Int, maxRadius: Int): Float? {
        if (s.circularity < 0.5f) return null                      // letters, keys, shapes on a screen are not round dots
        val t = tint(s.u, s.v)
        if (t == Tint.OTHER_COLOR) return null                     // colored light is something the eye can see
        if (t == Tint.NEUTRAL && s.radiusPx > 16f) return null     // a white blob bigger than a dot: a lamp or screen detail
        val base = (s.lum - threshold).coerceAtLeast(0).toFloat() / (255 - threshold) * 0.5f + (1f - s.radiusPx / maxRadius) * 0.3f
        return (base + if (t == Tint.IR_LIKE) 0.2f else 0f).coerceIn(0f, 1f)
    }

    /** Confidence (0..1) that the spot is a lens reflecting the flash, or null when it can't be one. */
    fun lensConfidence(s: Spot, maxRadius: Int): Float? {
        if (s.circularity < 0.55f) return null
        val du = s.u - 128; val dv = s.v - 128
        if (du * du + dv * dv >= 20 * 20) return null              // a colored light (screen, LED) shines; a reflection of the white flash doesn't
        return min(1f, s.circularity * 0.5f + (s.lum / 255f) * 0.3f + (1f - s.radiusPx / maxRadius) * 0.2f)
    }

    fun crowded(spots: Int) = spots > CROWD
}
