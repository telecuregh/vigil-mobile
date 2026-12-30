package app.vigil.security.ui.theme

import kotlin.math.max
import kotlin.math.min
import kotlin.math.pow
import kotlin.math.roundToInt

/**
 * WCAG 2.2 contrast math on plain ARGB numbers, with no Android types so it can be unit-tested.
 * Text needs 4.5:1 against what is behind it (1.4.3); icons, borders and other controls need 3:1 (1.4.11).
 */
object Contrast {
    const val TEXT = 4.5
    const val GRAPHIC = 3.0

    /** Vigil's chips put colored text on a faint wash of the same color. This is the strongest wash used. */
    const val WASH = 0.15f

    private fun channel(v: Int): Double {
        val c = v / 255.0
        return if (c <= 0.04045) c / 12.92 else ((c + 0.055) / 1.055).pow(2.4)
    }

    fun luminance(argb: Int): Double =
        0.2126 * channel(argb shr 16 and 0xFF) + 0.7152 * channel(argb shr 8 and 0xFF) + 0.0722 * channel(argb and 0xFF)

    /** 1.0 (same color) to 21.0 (black on white). Both colors are taken as solid. */
    fun ratio(a: Int, b: Int): Double {
        val la = luminance(a); val lb = luminance(b)
        return (max(la, lb) + 0.05) / (min(la, lb) + 0.05)
    }

    /** What the eye sees when [top] is painted over [under] at [alpha] strength. */
    fun over(top: Int, alpha: Float, under: Int): Int {
        fun mix(shift: Int): Int {
            val t = top shr shift and 0xFF; val u = under shr shift and 0xFF
            return (u + (t - u) * alpha).roundToInt().coerceIn(0, 255)
        }
        return (0xFF shl 24) or (mix(16) shl 16) or (mix(8) shl 8) or mix(0)
    }

    /** The lowest contrast [color] has on any of [backgrounds], each both bare and washed with the color itself. */
    fun worst(color: Int, backgrounds: List<Int>): Double =
        backgrounds.minOf { min(ratio(color, it), ratio(color, over(color, WASH, it))) }

    /**
     * [color], moved toward white (dark theme) or black (light theme) only as far as needed to be readable as text on every one
     * of [backgrounds]. A color that is already readable comes back unchanged, so green stays green and red stays red.
     */
    fun readable(color: Int, backgrounds: List<Int>, dark: Boolean): Int {
        val solid = color or (0xFF shl 24)
        val toward = if (dark) 0xFFFFFFFF.toInt() else 0xFF000000.toInt()
        for (step in 0..50) {
            val c = if (step == 0) solid else over(toward, step / 50f, solid)
            if (worst(c, backgrounds) >= TEXT) return c
        }
        return toward
    }

    /** Text color for a button or banner filled with [fill]: white where it reads well, else black. One of the two is always 4.5:1 or more. */
    fun onFill(fill: Int): Int {
        val white = 0xFFFFFFFF.toInt()
        return if (ratio(white, fill) >= TEXT) white else 0xFF000000.toInt()
    }
}
