package app.vigil.security.safeshare

import kotlin.math.max
import kotlin.math.min

/** A frame on a picture. In pixels while a page is being read, and as parts of the width and height (0 to 1) everywhere else. */
data class Area(val left: Float, val top: Float, val right: Float, val bottom: Float) {
    val width get() = right - left
    val height get() = bottom - top
    val midX get() = (left + right) / 2
    val midY get() = (top + bottom) / 2
    val size get() = max(0f, width) * max(0f, height)
    fun has(x: Float, y: Float) = x in left..right && y in top..bottom
    operator fun plus(o: Area) = Area(min(left, o.left), min(top, o.top), max(right, o.right), max(bottom, o.bottom))
    fun shared(o: Area) = max(0f, min(right, o.right) - max(left, o.left)) * max(0f, min(bottom, o.bottom) - max(top, o.top))
}

/** Where boxes go: joining, margins, and the way between the picture on the screen and the picture itself. Pure Kotlin. */
object SafeAreas {
    /** Smallest box a finger can draw, as a part of the page. Anything smaller is a slip. */
    const val MIN_DRAWN = 0.006f

    fun sameRow(a: Area, b: Area): Boolean = min(a.bottom, b.bottom) - max(a.top, b.top) > 0.5f * min(a.height, b.height)

    /** Word frames next to each other on one line become one frame, so no gap between them gives away how long each word is. */
    fun join(areas: List<Area>): List<Area> {
        val out = ArrayList<Area>()
        for (a in areas.sortedWith(compareBy({ it.left }, { it.top }))) {
            val at = out.indexOfFirst { sameRow(it, a) && a.left - it.right < 1.6f * max(it.height, a.height) }
            if (at >= 0) out[at] = out[at] + a else out += a
        }
        return out.sortedWith(compareBy({ it.top }, { it.left }))
    }

    /** Pixels to parts of the page, with a margin: the reader's frames can cut off the top of a letter or a trailing stroke. */
    fun toParts(a: Area, w: Int, h: Int): Area {
        val m = max(3f, min(0.25f * a.height, 0.02f * max(w, h)))
        return clip(Area((a.left - m * 1.4f) / w, (a.top - m) / h, (a.right + m * 1.4f) / w, (a.bottom + m) / h))
    }

    fun clip(a: Area) = Area(a.left.coerceIn(0f, 1f), a.top.coerceIn(0f, 1f), a.right.coerceIn(0f, 1f), a.bottom.coerceIn(0f, 1f))

    /** Whole pixels that contain [a]: always rounded outward, so no edge of a letter stays. */
    fun pixels(a: Area, w: Int, h: Int): IntArray {
        val l = kotlin.math.floor(a.left * w).toInt().coerceIn(0, max(0, w - 1)); val t = kotlin.math.floor(a.top * h).toInt().coerceIn(0, max(0, h - 1))
        return intArrayOf(l, t, kotlin.math.ceil(a.right * w).toInt().coerceIn(l + 1, max(l + 1, w)), kotlin.math.ceil(a.bottom * h).toInt().coerceIn(t + 1, max(t + 1, h)))
    }

    /** True when most of [a] lies under one of [boxes] or under several together (they are not counted twice where they overlap much). */
    fun covered(a: Area, boxes: List<Area>): Boolean = boxes.any { it.has(a.midX, a.midY) || (a.size > 0 && a.shared(it) > 0.6f * a.size) }

    fun drawn(x0: Float, y0: Float, x1: Float, y1: Float): Area? =
        clip(Area(min(x0, x1), min(y0, y1), max(x0, x1), max(y0, y1))).takeIf { it.width >= MIN_DRAWN && it.height >= MIN_DRAWN }
}

/** How the page lies in the view: fitted into it, then enlarged [zoom] times and moved by [dx], [dy] view pixels. */
data class PageView(val viewW: Float, val viewH: Float, val pageW: Float, val pageH: Float, val zoom: Float = 1f, val dx: Float = 0f, val dy: Float = 0f) {
    private val fit get() = if (pageW <= 0 || pageH <= 0) 1f else min(viewW / pageW, viewH / pageH)
    val shownW get() = pageW * fit * zoom
    val shownH get() = pageH * fit * zoom
    val left get() = (viewW - shownW) / 2 + dx
    val top get() = (viewH - shownH) / 2 + dy

    /** A spot on the screen as parts of the page. May be outside 0 to 1 when the finger is beside the page. */
    fun toPage(x: Float, y: Float): Pair<Float, Float> = if (shownW <= 0 || shownH <= 0) 0f to 0f else (x - left) / shownW to (y - top) / shownH
    fun toView(a: Area) = Area(left + a.left * shownW, top + a.top * shownH, left + a.right * shownW, top + a.bottom * shownH)

    /** The page can not be pushed out of the view, and is centered in a direction where it fits. */
    fun held(): PageView {
        val mx = max(0f, (shownW - viewW) / 2); val my = max(0f, (shownH - viewH) / 2)
        return copy(dx = dx.coerceIn(-mx, mx), dy = dy.coerceIn(-my, my))
    }
    fun moved(x: Float, y: Float) = copy(dx = dx + x, dy = dy + y).held()

    /** Enlarges around a spot on the screen, which stays under the fingers. */
    fun zoomed(by: Float, x: Float, y: Float): PageView {
        val z = (zoom * by).coerceIn(1f, 8f); val (px, py) = toPage(x, y)
        val next = copy(zoom = z)
        return next.copy(dx = x - (viewW - next.shownW) / 2 - px * next.shownW, dy = y - (viewH - next.shownH) / 2 - py * next.shownH).held()
    }
}
