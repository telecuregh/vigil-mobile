package app.vigil.security.deepfakeshield

import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.Random

class FaceSeamTest {
    private val w = 320
    private val h = 320
    private val box = FaceConsistency.boxFromEyes(160f, 150f, 60f, w, h)!!

    private fun rgb(r: Int, g: Int, b: Int) = (255 shl 24) or (r.coerceIn(0, 255) shl 16) or (g.coerceIn(0, 255) shl 8) or b.coerceIn(0, 255)
    private val background = rgb(40, 60, 90)
    private val skinA = intArrayOf(205, 150, 125)
    private val skinB = intArrayOf(225, 185, 170)

    /** A face-shaped box of skin colors chosen per pixel by [colorAt], on a non-skin background, with a little noise. */
    private fun scene(seed: Long, colorAt: (x: Int, y: Int) -> IntArray?): IntArray {
        val r = Random(seed)
        return IntArray(w * h) { i ->
            val x = i % w; val y = i / w
            val inFace = x >= box.left && x < box.right && y >= box.top && y < box.bottom
            val c = if (inFace) colorAt(x, y) else null
            if (c == null) background else rgb(c[0] + r.nextInt(5) - 2, c[1] + r.nextInt(5) - 2, c[2] + r.nextInt(5) - 2)
        }
    }

    @Test fun abruptSkinColorStepNearTheFaceEdgeIsASeam() {
        val seamX = box.left + 15
        val px = scene(1) { x, _ -> if (x < seamX) skinA else skinB }
        val seam = FaceSeam.findSeam(px, w, h, box, FaceSeam.Side.LEFT)
        assertNotNull(seam)
        assertTrue(kotlin.math.abs(seam!!.x - seamX) <= 3)
        assertNotNull(FaceSeam.seamHint(listOf(FaceSeam.inspect(px, w, h, box))))
    }

    @Test fun seamOnTheRightSideIsFoundToo() {
        val seamX = box.right - 15
        val px = scene(2) { x, _ -> if (x < seamX) skinA else skinB }
        assertNotNull(FaceSeam.findSeam(px, w, h, box, FaceSeam.Side.RIGHT))
    }

    @Test fun evenSkinHasNoSeam() {
        val px = scene(3) { _, _ -> skinA }
        assertNull(FaceSeam.findSeam(px, w, h, box, FaceSeam.Side.LEFT))
        assertNull(FaceSeam.findSeam(px, w, h, box, FaceSeam.Side.RIGHT))
        assertNull(FaceSeam.seamHint(listOf(FaceSeam.inspect(px, w, h, box))))
    }

    @Test fun gradualLightingChangeIsNotASeam() {
        val px = scene(4) { x, _ ->
            val t = (x - box.left).toDouble() / box.width
            IntArray(3) { (skinA[it] + (skinB[it] - skinA[it]) * t).toInt() }
        }
        assertNull(FaceSeam.findSeam(px, w, h, box, FaceSeam.Side.LEFT))
        assertNull(FaceSeam.findSeam(px, w, h, box, FaceSeam.Side.RIGHT))
    }

    @Test fun anOrdinaryJawEdgeAgainstBackgroundIsNotASeam() {
        // skin on the inside, a non-skin background outside: nothing but the real edge of the face
        val px = scene(5) { _, _ -> skinA }
        assertNull(FaceSeam.inspect(px, w, h, box).seam)
    }

    @Test fun mismatchedChinIsAColorMismatch() {
        val chinTop = box.top + box.height * 75 / 100
        val px = scene(6) { _, y -> if (y >= chinTop) intArrayOf(170, 120, 120) else skinA }
        val spread = FaceSeam.regionSpread(px, w, h, box)!!
        assertTrue(spread > FaceSeam.REGION_SPREAD_LIMIT)
        assertNotNull(FaceSeam.regionHint(listOf(FaceSeam.inspect(px, w, h, box))))
    }

    @Test fun matchingFaceHasNoColorMismatch() {
        val px = scene(7) { _, _ -> skinA }
        val spread = FaceSeam.regionSpread(px, w, h, box)!!
        assertTrue(spread < FaceSeam.REGION_SPREAD_LIMIT)
        assertNull(FaceSeam.regionHint(listOf(FaceSeam.inspect(px, w, h, box))))
    }

    @Test fun faceWithoutVisibleSkinSaysNothing() {
        val px = scene(8) { _, _ -> intArrayOf(30, 60, 160) }
        assertNull(FaceSeam.regionSpread(px, w, h, box))
        assertNull(FaceSeam.inspect(px, w, h, box).seam)
    }

    @Test fun oneBadFrameInManyIsNotHinted() {
        val good = FaceSeam.Check(null, 5.0)
        val bad = FaceSeam.Check(FaceSeam.Seam(FaceSeam.Side.LEFT, 100, 30.0, 4.0), 20.0)
        assertNull(FaceSeam.seamHint(listOf(good, good, good, bad)))
        assertNull(FaceSeam.regionHint(listOf(good, good, good, bad)))
        assertNotNull(FaceSeam.seamHint(listOf(good, bad, bad)))
    }
}
