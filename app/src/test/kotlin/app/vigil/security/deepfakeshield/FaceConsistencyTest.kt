package app.vigil.security.deepfakeshield

import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.Random

class FaceConsistencyTest {
    private fun img(w: Int, h: Int, face: FaceConsistency.Box, faceNoise: Int, bgNoise: Int, seed: Long): IntArray {
        val r = Random(seed)
        return IntArray(w * h) { i ->
            val x = i % w; val y = i / w
            val inFace = x >= face.left && x < face.right && y >= face.top && y < face.bottom
            (128 + r.nextGaussian() * (if (inFace) faceNoise else bgNoise)).toInt().coerceIn(0, 255)
        }
    }

    private val w = 320
    private val h = 320
    private val box = FaceConsistency.boxFromEyes(160f, 150f, 40f, w, h)!!

    @Test fun smoothFaceOnSharpBackgroundIsHinted() {
        val r = FaceConsistency.ratio(img(w, h, box, 2, 25, 1), w, h, box)!!
        assertTrue(r < 0.1)
        assertNotNull(FaceConsistency.hint(listOf(r)))
    }

    @Test fun matchingFaceAndBackgroundIsNotHinted() {
        val r = FaceConsistency.ratio(img(w, h, box, 25, 25, 2), w, h, box)!!
        assertTrue(r in 0.8..1.25)
        assertNull(FaceConsistency.hint(listOf(r)))
    }

    @Test fun flatBackgroundSaysNothing() {
        assertNull(FaceConsistency.ratio(img(w, h, box, 20, 0, 3), w, h, box))
    }

    @Test fun flickeringFaceAcrossFramesIsHinted() {
        assertNotNull(FaceConsistency.hint(listOf(0.4, 1.9, 0.5, 2.2, 0.45, 2.0)))
        assertNull(FaceConsistency.hint(listOf(0.9, 1.0, 1.1, 0.95, 1.05)))
    }

    @Test fun tinyFacesAreIgnored() {
        assertNull(FaceConsistency.boxFromEyes(100f, 100f, 3f, w, h))
    }

    private fun rgb(r: Int, g: Int, b: Int) = (255 shl 24) or (r shl 16) or (g shl 8) or b
    private fun scene(face: Int, neck: Int): IntArray = IntArray(w * h) { i ->
        val x = i % w; val y = i / w
        val fb = FaceConsistency.boxFromEyes(160f, 120f, 40f, w, h)!!
        when {
            x >= fb.left && x < fb.right && y >= fb.top && y < fb.bottom -> face
            y >= fb.bottom && y < fb.bottom + 60 && x > 100 && x < 220 -> neck
            else -> rgb(40, 60, 90)
        }
    }

    @Test fun faceColorThatMatchesTheNeckIsNotHinted() {
        val fb = FaceConsistency.boxFromEyes(160f, 120f, 40f, w, h)!!
        val gap = FaceConsistency.neckColorGap(scene(rgb(205, 150, 125), rgb(190, 140, 118)), w, h, fb)!!
        assertTrue(gap < FaceConsistency.NECK_GAP_LIMIT)
        assertNull(FaceConsistency.colorHint(listOf(gap)))
    }

    @Test fun faceColorThatDiffersFromTheNeckIsHinted() {
        val fb = FaceConsistency.boxFromEyes(160f, 120f, 40f, w, h)!!
        val gap = FaceConsistency.neckColorGap(scene(rgb(225, 185, 170), rgb(190, 120, 100)), w, h, fb)!!
        assertTrue(gap > FaceConsistency.NECK_GAP_LIMIT)
        assertNotNull(FaceConsistency.colorHint(listOf(gap)))
    }

    @Test fun clothesBelowTheFaceSaysNothing() {
        val fb = FaceConsistency.boxFromEyes(160f, 120f, 40f, w, h)!!
        assertNull(FaceConsistency.neckColorGap(scene(rgb(205, 150, 125), rgb(30, 60, 160)), w, h, fb))
    }
}
