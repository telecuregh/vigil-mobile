package app.vigil.security.radar

import app.vigil.security.radar.LightSpots.Spot
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** The camera finder must not mistake a TV picture or keyboard for a hidden camera's infrared light. */
class LightSpotsTest {
    private fun ir(s: Spot) = LightSpots.irConfidence(s, threshold = 220, maxRadius = 40)

    @Test fun anInfraredDotCounts() {
        assertNotNull(ir(Spot(12, 4f, 0.8f, 250, 140, 146)))   // small, round, purple-pink: how phones show IR LEDs
        assertNotNull(ir(Spot(10, 3f, 0.75f, 252, 128, 129)))  // small, round, white (some phones show IR as white)
        assertTrue(ir(Spot(12, 4f, 0.8f, 250, 140, 146))!! > ir(Spot(12, 4f, 0.8f, 250, 128, 129))!!)
    }

    @Test fun lettersOnATvOrKeyboardDoNot() {
        assertNull("a letter is not round", ir(Spot(30, 12f, 0.25f, 245, 128, 128)))
        assertNull("green on-screen text", ir(Spot(20, 5f, 0.8f, 240, 100, 90)))
        assertNull("a blue key light", ir(Spot(20, 5f, 0.8f, 240, 170, 115)))
        assertNull("a red or orange indicator", ir(Spot(15, 4f, 0.8f, 240, 105, 175)))
        assertNull("a white blob bigger than a dot", ir(Spot(400, 30f, 0.8f, 250, 128, 128)))
    }

    @Test fun aScreenOrKeyboardFillsTheViewWithSpots() {
        assertTrue(LightSpots.crowded(40))      // a line of text, a row of keys
        assertFalse(LightSpots.crowded(8))      // a ring of IR LEDs
    }

    @Test fun lensGlintsMustBeWhiteReflections() {
        assertNotNull(LightSpots.lensConfidence(Spot(20, 5f, 0.8f, 250, 130, 126), 30))
        assertNull(LightSpots.lensConfidence(Spot(20, 5f, 0.8f, 250, 90, 170), 30))   // colored: a screen or LED shining
        assertNull(LightSpots.lensConfidence(Spot(20, 5f, 0.3f, 250, 128, 128), 30))  // not round
    }

    @Test fun tints() {
        assertEquals(LightSpots.Tint.NEUTRAL, LightSpots.tint(130, 125))
        assertEquals(LightSpots.Tint.IR_LIKE, LightSpots.tint(150, 150))     // magenta
        assertEquals(LightSpots.Tint.IR_LIKE, LightSpots.tint(126, 145))     // pink
        assertEquals(LightSpots.Tint.OTHER_COLOR, LightSpots.tint(90, 95))   // green
        assertEquals(LightSpots.Tint.OTHER_COLOR, LightSpots.tint(160, 120)) // blue
    }
}
