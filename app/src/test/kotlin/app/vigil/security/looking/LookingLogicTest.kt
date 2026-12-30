package app.vigil.security.looking

import org.junit.Assert.*
import org.junit.Test

class LookingLogicTest {
    private val l = LookingLogic()
    private var t = 0L
    private fun feed(vararg faces: Int?): LookingState {
        var s = l.state(t)
        for (f in faces) { t += 300; s = l.frame(f, t) }
        return s
    }

    @Test fun nothingIsClaimedBeforeAFrame() = assertEquals(LookingState.STARTING, l.state(0))
    @Test fun oneFaceOnlyWatches() = assertEquals(LookingState.WATCHING, feed(1, 1, 0, 1))
    @Test fun oneFlickerDoesNotHide() = assertEquals(LookingState.WATCHING, feed(1, 2, 1, 1, 2, 1, 1))
    @Test fun secondFaceHides() = assertEquals(LookingState.HIDDEN, feed(1, 2, 2))
    @Test fun oneMissedFrameStillHides() = assertEquals(LookingState.HIDDEN, feed(2, 1, 2))
    @Test fun farApartSightingsDoNotAddUp() {
        feed(2); t += 5_000; assertEquals(LookingState.WATCHING, feed(2))
    }
    @Test fun staysHiddenWhenTheFaceLeaves() = assertEquals(LookingState.HIDDEN, feed(2, 2, 1, 1, 1, 0, null))
    @Test fun staysHiddenWhenFramesStop() { feed(2, 2); assertEquals(LookingState.HIDDEN, l.state(t + 60_000)) }
    @Test fun showAgainAcceptsTheSameOnlooker() {
        feed(2, 2); l.showAgain()
        assertEquals(LookingState.WATCHING, feed(*Array<Int?>(30) { 2 }))
    }
    @Test fun rearmsAfterTheyLeave() {
        feed(2, 2); l.showAgain()
        feed(*Array<Int?>(12) { 1 })
        assertEquals(LookingState.HIDDEN, feed(2, 2))
    }
    @Test fun aShortGapDoesNotRearm() {
        feed(2, 2); l.showAgain()
        assertEquals(LookingState.WATCHING, feed(1, 1, 2, 2, 2))
    }
    @Test fun darkIsNotWatching() = assertEquals(LookingState.CANT_SEE, feed(1, null))
    @Test fun stalledCameraIsNotWatching() { feed(1); assertEquals(LookingState.STARTING, l.state(t + 4_000)) }

    @Test fun darkFrames() {
        assertTrue(Frames.tooDark(ByteArray(640) { 10 }))
        assertFalse(Frames.tooDark(ByteArray(640) { 120 }))
        assertTrue(Frames.tooDark(ByteArray(0)))
    }
    @Test fun frontCameraTurn() {
        assertEquals(270, Frames.frontRotation(270, 0))
        assertEquals(180, Frames.frontRotation(270, 90))
        assertEquals(0, Frames.frontRotation(270, 270))
    }
    @Test fun rotation() {
        val a = byteArrayOf(1, 2, 3, 4, 5, 6) // 3 wide, 2 high
        assertArrayEquals(byteArrayOf(4, 1, 5, 2, 6, 3), Frames.rotate(a, 3, 2, 90))
        assertArrayEquals(byteArrayOf(6, 5, 4, 3, 2, 1), Frames.rotate(a, 3, 2, 180))
        assertArrayEquals(byteArrayOf(3, 6, 2, 5, 1, 4), Frames.rotate(a, 3, 2, 270))
    }
}
