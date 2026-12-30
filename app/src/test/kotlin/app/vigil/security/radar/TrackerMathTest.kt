package app.vigil.security.radar

import app.vigil.security.radar.BluetoothTracker.TrackerType
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import kotlin.math.cos

/** Only an AirTag is called an AirTag, and the live map's circles are honest about what Bluetooth can tell. */
class TrackerMathTest {
    private fun findMy(status: Int) = byteArrayOf(0x12, 0x19, status.toByte()) + ByteArray(24) { 7 }

    @Test fun onlyAnAirTagIsAnAirTag() {
        assertEquals(TrackerType.AIRTAG, TrackerMath.appleFindMyType(findMy(0x10)))
        assertEquals(TrackerType.AIRTAG, TrackerMath.appleFindMyType(findMy(0x50)))      // battery bits don't matter
        assertEquals(TrackerType.FIND_MY_TAG, TrackerMath.appleFindMyType(findMy(0x20)))  // Chipolo/Pebblebee Find My
        assertEquals(TrackerType.AIRPODS, TrackerMath.appleFindMyType(findMy(0x30)))
        // An iPad, Mac or iPhone away from its owner sends the same advertisement: not a tracker
        assertEquals(TrackerType.APPLE_DEVICE, TrackerMath.appleFindMyType(findMy(0x00)))
        assertEquals(TrackerType.APPLE_DEVICE, TrackerMath.appleFindMyType(findMy(0x84)))
    }

    @Test fun otherAppleAdvertisementsAreNotTrackers() {
        assertNull(TrackerMath.appleFindMyType(byteArrayOf(0x12, 0x02, 0x10, 0x00)))   // near its owner: short form
        assertNull(TrackerMath.appleFindMyType(byteArrayOf(0x10, 0x05, 0x01, 0x18)))   // iPhone "nearby info"
        assertNull(TrackerMath.appleFindMyType(byteArrayOf(0x07, 0x19, 0x01)))         // AirPods case pairing popup
        assertNull(TrackerMath.appleFindMyType(null))
    }

    @Test fun googleTagsCountOnlyAwayFromTheirOwner() {
        assertEquals(TrackerType.GOOGLE_FIND_MY, TrackerMath.googleFindMyType(byteArrayOf(0x41, 1, 2)))
        assertNull(TrackerMath.googleFindMyType(byteArrayOf(0x40, 1, 2)))
        assertNull(TrackerMath.googleFindMyType(byteArrayOf(0x10, 1, 2)))               // ordinary Eddystone URL beacon
    }

    @Test fun namesMatchWholeWordsOnly() {
        assertEquals(TrackerType.TILE, TrackerMath.typeFromName("Tile Mate"))
        assertEquals(TrackerType.AIRTAG, TrackerMath.typeFromName("AirTag"))
        assertNull(TrackerMath.typeFromName("Volatile Speaker"))
        assertNull(TrackerMath.typeFromName("Galaxy Buds2"))
        assertNull(TrackerMath.typeFromName(null))
    }

    // ── Live map geometry ──────────────────────────────────────────────
    private val lat0 = 40.7128
    private val lng0 = -74.0060
    private fun at(xM: Double, yM: Double) = Pair(lat0 + yM / 111_320.0, lng0 + xM / (111_320.0 * cos(Math.toRadians(lat0))))
    private fun reading(xM: Double, yM: Double, distM: Double, t: Long = 0): Reading {
        val (la, ln) = at(xM, yM)
        return Reading(t, la, ln, 4f, TrackerMath.rssiAt(distM))
    }

    @Test fun heardFromOneSpotIsOnlyACircleAroundYou() {
        val e = TrackerMath.estimate(List(10) { reading(0.0, 0.0, 6.0, it.toLong()) })!!
        assertTrue(e.distanceOnly)
        assertTrue("centered on you", TrackerMath.meters(e.lat, e.lng, lat0, lng0) < 0.5)
        assertTrue("radius is the distance, ${e.radiusM}", e.radiusM in 5.0..7.5)
    }

    @Test fun walkingAroundPinsItDown() {
        // The tag is 8 m east and 5 m north of the start; the phone walks a loop around the room.
        val tagX = 8.0; val tagY = 5.0
        val path = listOf(0.0 to 0.0, 4.0 to 0.0, 8.0 to 0.0, 12.0 to 0.0, 14.0 to 4.0, 12.0 to 9.0, 8.0 to 10.0, 4.0 to 9.0, 2.0 to 5.0)
        val rs = path.mapIndexed { i, (x, y) -> reading(x, y, kotlin.math.hypot(tagX - x, tagY - y), i * 2_000L) }
        val e = TrackerMath.estimate(rs)!!
        assertFalse(e.distanceOnly)
        val (tla, tln) = at(tagX, tagY)
        val off = TrackerMath.meters(e.lat, e.lng, tla, tln)
        assertTrue("estimate $off m from the tag", off < 2.0)
        assertTrue("circle covers the tag (radius ${e.radiusM})", e.radiusM >= off)
    }

    @Test fun noLocationNoEstimate() {
        assertNull(TrackerMath.estimate(listOf(Reading(0, 0.0, 0.0, 0f, -60))))
        assertNull(TrackerMath.estimate(emptyList()))
    }

    @Test fun distanceRoundTrips() {
        for (m in listOf(1.0, 3.0, 10.0, 30.0)) {
            val d = TrackerMath.distanceFromRssi(TrackerMath.rssiAt(m))
            assertTrue("$m m -> $d m", d in m * 0.85..m * 1.15)
        }
    }

    // ── One device on a new address (phones, watches, earbuds change it about every 15 minutes) ──
    private fun seen(key: String, look: String?, first: Long, last: Long, rssi: Int = -60) = Seen(key, look, first, last, rssi, rssi)
    private val phone = "|iPhone|Phone|Apple"

    @Test fun newAddressIsTheSameDevice() {
        val now = 1_000_000L
        assertEquals(mapOf("B" to "A"), TrackerMath.handoffs(listOf(seen("A", phone, 0, now - 20_000), seen("B", phone, now - 19_000, now)), now))
    }

    @Test fun twoLookAlikesChangingAtOnceStayApart() {
        // Which new address belongs to which phone can't be proven, so neither is merged.
        val now = 1_000_000L
        val links = TrackerMath.handoffs(listOf(
            seen("A1", phone, 0, now - 20_000), seen("A2", phone, 5, now - 20_500),
            seen("B1", phone, now - 19_000, now), seen("B2", phone, now - 19_200, now)), now)
        assertTrue(links.toString(), links.isEmpty())
    }

    @Test fun signalsSentAtTheSameTimeAreNotAHandoff() {
        val now = 1_000_000L
        // Both alive, or one went quiet after the other had long started: neither replaced the other.
        assertTrue(TrackerMath.handoffs(listOf(seen("X", phone, 0, now - 1_000), seen("Y", phone, 2_000, now)), now).isEmpty())
        assertTrue(TrackerMath.handoffs(listOf(seen("X", phone, 0, now - 10_000), seen("Y", phone, 2_000, now)), now).isEmpty())
    }

    @Test fun noMergeWithoutProof() {
        val now = 1_000_000L; val pc = "|Windows laptop|Computer|Microsoft"
        // Stopped only 3 s ago, looks different, long gap, very different signal, nothing known about it.
        assertTrue(TrackerMath.handoffs(listOf(seen("A", pc, 0, now - 3_000), seen("B", pc, now - 2_000, now)), now).isEmpty())
        assertTrue(TrackerMath.handoffs(listOf(seen("A", pc, 0, now - 20_000), seen("B", phone, now - 19_000, now)), now).isEmpty())
        assertTrue(TrackerMath.handoffs(listOf(seen("A", pc, 0, now - 200_000), seen("B", pc, now - 100_000, now)), now).isEmpty())
        assertTrue(TrackerMath.handoffs(listOf(seen("A", pc, 0, now - 20_000, -50), seen("B", pc, now - 19_000, now, -90)), now).isEmpty())
        assertTrue(TrackerMath.handoffs(listOf(seen("A", null, 0, now - 20_000), seen("B", null, now - 19_000, now)), now).isEmpty())
    }

    @Test fun twoChangesInARowChain() {
        val now = 2_000_000L; val buds = "Galaxy Buds2 Pro|Galaxy Buds2 Pro|Headphones or earbuds|Samsung"
        val links = TrackerMath.handoffs(listOf(
            seen("A", buds, 0, 900_000), seen("B", buds, 901_000, now - 30_000), seen("C", buds, now - 29_000, now)), now)
        assertEquals(mapOf("B" to "A", "C" to "B"), links)
    }
}
