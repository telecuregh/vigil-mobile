package app.vigil.security.radar

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

/** Devices are named from what they really broadcast, and never more than that. */
class DeviceIdentityTest {
    private val db = DeviceIdentity.parseDb(File("src/main/assets/bt_ids.tsv").readText())

    /** One advertising record: length, type, value. */
    private fun ad(type: Int, vararg v: Int) = byteArrayOf((v.size + 1).toByte(), type.toByte()) + ByteArray(v.size) { v[it].toByte() }
    private fun name(s: String) = s.toByteArray().let { byteArrayOf((it.size + 1).toByte(), 0x09) + it }
    private fun id(vararg parts: ByteArray) = DeviceIdentity.identify(AdvParser.parse(parts.reduce { a, b -> a + b }), db)

    @Test fun airPodsProModelFromApplesPairingSignal() {
        val i = id(ad(0xFF, 0x4C, 0x00, 0x07, 0x19, 0x01, 0x14, 0x20, 0x55, 0xAA, 0xB8, 0x31, 0x00))
        assertEquals("AirPods Pro (2nd generation)", i.title)
        assertEquals("Apple", i.maker)
        assertEquals(DeviceIdentity.R_EXACT, i.rank)
    }

    @Test fun iPhoneNearbySignalIsAnAppleDeviceButNoModel() {
        val i = id(ad(0x01, 0x1A), ad(0xFF, 0x4C, 0x00, 0x10, 0x05, 0x01, 0x18, 0x44, 0x7E, 0x02))
        assertEquals("iPhone, iPad, Mac or Apple Watch", i.title)
        assertTrue(i.how.contains("doesn't say which model"))
    }

    @Test fun appleWatchAndAirPlay() {
        assertEquals("Apple Watch", id(ad(0xFF, 0x4C, 0x00, 0x0B, 0x05, 0x01, 0x02, 0x03, 0x04, 0x05)).title)
        assertEquals("Apple TV, HomePod or Mac", id(ad(0xFF, 0x4C, 0x00, 0x09, 0x06, 0x03, 0x0E, 0xC0, 0xA8, 0x01, 0x0A)).title)
    }

    @Test fun windowsLaptopFromMicrosoftsBeacon() {
        val i = id(ad(0xFF, 0x06, 0x00, 0x01, 0x2F, 0x20, 0x02, 0x11, 0x22))
        assertEquals("Windows laptop", i.title)
        assertNull(i.maker) // Windows doesn't say who built the laptop
    }

    @Test fun fastPairEarbudsAndEddystoneLink() {
        assertEquals("Headphones or earbuds (Google Fast Pair)", id(ad(0x16, 0x2C, 0xFE, 0x12, 0x34, 0x56)).kind)
        val beacon = id(ad(0x03, 0xAA, 0xFE), ad(0x16, 0xAA, 0xFE, 0x10, 0xEB, 0x03, *"example".map { it.code }.toIntArray(), 0x00))
        assertEquals("Beacon", beacon.title)
        assertTrue(beacon.how, beacon.how.contains("https://example.com/"))
    }

    @Test fun announcedTypeAndServices() {
        assertEquals("Earbuds", id(ad(0x19, 0x41, 0x09)).kind)                                  // appearance 0x0941
        assertEquals("Heart rate monitor", id(ad(0x03, 0x0D, 0x18)).kind)
        assertEquals("Key finder tag (no tracking network)", id(ad(0x03, 0x02, 0x18, 0x03, 0x18, 0x0F, 0x18)).kind)
        assertEquals("Philips Hue light", id(ad(0x03, 0x0F, 0xFE)).kind)
    }

    @Test fun namesAndMakers() {
        val jbl = id(name("JBL Flip 5"))
        assertEquals("JBL Flip 5", jbl.title); assertEquals("Speaker", jbl.kind); assertEquals("JBL", jbl.maker)
        assertEquals("Headphones", id(name("WH-1000XM4")).kind)
        assertEquals("Windows computer", id(name("DESKTOP-4KQ2J7A")).kind)
        val samsung = id(ad(0xFF, 0x75, 0x00, 0x42, 0x09, 0x81))
        assertEquals("Samsung", samsung.maker); assertEquals(DeviceIdentity.R_MAKER, samsung.rank)
        assertEquals("Garmin", DeviceIdentity.shortMaker("Garmin International, Inc."))
    }

    @Test fun nothingBroadcastStaysUnidentified() {
        val i = id(ad(0x01, 0x06), ad(0x0A, 0x08))
        assertEquals("Unidentified Bluetooth device", i.title)
        assertEquals(0, i.rank)
    }

    @Test fun base128UuidsCount() {
        // Heart Rate as a full 128-bit UUID (0000180D-0000-1000-8000-00805F9B34FB, little-endian over the air)
        val u = intArrayOf(0xFB, 0x34, 0x9B, 0x5F, 0x80, 0x00, 0x00, 0x80, 0x00, 0x10, 0x00, 0x00, 0x0D, 0x18, 0x00, 0x00)
        assertEquals("Heart rate monitor", id(ad(0x07, *u)).kind)
    }
}
