package app.vigil.security.radar

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.nio.ByteBuffer
import java.nio.ByteOrder

class RemoteIdTest {
    private fun msg(type: Int, fill: ByteBuffer.() -> Unit): ByteArray =
        ByteBuffer.allocate(25).order(ByteOrder.LITTLE_ENDIAN).apply { put(((type shl 4) or 2).toByte()); fill() }.array()
    private fun basic(id: String) = msg(0) { put(((1 shl 4) or 2).toByte()); put(id.toByteArray().copyOf(20)) }
    private fun location(lat: Double, lon: Double, heightM: Double, speedRaw: Int, status: Int = 2) = msg(1) {
        put((status shl 4).toByte()); put(90.toByte()); put(speedRaw.toByte()); put(0)
        putInt((lat * 1e7).toInt()); putInt((lon * 1e7).toInt())
        putShort(0); putShort(((120.0 + 1000) * 2).toInt().toShort()); putShort(((heightM + 1000) * 2).toInt().toShort())
    }
    private fun pilot(lat: Double, lon: Double) = msg(4) { put(0); putInt((lat * 1e7).toInt()); putInt((lon * 1e7).toInt()) }
    private fun ble(body: ByteArray) = byteArrayOf(0x0D, 7) + body
    private fun pack(vararg m: ByteArray) = byteArrayOf(0xF2.toByte(), 25, m.size.toByte()) + m.reduce { a, b -> a + b }

    @Test fun readsTheIdThePositionAndThePilot() {
        val id = RemoteId.parseServiceData(ble(basic("1581F5FKD229N00A1B2C"))).single() as RemoteId.BasicId
        assertEquals("1581F5FKD229N00A1B2C", id.id); assertEquals(2, id.uaType); assertEquals("Helicopter or multirotor", RemoteId.uaTypeName(id.uaType))
        val loc = RemoteId.parseServiceData(ble(location(42.3601, -71.0589, 55.0, 40))).single() as RemoteId.Location
        assertEquals(42.3601, loc.lat, 1e-6); assertEquals(-71.0589, loc.lon, 1e-6)
        assertEquals(55.0, loc.heightM!!, 0.01); assertEquals(120.0, loc.altM!!, 0.01); assertEquals(10.0, loc.speedMs!!, 0.01)
        assertEquals(90, loc.heading); assertEquals(2, loc.status); assertEquals("In the air", RemoteId.statusName(loc.status))
        val p = RemoteId.parseServiceData(ble(pilot(42.3611, -71.0570))).single() as RemoteId.Pilot
        assertEquals(42.3611, p.lat, 1e-6); assertEquals(-71.0570, p.lon, 1e-6)
    }

    @Test fun readsAPackFromBluetooth5AndWifi() {
        val p = pack(basic("DRONE123"), location(42.36, -71.05, 30.0, 255), pilot(42.37, -71.06))
        val viaBt = RemoteId.parseServiceData(ble(p))
        assertEquals(3, viaBt.size)
        assertNull((viaBt[1] as RemoteId.Location).speedMs)          // 255 means "speed unknown", never a number
        val viaWifi = RemoteId.parseVendorElement(byteArrayOf(0xFA.toByte(), 0x0B, 0xBC.toByte(), 0x0D, 3) + p)
        assertEquals(viaBt, viaWifi)
    }

    @Test fun ignoresEverythingThatIsNotRemoteId() {
        assertTrue(RemoteId.parseServiceData(null).isEmpty())
        assertTrue(RemoteId.parseServiceData(byteArrayOf(0x0D, 1, 2, 3)).isEmpty())                       // too short
        assertTrue(RemoteId.parseServiceData(byteArrayOf(0x01, 0) + basic("X")).isEmpty())                // another app's data
        assertTrue(RemoteId.parseVendorElement(byteArrayOf(0x00, 0x50, 0xF2.toByte(), 0x0D, 0) + pack(basic("X"))).isEmpty())  // another vendor
        assertTrue(RemoteId.parseServiceData(ble(location(0.0, 0.0, 10.0, 4))).isEmpty())                 // no position fix yet
        assertTrue(RemoteId.parseServiceData(ble(byteArrayOf(0xF2.toByte(), 25, 9) + basic("X"))).isEmpty()) // a pack that claims more than it holds
    }

    @Test fun aPassingDroneIsNeverAnAlarm() {
        val min = 60_000L; val day = 86_400_000L; val now = 20_000 * day + 5 * 3_600_000L; val today = now / day
        assertNull(DroneRules.reason(null, now, setOf(today)))                                  // heard, not near
        assertNull(DroneRules.reason(now - 9 * min, now, setOf(today)))                          // near for nine minutes
        assertEquals(DroneRules.Reason.HOVERING, DroneRules.reason(now - 10 * min, now, setOf(today)))
        assertNull(DroneRules.reason(now - min, now, setOf(today, today - 1)))                   // two days is not a pattern
        assertEquals(DroneRules.Reason.KEEPS_COMING_BACK, DroneRules.reason(now - min, now, setOf(today, today - 2, today - 9)))
        assertNull(DroneRules.reason(now - min, now, setOf(today, today - 2, today - 20)))       // too long ago to count
        assertEquals(111_195.0, DroneRules.distanceM(42.0, -71.0, 43.0, -71.0), 100.0)
        assertTrue(DroneRules.distanceM(42.3601, -71.0589, 42.3611, -71.0589) in 100.0..125.0)
    }
}
