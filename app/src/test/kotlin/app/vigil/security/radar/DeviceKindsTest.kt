package app.vigil.security.radar

import app.vigil.security.radar.BluetoothTracker.TrackerType
import org.junit.Assert.assertEquals
import org.junit.Test

class DeviceKindsTest {
    private fun k(name: String?, kind: String? = null, title: String? = null, type: TrackerType = TrackerType.UNKNOWN) = DeviceKinds.of(type, kind, title, name)

    @Test fun trackersByTypeOrName() {
        assertEquals(DeviceKind.TRACKER, k(null, type = TrackerType.AIRTAG))
        assertEquals(DeviceKind.TRACKER, k("Tile Mate"))
        assertEquals(DeviceKind.TRACKER, k(null, kind = "Tracker tag or Android device"))
        assertEquals(DeviceKind.AUDIO, k(null, type = TrackerType.AIRPODS))
    }

    @Test fun computers() {
        assertEquals(DeviceKind.COMPUTER, k("Daniel's MacBook Pro"))
        assertEquals(DeviceKind.COMPUTER, k(null, kind = "Windows laptop"))
        assertEquals(DeviceKind.COMPUTER, k("DESKTOP-7Q2LM4K"))
        assertEquals(DeviceKind.COMPUTER, k("Galaxy Book3"))
        assertEquals(DeviceKind.COMPUTER, k("Logitech MX Keys Keyboard"))
    }

    @Test fun firstMatchingGroupWins() {
        assertEquals(DeviceKind.AUDIO, k("Galaxy Buds2 Pro"))
        assertEquals(DeviceKind.WEARABLE, k("Pixel Watch 2"))
        assertEquals(DeviceKind.AUDIO, k("Surface Headphones"))
        assertEquals(DeviceKind.PHONE, k("Galaxy S24"))
        assertEquals(DeviceKind.PHONE, k("Carla's iPhone"), )
        assertEquals(DeviceKind.TV, k("[TV] Samsung 7 Series"))
        assertEquals(DeviceKind.CAR, k("Toyota Entune"))
        assertEquals(DeviceKind.HOME, k("Hue Bulb"))
        assertEquals(DeviceKind.BEACON, k(null, kind = "Beacon (Eddystone)"))
    }

    @Test fun unknownStaysOther() {
        assertEquals(DeviceKind.OTHER, k(null, kind = "Unidentified", title = "Unidentified Bluetooth device"))
        assertEquals(DeviceKind.PHONE, k(null, type = TrackerType.APPLE_DEVICE))
        assertEquals(DeviceKind.OTHER, k("XJ-221"))
    }
}
