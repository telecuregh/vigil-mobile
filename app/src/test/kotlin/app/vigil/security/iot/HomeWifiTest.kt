package app.vigil.security.iot

import org.junit.Assert.*
import org.junit.Test

class HomeWifiTest {
    @Test fun noLocationRequestUntilWifiIsTheActiveRoute() {
        assertEquals(WifiIssue.OFF, wifiIssue(false,false,false,false,false))
        assertEquals(WifiIssue.DISCONNECTED, wifiIssue(true,false,false,false,false))
        assertEquals(WifiIssue.DISCONNECTED, wifiIssue(true,false,false,true,true))
        assertEquals(WifiIssue.VPN, wifiIssue(true,true,true,true,true))
        assertEquals(WifiIssue.VPN, wifiIssue(true,false,true,true,true))
    }

    @Test fun precisePermissionAndSystemToggleAreIndependent() {
        assertEquals(WifiIssue.LOCATION_OFF, wifiIssue(true,true,false,false,false))
        assertEquals(WifiIssue.LOCATION_OFF, wifiIssue(true,true,false,false,true))
        assertEquals(WifiIssue.PRECISE, wifiIssue(true,true,false,true,false))
        assertNull(wifiIssue(true,true,false,true,true))
    }

    @Test fun onlyEligibleCombinationCanReadAnAccessPoint() {
        for (bits in 0 until 32) {
            fun has(mask: Int) = bits and mask != 0
            val issue = wifiIssue(has(1),has(2),has(4),has(8),has(16))
            assertEquals("bits=$bits", bits == 27, issue == null)
        }
    }
}
