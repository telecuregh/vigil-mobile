package app.vigil.security.vpnguard

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class NetworkFilterTest {
    private fun f(g: GuardState = GuardState.OFF, holds: Boolean = false, vpn: VpnState = VpnState.DISCONNECTED) = FilterState(GuardStatus(g), holds, vpn)

    @Test fun `only proof is shown as protecting`() {
        for (g in GuardState.values()) assertEquals("$g", g == GuardState.ACTIVE, f(g, true).proven)
        for (v in VpnState.values()) assertEquals("$v", v == VpnState.CONNECTED, f(vpn = v).proven)
    }
    @Test fun `waiting is in place, going around it is not`() {
        assertEquals(setOf(GuardState.STARTING, GuardState.CHECKING, GuardState.ACTIVE, GuardState.NO_NETWORK, GuardState.LOCKDOWN), GuardState.values().filter { f(it).inPlace }.toSet())
        assertTrue(f(vpn = VpnState.RECONNECTING).inPlace); assertFalse(f(vpn = VpnState.CONNECTING).inPlace); assertFalse(f(vpn = VpnState.ERROR).inPlace)
    }
    @Test fun `the VPN slot is ShieldLark's whenever its tunnel is up`() {
        assertTrue("airplane mode: the Disconnect box must still be closed", f(GuardState.NO_NETWORK, holds = true).holdsVpn)
        assertFalse(f(GuardState.PRIVATE_DNS).holdsVpn); assertTrue(f(vpn = VpnState.RECONNECTING).holdsVpn); assertFalse(f(vpn = VpnState.CONNECTING).holdsVpn)
    }
    @Test fun `a lockdown says that the internet is blocked`() {
        val s = GuardStatus(GuardState.LOCKDOWN)
        assertTrue(s.on); assertFalse(s.active); assertTrue(s.line, "blocked" in s.line)
    }
}
