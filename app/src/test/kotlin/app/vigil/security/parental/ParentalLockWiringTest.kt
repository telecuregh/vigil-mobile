package app.vigil.security.parental

import app.vigil.security.guardian.GateItem
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

/**
 * Every control in Vigil that weakens or removes it must ask for the parental PIN while parental controls are on. Reads the
 * screens' source, so a new button for one of these actions fails here until it goes through [ParentalLock].
 */
class ParentalLockWiringTest {
    private val src = File("src/main/kotlin/app/vigil/security")
    private val actions = listOf("Licensing.deactivate()", "EnterpriseClient.activateLicense(", "EnterpriseClient.unenroll(", "EnterpriseClient.enroll(", "EnterpriseClient.joinFamilyAndEnroll(",
        "EnterpriseClient.removeFamilyMember(", "VigilVpnService.stopVpn(", "VpnConfigStore.setSplitTunnelApps(", "VpnConfigStore.deleteServer(", "DnsBlocker.addToWhitelist(",
        "DnsBlocker.removeFromCustomBlocklist(", "TrustedSites.add(", "ScreenTimeManager.setAppLimit(", "EventLog.clear()", "Guardian.leaveOff(")
    /** Screens that open only after the PIN itself. */
    private val behindPin = setOf("ParentalControlScreen.kt")
    private fun screens() = src.walkTopDown().filter { it.extension == "kt" && (it.path.contains("/ui/") || it.name.endsWith("Screen.kt")) && it.name !in behindPin }

    @Test fun everyActionThatWeakensVigilAsksForThePin() {
        val seen = HashSet<String>(); val open = ArrayList<String>()
        for (f in screens()) {
            val lines = f.readLines()
            lines.forEachIndexed { i, line -> for (a in actions) if (a in line && !line.trimStart().startsWith("//")) {
                seen += a
                // The check stands on the same line, opens the block just above, or takes the prepared change just below. "Leave" and "Delete my data" ask before their question.
                val near = lines.subList((i - 7).coerceAtLeast(0), minOf(lines.size, i + 3)).joinToString("\n")
                val asked = "lock.run(" in near || (a == "EnterpriseClient.unenroll(" && lines.any { "lock.run(" in it && "confirmLeave = true" in it })
                if (!asked) open += "${f.name}:${i + 1} $a"
            } }
        }
        assertEquals("not behind the parental PIN", emptyList<String>(), open)
        assertEquals("the list above no longer matches the code", actions.toSet(), seen)
    }

    @Test fun deleteMyDataAndTheProtectionGateAskToo() {
        val more = File(src, "ui/screens/MoreScreen.kt").readText()
        assertTrue(Regex("Delete my data.*lock\\.run\\(").containsMatchIn(more))
        val gate = File(src, "guardian/ProtectionGate.kt").readText()
        assertTrue("ParentalLock.active()" in gate && "plan.needsParentalPin" in gate)
        assertTrue(GateItem.entries.isNotEmpty())
        // The "Disconnect" button on the VPN's own notice has no screen to ask on, so it must be missing.
        assertTrue("if (!app.vigil.security.parental.ParentalLock.active()) addAction(" in File(src, "vpnguard/VigilVpnService.kt").readText())
    }
}
