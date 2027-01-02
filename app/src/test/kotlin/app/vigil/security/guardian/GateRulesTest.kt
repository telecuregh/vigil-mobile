package app.vigil.security.guardian

import org.junit.Assert.*
import org.junit.Test

class GateRulesTest {
    @Test fun `asks the question and needs the screen lock`() {
        val p = GateRules.plan(GateItem.CALLS, inCall = false, hasScreenLock = true, familyTold = false)
        assertEquals("Is someone on the phone telling you to do this?", p.title)
        assertTrue(p.needsLock); assertEquals(0, p.waitSeconds); assertNull(p.familyNote)
    }
    @Test fun `stronger during a call, but always possible`() {
        for (i in GateItem.entries) {
            val p = GateRules.plan(i, inCall = true, hasScreenLock = true, familyTold = true)
            assertTrue(p.title.contains("You're on a call")); assertTrue(p.text.contains("hang up"))
            assertTrue(p.waitSeconds in 1..15); assertTrue(p.offLabel.isNotBlank())
        }
    }
    @Test fun `no screen lock never traps the owner`() {
        assertFalse(GateRules.plan(GateItem.TEXTS, true, hasScreenLock = false, familyTold = false).needsLock)
        assertEquals(GateOutcome.TURN_OFF, GateRules.afterLock(LockResult.UNAVAILABLE))
    }
    @Test fun `with parental controls on the parent's PIN decides, never the screen lock`() {
        for (i in GateItem.entries) for (lock in listOf(true, false)) {
            val p = GateRules.plan(i, inCall = false, hasScreenLock = lock, familyTold = false, parentalPin = true)
            assertTrue(p.needsParentalPin); assertFalse(p.needsLock); assertTrue(p.text, "parental PIN" in p.text && "screen lock" !in p.text)
        }
        assertFalse(GateRules.plan(GateItem.CALLS, false, true, false).needsParentalPin)
    }
    @Test fun `only a confirmed owner turns it off`() {
        assertEquals(GateOutcome.TURN_OFF, GateRules.afterLock(LockResult.VERIFIED))
        assertEquals(GateOutcome.KEEP_ON, GateRules.afterLock(LockResult.CANCELED))
        assertEquals(GateOutcome.TRY_AGAIN, GateRules.afterLock(LockResult.FAILED))
    }
    @Test fun `says so when the family will be told, and not when sharing itself ends`() {
        assertNotNull(GateRules.plan(GateItem.CALLS, false, true, familyTold = true).familyNote)
        assertNull(GateRules.plan(GateItem.FAMILY_SHARING, false, true, familyTold = true).familyNote)
    }
    @Test fun `advanced protection lists only what really stops`() {
        fun names(on: Boolean?, sdk: Int, access: Boolean, store: Boolean) = AdvancedRules.affected(on, sdk, access, store).map { it.name }
        assertTrue(names(false, 37, false, false).isEmpty()); assertTrue(names(null, 37, false, false).isEmpty())
        assertTrue("Android 16 leaves accessibility alone", names(true, 36, false, true).isEmpty())
        assertEquals(listOf("ShieldLark's own updates"), names(true, 36, true, false))
        assertTrue(names(true, 37, false, true).containsAll(listOf("Overlay Guard", "Bank pause", "App lock")))
        assertTrue("still has access, so nothing stopped", names(true, 37, true, true).isEmpty())
    }

    @Test fun `a weaker lock asks for its owner, a stronger one never does`() {
        assertEquals(OwnerProof.PARENTAL_PIN, GateRules.ownerProof(parentalPin = true, hasScreenLock = true))
        assertEquals(OwnerProof.SCREEN_LOCK, GateRules.ownerProof(false, true)); assertEquals(OwnerProof.NONE, GateRules.ownerProof(false, false))
        assertTrue(GateRules.weakerRelock(0, 300)); assertFalse(GateRules.weakerRelock(300, 0))
        assertTrue(GateRules.weakerBehavior(0.8f, 0.2f, 30, 30)); assertTrue(GateRules.weakerBehavior(0.5f, 0.5f, 30, 120)); assertFalse(GateRules.weakerBehavior(0.2f, 0.8f, 120, 30))
        assertTrue("a stranger must not teach a ready profile his own hands", GateRules.protectsProfile(true, true, true)); assertTrue(GateRules.protectsProfile(true, false, false))
        assertFalse(GateRules.protectsProfile(true, false, true))
    }

    /** Reads the screens' source: every way to weaken App Lock or behavior checks stands behind the check. */
    @Test fun `every way to weaken a lock asks`() {
        val ui = java.io.File("src/main/kotlin/app/vigil/security/ui")
        val behavior = java.io.File(ui, "screens/BehavioralAuthScreen.kt").readLines()
        for (a in listOf("TrustManager.enableGuestMode(", "ProfileStore.deleteAll()", "ProfileStore.deleteProfile(", "ProfileStore.resetProfile(", "TrustManager.deleteAllCaptures()", "TrustManager.deleteCapture(",
            "ProfileType.TRUSTED, restrictions)", "BehavioralCollector.setEnabled(context, false)")) {
            val at = behavior.indices.filter { a in behavior[it] }
            assertTrue(a, at.isNotEmpty())
            for (i in at) assertTrue("$a line ${i + 1}", behavior.subList((i - 4).coerceAtLeast(0), i + 1).any { "ownerCheck.run(" in it })
        }
        val apps = java.io.File(ui, "screens/AppLockScreen.kt").readText()
        assertTrue("if (on) set() else owner.run(" in apps); assertTrue("weakerRelock(timeout, s)) owner.run(" in apps)
        val main = java.io.File(ui, "MainActivity.kt").readText()
        assertTrue("SettingsGate { AppLockScreen(nav) }" in main); assertTrue("SettingsGate { BehavioralAuthScreen(" in main)
        assertEquals("settings export requires the owner", 1, Regex("owner\\.run\\(\"Save a vault backup").findAll(java.io.File(ui, "screens/MoreScreen.kt").readText()).count())
        val vault = java.io.File(ui, "screens/VaultScreen.kt").readText()
        assertEquals("normal and offline recovery exports require the owner", 2,
            Regex("owner\\.run\\(\"Save a vault backup").findAll(vault).count())
        val recovery = vault.substringAfter("internal fun VaultRecovery()")
        assertTrue("VaultUnlockScreen()" in recovery && "canAccessVault == false" in recovery)
        assertTrue("owner.run(" in recovery && "readOnly = true" in recovery)
    }
}
