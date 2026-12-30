package app.vigil.security.vault

import org.junit.Assert.*
import org.junit.Test
import java.io.File

class VaultClipboardTest {
    @Test fun aSecretIsClearedWhenAndroidHidesTheClipboard() {
        // After Vigil is left, Android shows it nothing. The old code took that for "somebody else's text" and left the password there.
        assertEquals(ClipHolds.HIDDEN, ClipRules.holds(readable = false, mark = "a", seen = null)); assertTrue(ClipRules.clear(ClipHolds.HIDDEN))
        assertEquals(ClipHolds.OURS, ClipRules.holds(true, "a", "a")); assertTrue(ClipRules.clear(ClipHolds.OURS))
    }

    @Test fun somethingNewerThatCanBeSeenStays() {
        assertEquals(ClipHolds.OTHER, ClipRules.holds(true, "a", null)); assertEquals(ClipHolds.OTHER, ClipRules.holds(true, "a", "b"))
        assertFalse(ClipRules.clear(ClipHolds.OTHER))
    }

    @Test fun onlyAfterFortyFiveSeconds() {
        assertFalse(ClipRules.due(1_000, 45_999)); assertTrue(ClipRules.due(1_000, 46_000))
        assertTrue("the phone restarted", ClipRules.due(90_000, 5_000)); assertTrue(ClipRules.due(0, 5_000))
    }

    @Test fun everySecretOfTheVaultTakesThisWay() {
        val screen = File("src/main/kotlin/app/vigil/security/ui/screens/VaultScreen.kt").readText()
        assertFalse("setPrimaryClip" in screen); assertTrue("VaultClipboard.copy(" in screen)
        assertTrue("IS_SENSITIVE" in File("src/main/kotlin/app/vigil/security/vault/VaultClipboard.kt").readText())
    }

    @Test fun aWeakPasswordIsRefusedForAnExistingVaultToo() {
        for (weak in listOf("password", "12345678", "aaaaaaaa", "qwertyui")) assertEquals(weak, "Password is too weak", PasswordGenerator.masterPasswordProblem(weak, weak))
        assertEquals("At least 8 characters required", PasswordGenerator.masterPasswordProblem("Ab1!", "Ab1!"))
        assertEquals("Passwords don't match", PasswordGenerator.masterPasswordProblem("copper kettle orbit", "copper kettle orbits"))
        assertNull(PasswordGenerator.masterPasswordProblem("copper kettle orbit", "copper kettle orbit"))
        assertEquals("both screens ask the same rule", 2, Regex("masterPasswordProblem\\(").findAll(File("src/main/kotlin/app/vigil/security/ui/screens/VaultScreen.kt").readText()).count())
    }
}
