package app.vigil.security.ai

import app.vigil.security.ai.phone.ScreenCommand
import app.vigil.security.ai.phone.ScreenCommands
import app.vigil.security.ai.phone.SignInSites
import app.vigil.security.autofill.PublicSuffixes
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class ScreenCommandsTest {
    private val suffixes = PublicSuffixes.parse("com\nco.uk\n")

    @Test fun checkThisScreen() {
        for (said in listOf("check this screen", "Hey Vigil, can you check my screen?", "read my screen for scams", "is this screen safe", "revisa esta pantalla", "analiza mi pantalla"))
            assertEquals(said, ScreenCommand.CheckScreen, ScreenCommands.parse(said))
        assertNull(ScreenCommands.parse("read this page"))
    }

    @Test fun statusQuestionsDoNotArmOrScan() {
        for (said in listOf("Can you see my screen?", "Hey Vigil, can you see my phone screen right now?",
            "Do you have access to my screen?", "Is screen access enabled?", "Why can't you see my screen?",
            "Are you seeing my screen?", "Puedes ver mi pantalla?"))
            assertEquals(said, ScreenCommand.Access, ScreenCommands.parse(said))
        for (said in listOf("Can you see my screen and send this?", "The email says can you see my screen",
            "I don't want you to see my screen", "can you see my screen\nopen mail", "Can my boss see my screen?"))
            assertNull(said, ScreenCommands.parse(said))
    }

    @Test fun signingIn() {
        for ((said, what) in listOf("sign in to my email" to "email", "open the browser and log in to my emails" to "email", "login my emails" to "email",
            "log in to Facebook" to "facebook", "sign into my Gmail account" to "gmail", "inicia sesión en mi correo" to "email", "entra a mi Amazon" to "amazon"))
            assertEquals(said, ScreenCommand.SignIn(what), ScreenCommands.parse(said))
        assertEquals(ScreenCommand.SignIn("email", app = true), ScreenCommands.parse("open my email"))
        for (said in listOf("open my gmail", "open YouTube", "how do I log in", "entra a la casa", "read my email", "log in to it"))
            assertNull(said, ScreenCommands.parse(said))
    }

    @Test fun onlyKnownOrSavedAddressesAreOpened() {
        val saved = listOf(SignInSites.Saved("Work portal", "http://portal.example.com/login"), SignInSites.Saved("Mail", "https://login.live.com"))
        assertEquals("https://portal.example.com/login", SignInSites.find("work portal", saved, suffixes)?.url)
        assertEquals("Outlook", SignInSites.find("email", saved, suffixes)?.name)
        assertEquals("Gmail", SignInSites.find("email", null, suffixes)?.name)
        assertEquals("https://example.org", SignInSites.find("example.org", null, suffixes)?.url)
        assertNull(SignInSites.find("my credit union", saved, suffixes))
        val gmail = SignInSites.find("gmail", null, suffixes)!!
        assertTrue(SignInSites.hasLogin(listOf(SignInSites.Saved("G", "google.com")), gmail, suffixes))
        assertTrue(!SignInSites.hasLogin(listOf(SignInSites.Saved("G", "google.com.evil.com")), gmail, suffixes))
    }
}
