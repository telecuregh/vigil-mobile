package app.vigil.security.family

import app.vigil.security.i18n.Catalog
import app.vigil.security.i18n.Translator
import app.vigil.security.license.License
import app.vigil.security.license.Tier
import kotlinx.serialization.json.*
import org.junit.Assert.*
import org.junit.Test
import java.io.File
import java.util.Locale

class FamilySharingTest {
    private val smith = 1L; private val lopez = 2L
    private fun obj(s: String) = Json.parseToJsonElement(s).jsonObject

    @Test fun withoutTheSwitchNothingIsAsked() { assertTrue(SharingWish().todo(mapOf(smith to false, lopez to true)).isEmpty()) }
    @Test fun theSwitchCountsForEveryFamily() {
        assertEquals(mapOf(smith to true), SharingWish(chosen = true).todo(mapOf(smith to false, lopez to true)))
        assertEquals(mapOf(lopez to false), SharingWish(chosen = false).todo(mapOf(smith to false, lopez to true)))
    }
    @Test fun anSosIsSeenWhateverTheSwitchSaysAndClosesAgain() {
        assertEquals(mapOf(smith to true), SharingWish(sos = true).todo(mapOf(smith to false, lopez to true)))
        assertEquals("switched off, but in danger", mapOf(smith to true), SharingWish(chosen = false, sos = true).todo(mapOf(smith to false)))
        assertEquals("only what the SOS opened", mapOf(smith to false), SharingWish(opened = setOf(smith)).todo(mapOf(smith to true, lopez to true)))
        assertTrue("switched on meanwhile", SharingWish(chosen = true, opened = setOf(smith)).todo(mapOf(smith to true)).isEmpty())
    }
    @Test fun howAFamilyStands() {
        assertEquals(listOf(true, false, true, false, true), listOf("""{"share_location":1}""", """{"share_location":0}""", """{"share_location":true}""", """{"share_location":false}""", "{}").map { FamilySharing.shares(obj(it)) })
        assertEquals(7L, FamilySharing.id(obj("""{"id":7}""")))
    }
    @Test fun whoWaitsForAnAnswer() {
        val f = obj("""{"id":7,"returns":[{"deviceId":5,"name":" Ama ","since":1798480000000},{"deviceId":6,"since":9},{"deviceId":"x","since":1},{"deviceId":8,"name":"No time"},3]}""")
        assertEquals(listOf(FamilyReturns.Someone(5, "Ama", 1798480000000), FamilyReturns.Someone(6, "A family member", 9)), FamilyReturns.of(f))
        for (none in listOf("{}", """{"returns":null}""", """{"returns":{}}""")) assertTrue(FamilyReturns.of(obj(none)).isEmpty())
    }
    @Test fun aRenewedFamilyKeyReplacesTheOldOneAndNoBetterOne() {
        val today = (System.currentTimeMillis() / 86_400_000).toInt()
        fun key(t: Tier, day: Int, id: String) = License(t, 1, day, id, "")
        val old = key(Tier.FAMILY, today + 3, "a")
        for ((have, new, take) in listOf(Triple(old, key(Tier.FAMILY, today + 365, "b"), true), Triple(old, key(Tier.FAMILY, 0, "b"), true), Triple(null, old, true),
            Triple(key(Tier.FAMILY, today - 3, "x"), old, true), Triple(key(Tier.ESSENTIALS, 0, "x"), old, true), Triple(old, old, false), Triple(old, null, false),
            Triple(old, key(Tier.FAMILY, today + 1, "b"), false), Triple(key(Tier.FAMILY, 0, "x"), old, false), Triple(key(Tier.ENTERPRISE, today + 1, "x"), old, false), Triple(null, key(Tier.FAMILY, today - 3, "b"), false)))
            assertEquals("$have $new", take, FamilyReturns.betterLicense(have, new))
    }
    @Test fun theWordsAreInSpanishToo() {
        val t = Translator(Catalog.parse(File("src/main/assets/i18n/es.json").readText()), Locale.forLanguageTag("es-US"))
        val source = File("src/main/kotlin/app/vigil/security/family/FamilyReturns.kt").readText() + File("src/main/kotlin/app/vigil/security/ui/screens/FamilyScreen.kt").readText()
        for (s in listOf("Ama set up ShieldLark again on their phone. Call them on a number you already have before you confirm. If it was not them, somebody may be using their license.",
            "You set up ShieldLark again on this phone. Ask someone in your family to confirm it was you, in ShieldLark under Family. Until then you do not see the family.",
            "It was them", "It was not them", "Waiting for your family", "This was answered already.", "Ama is back in the family.", "Ama stays out of the family. Call them and tell them what happened.",
            "This family does not see your location yet.", "Share with this family", "Your family gets this change when ShieldLark's server can be reached.", "answer for the family")) {
            assertNotEquals(s, t.tr(s)); assertTrue(s, s.removePrefix("Ama") in source); assertFalse(s, s.any { it in "\u2013\u2014" })
            if (s.startsWith("Ama")) assertTrue(t.tr(s), t.tr(s).startsWith("Ama "))
        }
    }

    @Test fun nobodyIsFollowedWithoutSeeingIt() {
        assertTrue(FamilySharing.mayShare(noticeVisible = true, sos = false))
        assertFalse(FamilySharing.mayShare(noticeVisible = false, sos = false))
        assertTrue("an SOS is never held back", FamilySharing.mayShare(noticeVisible = false, sos = true))
        // Both ways a place leaves the phone ask first.
        val src = java.io.File("src/main/kotlin/app/vigil/security")
        assertTrue("FamilySharing.mayShare(" in java.io.File(src, "family/FamilyLocationService.kt").readText().substringAfter("fun pushLocationToServer").substringBefore("openConnection"))
        assertTrue("FamilySharing.mayShare(" in java.io.File(src, "enterprise/EnterpriseClient.kt").readText().substringAfter("class FamilyLocationWorker").substringBefore("reportLocation("))
    }

    /** What the app says about data must hold with every option on. The way to the policy is in About and in the first setup. */
    @Test fun theAppMakesNoPromiseTheCodeBreaks() {
        val ui = java.io.File("src/main/kotlin/app/vigil/security")
        fun text(f: String) = java.io.File(ui, f).readText()
        assertFalse("not sent anywhere" in text("ui/screens/AssistantAiSettings.kt")); assertFalse("Nothing is sent to ShieldLark's server" in text("ui/screens/AllMailCard.kt"))
        assertFalse("It all stays on this phone" in text("core/A11y.kt")); assertFalse("doesn't store it or send it anywhere" in text("core/A11y.kt"))
        text("ui/screens/HomeAndSetup.kt").let { assertFalse("never sends anything anywhere" in it); assertTrue("LegalLinks(listOf(LegalPage.PRIVACY" in it) }
        assertFalse("Check offline" in text("ui/screens/DetectionScreens.kt")); assertFalse("can verify the call is real" in text("ai/AiAssistant.kt"))
        assertTrue("LegalLinks()" in text("ui/screens/MoreScreen.kt")); assertTrue("/privacy" in text("ui/screens/MoreScreen.kt")); assertFalse("REPLACES the vault" in text("ui/screens/MoreScreen.kt"))
        assertFalse("OwnPrompt.forSystem" in text("voice/BackgroundListening.kt").substringAfter("fun lockedReply").substringBefore("fun needsScreen"))
    }
}
