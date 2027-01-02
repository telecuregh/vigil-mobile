package app.vigil.security.iot

import app.vigil.security.ai.FeatureGuide
import app.vigil.security.ai.live.LiveFacts
import app.vigil.security.ui.screens.deviceCounts
import app.vigil.security.ui.screens.iotReadings
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonObject
import org.junit.Assert.*
import org.junit.Test

class HomePasswordTest {
    private val device = DiscoveredDevice("local", true, friendlyName = "Appliance",
        maker = "Vendor", model = "Model 5", firmware = "1.9")
    private val blank = HomeLedger("session", "ap")
    private val flag = """{"issueType":"known_default_creds","severity":"HIGH","description":"UNTRUSTED","evidence":"RAW"}"""
    private fun result(rows: String) = Json.parseToJsonElement("""{"devices":[$rows]}""").jsonObject
    private val service = result("""{"id":"local","defaultPassword":"known_default","flags":[$flag,$flag]}""")
    // Placeholder identifier for testing the response schema only, never a real device lookup.
    private val advisory = result("""{"id":"local","defaultCredCves":[{"cve":"CVE-0000-0000"}],"flags":[$flag]}""")
    private val saved = blank.inventory(homeProfiles(listOf(device),service),10)

    @Test fun aServiceHintIsOneReviewNotProofAndNoExternalTextReachesAiOrHistory() {
        val readings = iotReadings(listOf(device), service)
        assertEquals(PasswordSignal.REVIEW, readings.single().password)
        assertTrue(readings.single().flags.isEmpty())
        val counts = readings.deviceCounts()
        assertEquals(1,counts.passwordReviews)
        assertEquals(0,counts.advisories)
        assertEquals(1,counts.issues)
        assertEquals(0,counts.severe)
        assertEquals(1,saved.pending)
        assertEquals(PasswordSignal.REVIEW,saved.devices.single().passwordSignal)
        val facts = LiveFacts.devices(false,false,counts)
        assertTrue(facts.risk)
        val text = facts.facts.joinToString()
        assertTrue("unknown" in text)
        assertFalse("sold with" in text || "Appliance" in text)
        for (outside in listOf("UNTRUSTED","RAW")) assertFalse(outside in text + Json.encodeToString(saved))
    }

    @Test fun publishedWarningSurvivesOwnerChangeAndRaisesOneNewReview() {
        val reported = saved.reviewed().notePassword(saved.devices.single(), PasswordChoice.CHANGED,11)!!
        val profiles = homeProfiles(listOf(device),advisory)
        val home = reported.inventory(profiles,12).inventory(profiles,13)
        assertEquals(1,home.pending)
        assertEquals(PasswordSignal.ADVISORY,home.devices.single().passwordSignal)
        assertEquals(PasswordNote(PasswordChoice.CHANGED,11),home.devices.single().passwordNote)
        assertFalse("CVE-" in Json.encodeToString(home))
        val counts = iotReadings(listOf(device),advisory).deviceCounts()
        assertEquals(1,counts.advisories)
        assertEquals(1,counts.issues)
        assertEquals(1,counts.severe)
        assertEquals(0,counts.passwordReviews)
    }

    @Test fun genericNearbyWifiIsNeitherSetupNorAnOwnerPasswordFinding() {
        val nearby = device.copy(onNetwork=false, fingerprints=mutableListOf(Fingerprint("wifi_ssid_setup","Nearby")))
        val ordinary = result("""{"id":"local","flags":[],"defaultPassword":"setup_mode"}""")
        val normal = iotReadings(listOf(nearby),ordinary).deviceCounts()
        assertEquals(0,normal.possibleSetups)
        assertFalse(LiveFacts.devices(false,false,normal).risk)
        val hint = iotReadings(listOf(nearby),service).deviceCounts()
        assertEquals(1,hint.possibleSetups)
        assertEquals(0,hint.issues)
        assertEquals(0,hint.passwordReviews)
        assertTrue(homeProfiles(listOf(nearby),service).isEmpty())
        assertEquals(PasswordSignal.UNKNOWN, iotReadings(listOf(nearby.copy(fingerprints=mutableListOf())),service).single().password)
    }

    @Test fun missingMalformedOrAmbiguousResultsCannotClearWarnings() {
        for (rows in listOf("", """{"id":"local"}""", """{"id":"local","flags":[{}]}""",
            """{"id":"local","flags":[]},{"id":"local","flags":[$flag]}""")) {
            val response = result(rows)
            assertFalse(iotReadings(listOf(device),response).deviceCounts().checked)
            assertEquals(saved,saved.inventory(homeProfiles(listOf(device),response),22))
        }
        assertEquals(PasswordSignal.UNKNOWN,device.passwordSignal(null))
        val incomplete = result("""{"id":"local","defaultCredCves":[{}],"flags":[]}""")
        assertEquals(PasswordSignal.UNKNOWN,iotReadings(listOf(device),incomplete).single().password)
    }

    @Test fun aMissingResultCannotHideAnotherDeviceWarning() {
        val counts = iotReadings(listOf(device,device.copy(id="missing")),advisory).deviceCounts()
        assertFalse(counts.checked)
        val scene = LiveFacts.devices(false,false,counts)
        assertTrue(scene.risk)
        assertTrue(scene.facts.any { "Possible password advisory matches: 1" in it })
    }

    @Test fun otherWarningsAndLegacyResponsesStillWork() {
        val other = result("""{"id":"local","flags":[{"issueType":"known_exploited","severity":"HIGH"}],"defaultPassword":"known_default"}""")
        val reading = iotReadings(listOf(device),other).single()
        assertEquals(2,reading.issues)
        assertEquals(1,reading.serious)
        assertEquals(PasswordSignal.REVIEW,reading.password)
        val original = """{"token":"session","wifi":"ap","devices":[{"name":"Appliance","maker":"Vendor","model":"Model 5","version":"1.9","seen":10,"risks":["Default credential risk"]}]}"""
        val old = Json.decodeFromString<HomeLedger>(original).devices.single()
        assertEquals(PasswordSignal.REVIEW,old.passwordSignal)
        assertNull(old.passwordNote)
        assertFalse(old.ambiguous)
    }

    @Test fun ownerNoteIsLocalReversibleAndOnlyBelongsToTheReviewedSnapshot() {
        val profile = saved.devices.single()
        val noted = saved.notePassword(profile,PasswordChoice.FACTORY,20)!!
        assertEquals(PasswordNote(PasswordChoice.FACTORY,20),noted.devices.single().passwordNote)
        assertEquals(saved.history,noted.history)
        assertEquals(noted,Json.decodeFromString<HomeLedger>(Json.encodeToString(noted)))
        assertNull(noted.notePassword(profile,PasswordChoice.CHANGED,21))
        assertEquals(saved,noted.notePassword(noted.devices.single(),null,22))
        assertNull(blank.notePassword(profile,PasswordChoice.CHANGED,22))
        assertNull(saved.notePassword(profile,PasswordChoice.CHANGED,HomeLedger.RETAIN+11))
        assertNull(saved.notePassword(profile,PasswordChoice.CHANGED,9))
        val another = profile.copy(name="Different")
        val home = noted.inventory(listOf(another),30)
        assertNull(home.devices.single { it.name == another.name }.passwordNote)
    }

    @Test fun newFirmwareExpiryAndDuplicateNamesInvalidateNote() {
        val profile = saved.devices.single()
        val home = saved.notePassword(profile,PasswordChoice.CHANGED,11)!!
        val same = home.inventory(listOf(profile),50)
        assertNotNull(same.devices.single().passwordNote)
        assertNull(same.inventory(listOf(profile),HomeLedger.RETAIN+12).devices.single().passwordNote)
        assertNull(home.inventory(listOf(profile.copy(version="2.0")),12).devices.single().passwordNote)
        val duplicate = home.inventory(listOf(profile,profile),12)
        val uncertain = duplicate.devices.single()
        assertNull(uncertain.passwordNote)
        assertTrue(uncertain.ambiguous)
        assertNull(duplicate.notePassword(uncertain,PasswordChoice.CHANGED,13))
        assertFalse(duplicate.inventory(listOf(profile),15).devices.single().ambiguous)
    }

    @Test fun askVigilRoutesFactoryCredentialQuestionsToHomeGuardian() {
        for (query in listOf("default credentials", "IoT passwords", "factory password", "default password"))
            assertEquals("iot",FeatureGuide.find(query)?.route)
    }
}
