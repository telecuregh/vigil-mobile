package app.vigil.security.iot

import app.vigil.security.ai.live.LiveFacts
import app.vigil.security.ui.screens.iotReadings
import app.vigil.security.ui.screens.deviceCounts
import java.io.File
import java.net.URI
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.*
import org.junit.Assert.*
import org.junit.Test

class SetupGuidesTest {
    private val file = listOf("src/main/assets","app/src/main/assets").map { File(it,"iot/setup-guides.json") }.first { it.isFile }
    private val data = Json.parseToJsonElement(file.readText()).jsonObject
    private val catalog = requireNotNull(SetupCatalog.parse(data))
    private val printer = DiscoveredDevice("sample",true,maker="Brother",model="HL-L2400DW")
    private val results = Json.parseToJsonElement("""{"devices":[{"id":"sample","flags":[]}]}""").jsonObject

    @Test fun everyModelHasOneReviewedSourceAndCanBeMatched() {
        var count = 0
        for ((name, values) in data.getValue("models").jsonObject) {
            val guide = requireNotNull(SetupGuide.fromId(name))
            val url = URI(guide.url)
            assertEquals("https",url.scheme)
            assertTrue(url.host in setOf("support.brother.com","www.t-mobile.com","help.axis.com","docs.gl-inet.com","www.tp-link.com"))
            assertNull(url.userInfo)
            assertNull(url.query)
            for (model in values.jsonArray) {
                assertEquals(guide,catalog.match(guide.brand.names.first(),model.jsonPrimitive.content))
                count++
            }
        }
        assertEquals(count,catalog.size)
        assertTrue(count >= 60)
    }

    @Test fun exactManufacturerAndModelRequired() {
        assertEquals(SetupGuide.BROTHER_HL,catalog.match("Brother Industries, Ltd.","Brother hl-l2400dw"))
        assertEquals(SetupGuide.ARCADYAN_GATEWAY,catalog.match("T-Mobile","KVD21"))
        assertEquals(SetupGuide.ARCADYAN_GATEWAY,catalog.match("Arcadyan","KVD21"))
        for (m in listOf("","Other",null,"Brotherxyz")) assertNull(catalog.match(m,printer.model))
        for (m in listOf(null,"","HL-L2400","HL-L2400DW2","prefix HL-L2400DW","HL-L2400DW / Other","HL-L2400D"))
            assertNull(catalog.match(printer.maker,m))
        assertNull(catalog.match(printer.copy(onNetwork=false)))
        assertNull(catalog.match(printer.copy(model=null,friendlyName="HL-L2400DW")))
    }

    @Test fun noOnlineResponseStillShowsTheFactoryPolicyWithoutClaimingACurrentPassword() {
        val readings = iotReadings(listOf(printer),null,catalog)
        val counts = readings.deviceCounts()
        assertFalse(counts.checked)
        assertEquals(1,counts.factoryListed)
        assertEquals(0,counts.severe)
        assertEquals(PasswordSignal.UNKNOWN,readings.single().password)
        val facts = LiveFacts.devices(false,false,counts)
        assertTrue(facts.risk)
        assertTrue(facts.facts.any { "current use unknown: 1" in it })
        assertFalse(facts.facts.any { "Brother" in it || "sample" in it })
        assertTrue(homeProfiles(listOf(printer),JsonObject(emptyMap()),catalog).isEmpty())
    }

    @Test fun setupAndOptionalCameraAccountsAreNotFactoryWarnings() {
        assertEquals(LoginSetup.CREATE_ADMIN,catalog.match("Axis","AXIS M3085-V")?.setup)
        assertEquals(LoginSetup.CREATE_ADMIN,catalog.match("GL.iNet","GL-MT3000")?.setup)
        assertEquals(LoginSetup.OPTIONAL_CAMERA,catalog.match("TP-Link","Tapo C200")?.setup)
        val devices = listOf(printer.copy(maker="Tapo",model="C200"),printer.copy(maker="Axis",model="M3085-V"))
        val counts = iotReadings(devices,null,catalog).deviceCounts()
        assertEquals(0,counts.issues)
        assertEquals(0,counts.factoryListed)
    }

    @Test fun advisoryAndFactoryDocumentationCountOnceAndDoNotCancelEachOther() {
        val response = Json.parseToJsonElement("""{"devices":[{"id":"sample","defaultCredCves":[{"cve":"CVE-0000-0000"}],
            "flags":[{"issueType":"known_default_creds"}]}]}""").jsonObject
        val counts = iotReadings(listOf(printer),response,catalog).deviceCounts()
        assertEquals(1,counts.issues)
        assertEquals(1,counts.severe)
        assertEquals(1,counts.factoryListed)
        assertEquals(1,counts.advisories)
        val profile = homeProfiles(listOf(printer),response,catalog).single()
        assertTrue(profile.factoryListed)
        assertEquals(PasswordSignal.ADVISORY,profile.passwordSignal)
    }

    @Test fun savedProfilesWithoutFirmwareGetOneReviewAndKeepTheOwnerNote() {
        val old = HomeLedger("fixture","ap").inventory(homeProfiles(listOf(printer),results),20)
        assertTrue(old.catalogDue(21,false))
        val new = old.withGuides(catalog,22)
        assertEquals(1,new.pending)
        assertEquals(FACTORY_REVIEW,new.history.first().detail)
        val changed = new.reviewed().notePassword(new.devices.single(),PasswordChoice.CHANGED,23)!!
        val fresh = changed.withGuides(catalog,24).inventory(homeProfiles(listOf(printer),results,catalog),25)
        assertEquals(0,fresh.pending)
        assertEquals(SetupGuide.BROTHER_HL,fresh.devices.single().guide)
        assertEquals(PasswordChoice.CHANGED,fresh.devices.single().passwordNote?.choice)
        val stored = Json.encodeToString(fresh)
        assertFalse("https" in stored)
        assertEquals(fresh,Json.decodeFromString<HomeLedger>(stored))
        assertNull(old.withGuides(catalog,HomeLedger.RETAIN+21).devices.single().guide)
    }

    @Test fun rejectPartialMalformedOrAmbiguousRemoteData() {
        val groups = data.getValue("models").jsonObject
        fun parse(modified: JsonObject) = SetupCatalog.parse(JsonObject(data + ("models" to modified)))
        assertNull(parse(JsonObject(groups - "TAPO_CAMERA")))
        assertNull(parse(JsonObject(groups + ("BROTHER_HL_UK" to groups.getValue("BROTHER_HL")))))
        assertNull(parse(JsonObject(groups + ("BROTHER_HL" to JsonArray(listOf(JsonPrimitive("https://example.invalid")))))))
        assertNull(SetupCatalog.parse(JsonObject(data + ("url" to JsonPrimitive("https://example.invalid")))))
        assertNull(SetupCatalog.parse(JsonObject(data + ("revision" to JsonPrimitive(-1)))))
        assertNull(SetupCatalog.parse(null))
    }
}
