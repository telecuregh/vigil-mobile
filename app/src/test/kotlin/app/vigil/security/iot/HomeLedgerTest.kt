package app.vigil.security.iot

import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonObject
import org.junit.Assert.*
import org.junit.Test

class HomeLedgerTest {
    private val blank = HomeLedger("session", "ap")
    private val printer = "Printer" to "_ipp._tcp"
    private val tv = "TV" to "_airplay._tcp"
    private val device = HomeDevice("Appliance", "Vendor", "Model 5", "1.9", 1)
    private val later = 601_000L

    @Test fun noNetworkEnrollmentFromPlaceholders() {
        for (bssid in listOf(null, "", "wrong", "00:00:00:00:00:00", "02:00:00:00:00:00", "ff:ff:ff:ff:ff:ff")) {
            assertNull(wifiKey("Home", bssid))
        }
        for (name in listOf(null, "", "\"\"", "<unknown ssid>", "\"<unknown ssid>\""))
            assertNull(wifiKey(name, "0a:12:34:56:78:90"))
    }

    @Test fun sameNameAtAnotherAccessPointIsNotThisHome() {
        val first = wifiKey("\"Home\"", "0A:12:34:56:78:90")!!
        assertEquals(first, wifiKey("Home", "0a:12:34:56:78:90"))
        assertNotEquals(first, wifiKey("Home", "0a:12:34:56:78:91"))
        assertNotEquals(first, wifiKey("HOME", "0a:12:34:56:78:90"))
        assertFalse(first.contains("Home"))
    }

    @Test fun ignoreQuietFirstRunAndInitializeWithoutWarnings() {
        val quiet = blank.observe(emptySet(), 100)
        assertTrue(quiet.signals.isEmpty())
        assertEquals(100L,quiet.lastLook)
        assertFalse(quiet.lookDue(200,false))
        val initial = quiet.observe(setOf(printer, tv), 200)
        assertEquals(0, initial.pending)
        assertEquals(2, initial.signals.size)
        assertEquals(HomeChange.BASELINE, initial.history.single().kind)
        assertEquals(initial.signals, initial.observe(emptySet(), 300).signals)
    }

    @Test fun requireSeparatedSightingsAndNeverWarnTwiceAboutTheSameService() {
        val initial = blank.observe(setOf(printer), 1)
        val once = initial.observe(setOf(tv), 1000)
        val immediate = once.observe(setOf(tv), later - 1)
        assertEquals(0, immediate.pending)
        val twice = immediate.observe(setOf("tv" to tv.second), later)
        assertEquals(1, twice.pending)
        assertEquals(HomeChange.NEW_SERVICE, twice.history.first().kind)
        val read = twice.reviewed().observe(setOf(printer,tv), 2*later)
        assertEquals(0, read.pending)
        assertEquals(2, read.history.size)
    }

    @Test fun advertisementsAreBoundedAndUnknownTypesAreIgnored() {
        val many = (1..500).map { "device $it" to tv.second }.toSet()
        val initial = blank.observe(setOf("bad" to "_unknown", "" to tv.second, "a\u202eb\nc" to tv.second) + many, 1)
        assertEquals("a b c", initial.signals.first().name)
        assertTrue(initial.signals.size <= 96)
        assertEquals(64, homeText("A".repeat(1000)).length)
        assertTrue(initial.observe(many.drop(100).toSet(),100).signals.size <= 128)
    }

    @Test fun staleServiceMustBeConfirmedAgain() {
        val after = blank.observe(setOf(tv),1).observe(setOf(tv),HomeLedger.RETAIN+2)
        assertFalse(after.signals.single().confirmed)
        assertEquals(0,after.pending)
    }

    @Test fun conflictingModelsAndVersionsNeverCreateAutomaticFirmwareWarning() {
        val exact = FirmwareEntry("vendor", "MODEL 5", "1.10")
        assertEquals("1.10", device.newer(listOf(exact)))
        for (row in listOf(exact.copy(model="Model"), exact.copy(maker=""), exact.copy(maker="Other"),
            exact.copy(version="1.9.0"), exact.copy(version="1.8"), exact.copy(version="2.0-rc"),
            exact.copy(version="9".repeat(50)))) assertNull(device.newer(listOf(row)))
        assertNull(device.newer(listOf(exact, exact.copy(version="1.11"))))
        assertNull(device.copy(version="").newer(listOf(exact)))
        assertNull(device.copy(version="1.9beta").newer(listOf(exact)))
    }

    @Test fun catalogUpdatesNotifyOnlyOnceAndFreshVersionClearsOutdatedBadge() {
        val rows = listOf(FirmwareEntry(device.maker,device.model,"1.10"))
        val home = blank.inventory(listOf(device), 1).catalog(rows, 10)
        assertEquals(1, home.pending)
        val again = home.reviewed().catalog(rows,20).inventory(listOf(device),25)
        assertEquals(0,again.pending)
        assertEquals("1.10",again.devices.single().update)
        val installed = again.inventory(listOf(device.copy(version="1.10")),30)
        assertEquals("",installed.devices.single().update)
        assertEquals(HomeChange.VERSION,installed.history.first().kind)
        assertTrue(installed.catalog(rows,HomeLedger.RETAIN+31).devices.isEmpty())
    }

    @Test fun duplicateIdentitiesDoNotCreateVersionChanges() {
        val home = blank.inventory(listOf(device),10)
        val duplicate = home.inventory(listOf(device,device.copy(version="2.0")),100)
        assertEquals(home.copy(devices = listOf(home.devices.single().copy(ambiguous = true))), duplicate)
        assertEquals("1.9",home.inventory(listOf(device.copy(version="")),200).devices.single().version)
    }

    @Test fun noAddressNearbyDevicesBannersOrUntrustedServerTextInHistory() {
        val results = Json.parseToJsonElement("""{"devices":[
            {"id":"192.168.0.1","flags":[{"issueType":"known_exploited","description":"UNTRUSTED"}]},
            {"id":"ble:123","flags":[]},{"id":"192.168.0.2","flags":[]}
        ]}""").jsonObject
        val local = DiscoveredDevice("192.168.0.1",true, mutableListOf(Fingerprint("http_server","BANNER")),
            friendlyName="192.168.0.1",maker="Vendor",model="Model 5",firmware="1.9")
        val nearby = local.copy(id="ble:123",onNetwork=false,friendlyName="NEARBY")
        val unchecked = local.copy(id="192.168.0.3",model="MISSING")
        val profiles = homeProfiles(listOf(local,nearby,unchecked,local.copy(id="192.168.0.2",model=null)),results)
        assertEquals(1,profiles.size)
        val first = blank.inventory(profiles,1)
        val repeated = first.inventory(profiles,100)
        assertEquals(1,repeated.pending)
        val text = Json.encodeToString(repeated)
        for (value in listOf("UNTRUSTED","BANNER","192.168","NEARBY","ble:123","MISSING")) assertFalse(value,text.contains(value))
        assertEquals(repeated,Json.decodeFromString<HomeLedger>(text))
    }

    @Test fun boundedHistoryKeepsOutstandingReview() {
        var home = blank.inventory(listOf(device.copy(risks=listOf("Model warning"))),1)
        repeat(120) { home = home.inventory(listOf(device.copy(version="2.$it")),it+2L) }
        assertEquals(100,home.history.size)
        assertEquals(1,home.pending)
        assertEquals(0,home.reviewed().pending)
    }

    @Test fun enforceRefreshIntervalsAndAvoidUnnecessaryCatalogRequests() {
        assertFalse(blank.catalogDue(later,true))
        val base = blank.inventory(listOf(device),1).observe(setOf(tv),1)
        assertTrue(base.catalogDue(later,false))
        val synced = base.catalog(emptyList(),2)
        assertFalse(synced.catalogDue(86_400_001,false))
        assertTrue(synced.catalogDue(86_400_002,false))
        assertTrue(synced.catalogDue(200,true))
        assertFalse(synced.catalogDue(HomeLedger.RETAIN + 2,true))
        assertFalse(synced.lookDue(900_000,false))
        assertTrue(synced.lookDue(900_001,false))
        assertTrue(synced.lookDue(2,true))
    }

    @Test fun featureGuideStillFindsTheOldScannerAndOffersTheNewName() {
        for (query in listOf("IoT scanner","Home Guardian","smart fridge","smart home"))
            assertEquals("iot",app.vigil.security.ai.FeatureGuide.find(query)?.route)
    }
}
