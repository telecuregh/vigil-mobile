package app.vigil.security.core

import app.vigil.security.family.FamilyMember
import app.vigil.security.family.receivesSos
import app.vigil.security.files.DownloadWatcher
import app.vigil.security.files.FileScanner
import app.vigil.security.parental.extensionExpiry
import org.junit.Assert.*
import org.junit.Test

class ReleaseReadinessTest {
    @Test fun automaticAlertsRequireAnAvailablePromptEvenAfterALateWakeUp() {
        assertFalse(SafetyPrompt.mustPause(500L, false))
        assertTrue(SafetyPrompt.mustPause(2_000L, false))
        assertTrue(SafetyPrompt.mustPause(30_000L, false))
        assertFalse(SafetyPrompt.mustPause(36_000L, true))
        assertTrue(SafetyPrompt.mustPause(36_000L, false))
        assertTrue(SafetyPrompt.mustPause(90_000L, true))
    }

    @Test fun scoreCreditsOnlyWorkingProtectionsOnThisPlan() {
        val paid = SecurityScore.Factor("Paid", false, 20, false)
        val off = SecurityScore.Factor("SMS", false, 12)
        val on = SecurityScore.Factor("Calls", true, 12)
        assertEquals(0, SecurityScore.readiness(listOf(paid, off), 0))
        assertEquals(50, SecurityScore.readiness(listOf(on, off, paid), 0))
        assertEquals(100, SecurityScore.readiness(listOf(paid, on), 0))
        assertEquals(85, SecurityScore.readiness(listOf(paid, on), Int.MAX_VALUE))
    }

    @Test fun screenOriginIsNeverEligibleForBackgroundLookup() {
        val e = SecurityEvent(1, 1, EventKind.LINK, Severity.HIGH, "Link", "", tags = listOf(EventLog.TAG_READ_ON_SCREEN))
        assertFalse(WarningResearch.candidate(e))
        assertFalse(WarningResearch.allowed(e))
    }

    @Test fun mapContactsMustBeChosenIndependently() {
        val m = FamilyMember(id="dev-91", name="Test", phone="+12025550101", sharingConsent=true)
        assertFalse(m.receivesSos())
        assertFalse(m.copy(phone="+12025550103").receivesSos())
        assertTrue(m.copy(id="manual").receivesSos())
        assertFalse(m.copy(id="manual", sharingConsent=false).receivesSos())
        assertFalse(m.copy(id="manual", isSelf=true).receivesSos())
    }

    @Test fun equalZoneNamesDoNotImplyTheSameHouseholdOrCoordinates() {
        val published = app.vigil.security.family.FamilySync.SharedZone(12L, "Home", 1.0, 2.0, 100)
        val local = app.vigil.security.family.Geofence(name="Home", latitude=1.0, longitude=2.0, radiusMeters=100f)
        assertTrue(published.matches(local))
        assertFalse(published.matches(local.copy(longitude=3.0)))
        assertFalse(published.matches(local.copy(radiusMeters=120f)))
    }

    @Test fun successiveScreenTimeGrantsStack() {
        val first = extensionExpiry(1_000, null)
        assertEquals(301_000L, first)
        assertEquals(601_000L, extensionExpiry(10_000, first))
        assertEquals(700_000L, extensionExpiry(400_000, first))
    }

    @Test fun scanCoverageReconcilesAndKeepsFirstWarning() {
        val ok = FileScanner.Verdict("x", 2, "txt", "abc", FileScanner.Level.CLEAN, emptyList())
        val caution = ok.copy(level = FileScanner.Level.SUSPICIOUS)
        val partial = ok.copy(findings = listOf(FileScanner.Finding("Unsupported", Severity.LOW, incomplete = true)))
        val scan = DownloadWatcher.FolderScan(501, 500, listOf(caution, partial) + List(497) { ok })
        assertEquals(498, scan.complete)
        assertEquals(1, scan.partial)
        assertEquals(1, scan.failed)
        assertEquals(1, scan.deferred)
        assertEquals(listOf(caution, partial), scan.review)
        assertFalse(DownloadWatcher.FolderScan(10, 10, emptyList()).summary.contains("No threats"))
        assertFalse(DownloadWatcher.FolderScan(0, 0, emptyList()).summary.contains("No threats"))
    }
}
