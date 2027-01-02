package app.vigil.security.ui.screens

import org.junit.Assert.assertEquals
import org.junit.Test

class ScanCoverageTest {
    @Test fun incompleteChecksAreNeverClear() {
        assertEquals("Not checked", scanResultText(0, false, true))
        assertEquals("Limited check", scanResultText(0, true, true))
        assertEquals("None found", scanResultText(0, true))
        assertEquals("2 found", scanResultText(2, true, true))
    }

    @Test fun trackerFindingsSurviveStoppedOrIncompleteChecks() {
        assertEquals(TrackerSummary.ALERT, trackerSummary(true, true, false, false, true, false, false))
        assertEquals(TrackerSummary.REVIEW, trackerSummary(false, true, false, false, false, false, false))
        assertEquals(TrackerSummary.OFF, trackerSummary(false, false, false, true, false, true, true))
        assertEquals(TrackerSummary.CHECKING, trackerSummary(false, false, true, true, true, false, true))
        assertEquals(TrackerSummary.LIMITED, trackerSummary(false, false, true, false, false, true, true))
        assertEquals(TrackerSummary.LIMITED, trackerSummary(false, false, true, true, false, false, true))
        assertEquals(TrackerSummary.LIMITED, trackerSummary(false, false, true, true, false, true, false))
        assertEquals(TrackerSummary.WATCHING, trackerSummary(false, false, true, true, false, true, true))
    }
}
