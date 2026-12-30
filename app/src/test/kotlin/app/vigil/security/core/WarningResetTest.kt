package app.vigil.security.core

import org.junit.Assert.*
import org.junit.Test
import kotlinx.serialization.json.Json

class WarningResetTest {
    private val old=SecurityEvent(1,10,EventKind.SMS,Severity.HIGH,"Original","New message")
    private fun report(e:SecurityEvent=old,rating:Severity?=null,skip:UpdateReview.Change?=null) =
        UpdateReview.Report(167,30,mapOf(e.id to UpdateReview.Row(e.ts,e.severity,rating,skip)),20)

    @Test fun resetPreservesHistory() {
        val history=listOf(old)
        val saved=report(rating=Severity.LOW)
        assertTrue(UpdateReview.current(history,saved).isEmpty())
        assertFalse(saved.unverified(old))
        assertEquals(Severity.HIGH,history.single().severity)
        assertEquals(1,saved.visible(history).size)
    }
    @Test fun freshWarningsSurviveEvenIfSeenByWorker() {
        for (ts in listOf(20L,21L)) {
            val fresh=old.copy(ts=ts)
            assertEquals(fresh,report(fresh,Severity.INFO).active(fresh))
            assertFalse(report(fresh).unverified(fresh))
        }
    }
    @Test fun unavailableIsSeparate() {
        for (reason in listOf(UpdateReview.Change.MISSING,UpdateReview.Change.UNSUPPORTED,UpdateReview.Change.ERROR)) {
            val saved=report(skip=reason)
            assertTrue(saved.unverified(old))
            assertNull(saved.active(old))
        }
    }
    @Test fun reassessmentIncludesNewAndRemainingRisks() {
        val low=old.copy(severity=Severity.LOW)
        assertEquals(Severity.CRITICAL,report(low,Severity.CRITICAL).active(low)?.severity)
        assertEquals(Severity.MEDIUM,report(rating=Severity.MEDIUM).active(old)?.severity)
        assertEquals(old,report(rating=Severity.HIGH).active(old))
    }
    @Test fun missingOrStaleResultCannotHideAWarning() {
        for (e in listOf(old.copy(id=2),old.copy(ts=11),old.copy(severity=Severity.CRITICAL))) {
            assertEquals(e,report().active(e))
            assertFalse(report().unverified(e))
        }
        assertEquals(listOf(old),UpdateReview.current(listOf(old),null))
    }
    @Test fun emergencyAndSystemRecordsUnaffected() {
        for (kind in listOf(EventKind.SOS,EventKind.FAMILY,EventKind.UPDATE,EventKind.SYSTEM,EventKind.VAULT)) {
            val e=old.copy(kind=kind)
            assertEquals(e,report(e).active(e))
            assertFalse(report(e).unverified(e))
        }
    }
    @Test fun legacyReportDoesNotTriggerReset() {
        val saved=Json.decodeFromString<UpdateReview.Report>("""{"version":166,"finished":12,"rows":{"1":{"ts":10,"old":"HIGH"}}}""")
        assertEquals(old,saved.active(old))
    }
}
