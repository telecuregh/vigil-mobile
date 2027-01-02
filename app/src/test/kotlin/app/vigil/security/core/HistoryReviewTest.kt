package app.vigil.security.core

import app.vigil.security.proof.*
import org.junit.Assert.*
import org.junit.Test

class HistoryReviewTest {
    private val e = SecurityEvent(1, 1, EventKind.SMS, Severity.MEDIUM,
        "SMS flagged: prior wording", "private", warningBasis = WarningBasis.MESSAGE)
    private val file = CaseFile(text = "See you at lunch.", sure = Sure.POSSIBLE, basis = WarningBasis.MESSAGE)
    private val row = UpdateReview.Row(e.ts, e.severity, Severity.INFO)

    @Test fun retainedEvidenceCanPredateTodaysFeedButNewAlertsAndSystemItemsStayUntouched() {
        val cutoff = 7 * NewMessages.DAY
        val quiet = e.copy(id = 2, severity = Severity.INFO)
        val history = listOf(e, quiet, e.copy(id = 3, ts = cutoff), e.copy(id = 4, kind = EventKind.SOS))
        assertEquals(listOf(e, quiet), UpdateReview.history(history, cutoff))
    }

    @Test fun onlyCompleteWeakContentWarningsCanBeRetired() {
        val result = UpdateReview.reconcile(e, row, file, true)
        assertEquals(UpdateReview.Change.WEAKER, result.change)
        val report = UpdateReview.Report(219, 5, mapOf(e.id to result), 4)
        assertNull(report.active(e))
        assertEquals(Severity.INFO, report.changed(e)?.severity)
        assertEquals(Severity.MEDIUM, e.severity)
        assertEquals(e.severity, UpdateReview.reconcile(e, row, file, false).current)
        for (partial in listOf(null, file.copy(note = "preview"), file.copy(sure = Sure.STRONG),
                file.copy(text = "x".repeat(20000)), file.copy(basis = WarningBasis.REQUEST),
                file.copy(links = listOf(Row("Link", "example.com"))),
                file.copy(clues = listOf(Clue(Place.SENDER, "risk"))),
                file.copy(smsContext = listOf(Row("Recent conversation", "related"))))) {
            assertEquals(e.severity, UpdateReview.reconcile(e, row, partial, true).current)
        }
        for (other in listOf(e.copy(kind = EventKind.EMAIL), e.copy(kind = EventKind.MESSAGE),
                e.copy(tags = listOf("reason:code")), e.copy(warningBasis = WarningBasis.AUTH),
                e.copy(warningBasis = WarningBasis.POLICY), e.copy(warningBasis = WarningBasis.REQUEST))) {
            assertEquals(e.severity, UpdateReview.reconcile(other, row, file, true).current)
        }
    }

    @Test fun newlyFlaggedRecordsUseUpdatedSeverityAndLeaveOriginalHistoryIntact() {
        val quiet = e.copy(severity = Severity.INFO, title = "SMS screened: looks normal")
        val high = row.copy(old = Severity.INFO, current = Severity.HIGH, basis = UpdateReview.Basis.INBOX)
        val report = UpdateReview.Report(219, 5, mapOf(quiet.id to high), 4)
        val changed = requireNotNull(report.changed(quiet))
        assertEquals(Severity.HIGH, changed.severity)
        assertEquals(changed, report.active(quiet))
        assertFalse(changed.title.contains("normal"))
        assertFalse(changed.detail.contains(quiet.detail))
        assertEquals(Severity.INFO, quiet.severity)
        assertNull(report.changed(quiet.copy(ts = 2)))
        assertNull(report.changed(quiet.copy(severity = Severity.HIGH)))
    }
}
