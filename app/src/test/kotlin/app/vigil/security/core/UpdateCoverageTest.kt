package app.vigil.security.core

import java.util.concurrent.CancellationException
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import org.junit.Assert.*
import org.junit.Test

class UpdateCoverageTest {
    private val call = SecurityEvent(6,9,EventKind.CALL,Severity.HIGH,
        "Suspicious incoming call","explanation","+12025550123")

    @Test fun reviewCannotMuteConcurrentOrLaterLiveChecks() {
        val scope = app.vigil.security.threatintel.HistoricalCheck
        assertFalse(scope.active)
        assertThrows(IllegalStateException::class.java) {
            scope.read {
                scope.read { assertTrue(scope.active) }
                assertTrue(scope.active)
                val live = java.util.concurrent.FutureTask<Boolean> { scope.active }
                Thread(live).start()
                assertFalse(live.get())
                error("detector failed")
            }
        }
        assertFalse(scope.active)
    }

    @Test fun callerRecheckOnlyUsesSavedNumber() {
        val result = UpdateReview.reassess(call,null) { kind,input ->
            assertEquals(EventKind.CALL,kind)
            assertEquals(call.source,input)
            Severity.MEDIUM
        }
        assertEquals(UpdateReview.Change.WEAKER,result.change)
        assertEquals(UpdateReview.Basis.PHONE,result.basis)
        assertFalse(Json.encodeToString(result).contains(call.source))
        for (bad in listOf("", "Private", "12", "sender@example.org", "123 ext 4"))
            assertEquals(UpdateReview.Change.MISSING,UpdateReview.reassess(call.copy(source=bad),null) { _,_-> throw AssertionError() }.change)
        assertEquals(UpdateReview.Change.UNSUPPORTED,UpdateReview.reassess(call.copy(title="Live audio"),null) { _,_-> throw AssertionError() }.change)
    }

    @Test fun useTheFullLinkFirstAndLabelOnlyHostWhenNoProof() {
        val link=call.copy(kind=EventKind.LINK,source="example.org")
        val url="https://example.org/path"
        val whole=UpdateReview.reassess(link,url) { _,input-> assertEquals(url,input); Severity.LOW }
        assertEquals(UpdateReview.Basis.CONTENT,whole.basis)
        val domain=UpdateReview.reassess(link,null) { _,input-> assertEquals(link.source,input); Severity.INFO }
        assertEquals(UpdateReview.Basis.HOST,domain.basis)
        for (bad in listOf("","broken domain","some.package/other","localhost","https://example.org"))
            assertEquals(UpdateReview.Change.MISSING,UpdateReview.reassess(link.copy(source=bad),null) { _,_-> throw AssertionError() }.change)
    }

    @Test fun mailOnlyUsesSavedContentAndFailureIsIsolated() {
        val mail=call.copy(kind=EventKind.EMAIL)
        val row=UpdateReview.reassess(mail,"body") { kind,input ->
            assertEquals(EventKind.EMAIL,kind)
            assertEquals("body",input)
            Severity.HIGH
        }
        assertEquals(UpdateReview.Basis.MAIL,row.basis)
        assertEquals(UpdateReview.Change.SAME,row.change)
        assertEquals(UpdateReview.Change.ERROR,UpdateReview.reassess(call,null) { _,_->error("failed") }.change)
        assertThrows(CancellationException::class.java) {
            UpdateReview.reassess(call,null) { _,_->throw CancellationException() }
        }
    }
}
