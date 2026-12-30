package app.vigil.security.core

import app.vigil.security.ml.*
import app.vigil.security.ai.ListeningReply
import app.vigil.security.voice.TurnAssembler
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import org.junit.Assert.*
import org.junit.BeforeClass
import org.junit.Test

class UpdateReviewTest {
    companion object { @BeforeClass @JvmStatic fun load() = FalseAlarmTest.loadModels() }
    private val event = SecurityEvent(5L,7L,EventKind.SMS,Severity.HIGH,"SMS flagged: warning","private text")
    private fun scan(text:String,link:Boolean) = if (link) UrlAnalyzer.analyze(null,text).severity else ScamAnalyzer.analyze(null,text).severity

    @Test fun compareUsingShippedDetectors() {
        val lower=UpdateReview.replay(event,FalseAlarmTest.NORMAL.first(),::scan)
        assertEquals(UpdateReview.Change.WEAKER,lower.change)
        for (kind in listOf(EventKind.EMAIL,EventKind.MESSAGE,EventKind.SMS)) {
            val higher=UpdateReview.replay(event.copy(kind=kind,severity=Severity.INFO),FalseAlarmTest.SCAMS.first(),::scan)
            assertEquals(UpdateReview.Change.STRONGER,higher.change)
        }
        assertEquals(UpdateReview.Change.STRONGER,UpdateReview.replay(event.copy(kind=EventKind.LINK,severity=Severity.INFO),
            "http://paypa1-login.com/signin",::scan).change)
    }
    @Test fun neverRecheckGeneratedSummaries() {
        for (e in listOf(event.copy(title="SMS screened: looks normal"),event.copy(kind=EventKind.EMAIL),
            event.copy(kind=EventKind.LINK),event.copy(severity=Severity.INFO))) {
            assertEquals(UpdateReview.Change.MISSING,UpdateReview.replay(e,null) { _,_-> throw AssertionError() }.change)
        }
        assertEquals(UpdateReview.Change.UNSUPPORTED,UpdateReview.replay(event.copy(kind=EventKind.CALL),"test",::scan).change)
        assertEquals(UpdateReview.Change.ERROR,UpdateReview.replay(event,null) { _,_-> error("failed") }.change)
    }
    @Test fun reportDoesNotCopyContentOrResurrectDeletedEntries() {
        val row=UpdateReview.replay(event,null) { t,_ -> assertEquals(event.detail,t); Severity.HIGH }
        val result=UpdateReview.Report(163,1L,mapOf(event.id to row))
        val encoded=Json.encodeToString(result)
        assertFalse(encoded.contains(event.detail))
        assertEquals(result,Json.decodeFromString<UpdateReview.Report>(encoded))
        assertTrue(result.visible(emptyList()).isEmpty())
        assertTrue(result.visible(listOf(event.copy(ts=9))).isEmpty())
        assertEquals(UpdateReview.Change.SAME,result.visible(listOf(event))[5L]?.change)
    }
    @Test fun acknowledgeFeedbackWithoutActingOnQuotes() {
        assertNotNull(ListeningReply.repair("You're not listening."))
        assertNotNull(ListeningReply.repair("That was rude!"))
        assertNull(ListeningReply.repair("My message said that was rude"))
        assertTrue(ListeningReply.review("What changed after the update?"))
        assertFalse(ListeningReply.review("Forward my old alerts"))
    }
    @Test fun giveSpeakerTimeToFinish() {
        assertTrue(app.vigil.security.voice.TalkOver.stops("let me finish","I can help with that.",200))
        assertFalse(app.vigil.security.voice.TalkOver.stops("let me finish","You said let me finish",200))
        val a=TurnAssembler(interrupted=true)
        a.start(0)
        a.segment("check my",10)
        a.segment("Please let me finish",200)
        assertTrue(a.waiting(8500))
        assertTrue(a.requestedQuiet)
        assertEquals(TurnAssembler.Verdict.Keep,a.tick(8500))
        a.segment("email",9000)
        assertEquals("check my email",a.done())
        a.start(12000)
        assertFalse(a.requestedQuiet)
    }
}
