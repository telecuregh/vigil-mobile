package app.vigil.security.ml

import app.vigil.security.email.*
import org.junit.Assert.*
import org.junit.BeforeClass
import org.junit.Test

class MessageIntentModelTest {
    companion object {
        @BeforeClass @JvmStatic fun load() = FreshMessagesTest.load()
    }
    // The first sentence of the notice and a request from the same public email.
    // https://get.gov/posts/2023-transition-email/
    private val notice = "We’re emailing to notify you about changes coming to the .gov registrar that will affect your account."
    private val request = "In preparation, we ask that you set up that account now."

    @Test fun orderedTextMatchesExportAndDoesNotReuseSmsScoresForEmail() {
        val statement = requireNotNull(MessageIntentModel.read(null,notice,false))
        assertEquals(0.00008989f,statement.request,0.00001f)
        assertEquals(IntentCue.STATEMENT,statement.cue)
        assertNull(statement.sms)
        val action = requireNotNull(MessageIntentModel.read(null,request,true))
        assertEquals(.99046868f,action.request,.00005f)
        assertNotNull(action.sms)
        assertEquals(IntentCue.REQUEST,action.cue)
    }

    @Test fun requestAfterNoticeIsReadButOldQuotedHistoryIsNotANewRequest() {
        val both = notice + "\n" + request
        val mail = EmailScanner.scanRaw(null,"","",both)
        assertEquals(IntentCue.REQUEST,mail.intent)
        assertTrue(MailIntent.explain(mail).action.contains("may be expected"))
        val sms = ScamAnalyzer.analyze(null,both)
        assertEquals(IntentCue.REQUEST,sms.intent)
        assertEquals(IntentCue.UNCLEAR,ScamAnalyzer.analyze(null,both,forDocument=true).intent)
        val trimmed = requireNotNull(MessageIntentModel.read(null,notice + "\n> " + request,false))
        assertFalse(trimmed.complete)
        assertEquals(IntentCue.UNCLEAR, trimmed.cue)
    }

    @Test fun partialOrShortTextCannotBecomeReassurance() {
        assertNull(MessageIntentModel.read(null,"loc.gov",false))
        val long = requireNotNull(MessageIntentModel.read(null,(notice + "\n").repeat(80),false))
        assertFalse(long.complete)
        assertNotEquals(IntentCue.STATEMENT,long.cue)
        assertEquals(IntentCue.STATEMENT,EmailScanner.scanRaw(null,"","",notice).intent)
    }
}
