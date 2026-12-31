package app.vigil.security.voice

import app.vigil.security.ai.MessageReview
import app.vigil.security.ai.WarningDialogue
import app.vigil.security.ai.MessageReview.Ask
import app.vigil.security.ai.MessageReview.Focus
import app.vigil.security.core.*
import app.vigil.security.email.memory.MailItem
import java.time.*
import org.junit.Assert.*
import org.junit.Test

class ConversationReviewTest {
    private val now = 300_000_000L
    private val f = Focus(null,now-10000,now+10000,now)
    private fun text(id:Long) = SecurityEvent(id,now-id,EventKind.SMS,Severity.HIGH,
        "private","private","private",tags=listOf("delivery","url:parcel.fake-site.test"))
    @Test fun reasonSurvivesFollowUpWithoutPrivateContent() {
        val item = text(88).copy(tags=listOf("reason:reroute"))
        val a = MessageReview.review(Ask.TEXT,f,listOf(item),now)
        val why = WarningDialogue.follow("why",a)!!
        assertTrue(why.text.contains("payment"))
        assertFalse(why.text.contains("private"))
        assertEquals(item.id,why.messageFocus?.id)
        assertNull(WarningDialogue.follow("did I click it",why))
        assertEquals(Ask.OPENED,MessageReview.intent("did I click it",why.messageFocus))
        val cleared=MessageReview.review(Ask.TEXT,f,listOf(item.copy(tags=item.tags+"ai-cleared")),now)
        assertNull(cleared.warning)
    }
    @Test fun yesterdayBankFollowUp() {
        assertEquals(Ask.BANK,MessageReview.intent("Okay, any bank emails yesterday?",null))
        assertEquals(Ask.BANK,MessageReview.intent("that one",f.copy(bankMail=true)))
        assertFalse(MessageReview.bankSummary(emptyList(),true).contains("today"))
    }
    @Test fun wholeExchange() {
        assertEquals(Ask.BANK,MessageReview.intent("Hey Vigil, did I get anything from the bank today?", null))
        assertEquals(Ask.TEXT,MessageReview.intent("Okay and um... what about that text yesterday?",null))
        val events = listOf(text(899))
        val a = MessageReview.review(Ask.TEXT,f,events,now)
        assertTrue(a.text.contains("delivery"))
        assertFalse(a.spoken!!.contains("private"))
        assertEquals(Ask.SAME,MessageReview.intent("that one",a.messageFocus))
        assertEquals(Ask.OPENED,MessageReview.intent("Did I click it?",a.messageFocus))
        assertTrue(MessageReview.review(Ask.OPENED,a.messageFocus,events,now).text.contains("no record"))
    }
    @Test fun blockedOrScannedDoesNotMeanOpened() {
        val e = text(199)
        val events = listOf(e,e.copy(kind=EventKind.LINK,id=198,title="DNS lookup blocked: parcel.fake-site.test"),
            e.copy(kind=EventKind.LINK,id=197,title="Secure browser: parcel.fake-site.test"))
        fun check() = MessageReview.review(Ask.OPENED,f.copy(id=e.id),events,now).text
        MessageReview.pageVisible("https://other.fake-site.test",events,now)
        assertTrue(check().contains("no record"))
        MessageReview.pageVisible("https://parcel.fake-site.test/another",events,now)
        assertTrue(check().contains("same site"))
        assertTrue(check().contains("can't tell"))
    }
    @Test fun disambiguateAndRespectDeletion() {
        val events = listOf(text(302),text(301))
        val a = MessageReview.review(Ask.TEXT,f,events,now)
        assertNull(a.messageFocus!!.id)
        assertEquals(Ask.LATEST,MessageReview.intent("yes",a.messageFocus))
        val b = MessageReview.review(Ask.LATEST,a.messageFocus,events,now)
        assertEquals(301L,b.messageFocus!!.id)
        assertNull(MessageReview.review(Ask.SAME,b.messageFocus,events.take(1),now).messageFocus)
        assertNull(MessageReview.review(Ask.SAME,b.messageFocus,events,now+300001).messageFocus)
    }
    @Test fun bankNameIsNotAuthentication() {
        val m = MailItem("1","me","Chase","abc@example.test","","Statement","private",now)
        val summary = MessageReview.bankSummary(listOf(m,m))
        assertTrue(summary.contains("statement"))
        assertTrue(summary.contains("can't confirm"))
        assertFalse(summary.contains("private") || summary.contains("Chase"))
        assertTrue(MessageReview.bankSummary(listOf(m.copy(risk=2))).contains("scam warning"))
        assertTrue(MessageReview.bankSummary(listOf(m.copy(sent=true))).contains("no bank"))
    }
    @Test fun localDayMayBeShort() {
        val (start,end) = MessageReview.range(Instant.parse("2026-03-09T14:00:00Z").toEpochMilli(),true,ZoneId.of("America/New_York"))
        assertEquals(23*3600000L,end-start)
    }
    @Test fun waitForThoughtThenProceed() {
        val t = TurnAssembler()
        t.start(0)
        t.segment("Okay and um",100)
        assertEquals(TurnAssembler.Verdict.Keep,t.tick(5000))
        t.segment("what about that text yesterday",5200)
        assertTrue(t.tick(6600) is TurnAssembler.Verdict.Turn)
    }
    @Test fun pendingFinalMustReplacePartial() {
        val t = TurnAssembler()
        t.start(0)
        t.partial("did I pay",100)
        t.speechEnded(200)
        assertTrue(t.hasSpeech(1500))
        assertEquals(TurnAssembler.Verdict.Keep,t.tick(1500))
        t.segment("did I pay yesterday",1750)
        assertEquals(TurnAssembler.Verdict.Turn("did I pay yesterday"),t.tick(1751))
    }
    @Test fun adaptivePauseAndManualOverride() {
        fun at(p:Long) = TurnAssembler(p).run { start(0);segment("did I click it",100);tick(1000) }
        assertTrue(at(TurnAssembler.DEFAULT_PAUSE_MS) is TurnAssembler.Verdict.Turn)
        assertEquals(TurnAssembler.Verdict.Keep,at(1300))
        assertEquals(TurnAssembler.Verdict.Keep,at(3000))
        val t = TurnAssembler()
        t.start(0);t.segment("check a text",1);t.segment("let me think",100)
        assertEquals(TurnAssembler.Verdict.Keep,t.tick(8000))
    }
    @Test fun earlyInterruptWithoutEcho() {
        assertTrue(TalkOver.stops("did I click it","I flagged a risky link",500,false))
        assertFalse(TalkOver.stops("did I click it","Did I click it",500,false))
        assertFalse(TalkOver.stops("background speech noise","I flagged a risky link",500,false))
    }
}
