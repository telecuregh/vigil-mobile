package app.vigil.security.voice

import app.vigil.security.ai.MessageReview
import app.vigil.security.ai.MessageReview.Ask
import app.vigil.security.core.*
import org.junit.Assert.*
import org.junit.Test
import java.time.*

class FlowingTalkTest {
    private val now=Instant.parse("2026-02-28T14:00:00Z").toEpochMilli()
    @Test fun correctionKeepsDayThenChangesDayAndNarrowsTopic() {
        val zone=ZoneId.of("UTC")
        val bank=MessageReview.window(Ask.BANK,"anything from the bank today",null,now,zone)
        val correction="No, I meant the text"
        assertEquals(Ask.TEXT,MessageReview.intent(correction,bank))
        val sms=MessageReview.window(Ask.TEXT,correction,bank,now,zone)
        assertFalse(sms.bankMail)
        assertEquals(bank.start,sms.start)
        assertEquals(Ask.TEXT,MessageReview.intent("What about yesterday?",sms))
        val yesterday=MessageReview.window(Ask.TEXT,"what about yesterday",sms,now,zone)
        assertEquals(yesterday.end,sms.start)
        val entries=(1L..3L).map { SecurityEvent(it,yesterday.end-it,EventKind.SMS,Severity.INFO,
            "screened","",tags=if (it==1L) emptyList() else listOf("delivery")) }
        val which=MessageReview.review(Ask.TEXT,yesterday,entries,now).messageFocus!!
        assertEquals(Ask.DELIVERY,MessageReview.intent("No, the delivery one",which))
        val delivery=MessageReview.review(Ask.DELIVERY,which,entries,now).messageFocus!!
        assertEquals(Ask.LATEST,MessageReview.intent("yes",delivery))
        val latest=MessageReview.review(Ask.LATEST,delivery,entries,now).messageFocus!!
        assertEquals(2L,latest.id)
        assertEquals(Ask.OPENED,MessageReview.intent("did I click it",latest))
        assertNull(MessageReview.intent("No, I meant the text",null))
    }
    @Test fun keepExamplesTogetherButRespectNewTopics() {
        assertTrue(SpokenContext.follows("Okay um give me an example","A complete answer."))
        assertFalse(SpokenContext.follows("New question about it","A complete answer."))
    }
    @Test fun generalDiscussionDoesNotNeedPersonalAccess() {
        assertEquals(LockedGate.Reply.ASK,LockedGate.classify("How do password managers work?"))
        assertEquals(LockedGate.Reply.ASK,LockedGate.classify("How can I spot email scams?"))
        assertEquals(LockedGate.Reply.REFUSE,LockedGate.classify("Explain my email security"))
        assertEquals(LockedGate.Reply.REFUSE,LockedGate.classify("Explain email security",true))
    }
}
