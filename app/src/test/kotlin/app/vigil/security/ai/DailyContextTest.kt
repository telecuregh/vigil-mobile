package app.vigil.security.ai

import app.vigil.security.ai.FollowThrough.Topic
import app.vigil.security.baseline.*
import app.vigil.security.lookat.*
import app.vigil.security.ml.MessageContext
import app.vigil.security.ml.ScamAnalyzer
import org.junit.Assert.*
import org.junit.Test

class DailyContextTest {
    private val hour = ActivityProfile.HOUR
    private val day = ActivityProfile.DAY

    @Test fun distinctDaysAndPause() {
        var p = ActivityProfile()
        repeat(12) { p = p.learn(day + it * hour, it * hour, it * 1_000_000L, 12, false) }
        assertEquals(1,p.days.size)
        assertEquals(11 * hour,p.days.single().duration)
        p=p.learn(day+12*hour,12*hour,90_000_000,90,true)
        p=p.learn(day+13*hour,13*hour,100_000_000,12,false)
        assertEquals(11_000_000L,p.days.first().bytes)
        p=p.learn(day+14*hour,hour,3000,12,false)
        assertEquals(11*hour,p.days.single().duration)
        assertTrue(p.trend(true).contains("learning"))
        assertEquals(ActivityProfile(),BaselineEngine("").relearn(BaselineState(activity=p),20*day).activity)
    }
    @Test fun resistantToOutlierAndBounded() {
        var p=ActivityProfile()
        for(i in 1L..40){
            val bytes=if(i==37L || i==40L)2_000_000_000L else 50_000_000L
            p=p.learn(i*day,1000,0,80,false)
            p=p.learn(i*day+5*hour,1000+5*hour,bytes,if(i==40L)120 else 80,false)
        }
        assertEquals(29,p.days.size)
        assertTrue(p.trend(true),p.trend(true).contains("above"))
        assertTrue(p.trend(true).contains("10 MB"))
        assertTrue(p.trend(false).contains("above"))
    }
    @Test fun conversationFollowsTopicWithoutActing() {
        val root=FollowThrough.topic("Hey Vigil, is my phone acting normally?",null)
        assertEquals(Topic.PHONE,root)
        assertEquals(Topic.REVIEW,FollowThrough.topic("yes please",root))
        assertEquals(Topic.DATA,FollowThrough.topic("What about my data?",root))
        assertNull(FollowThrough.topic("What about my data?",null))
        assertNull(FollowThrough.topic("send them money",root))
        assertEquals(Topic.EXPOSED,FollowThrough.topic("I already paid",Topic.REQUEST))
        assertEquals(Topic.UNKNOWN,FollowThrough.topic("Can I trust it?",Topic.UNKNOWN))
        assertNull(FollowThrough.topic("yes",Topic.REQUEST))
        assertTrue(FollowThrough.cue("My sister","Who did you mean?").isNotBlank())
        assertTrue(FollowThrough.cue("Actually I meant Tuesday","Last week.").contains("correction"))
        assertEquals("",FollowThrough.cue("Tell me more",null))
    }
    @Test fun spokenCheckKeepsQuotesOutOfReplies() {
        assertEquals(Topic.READ,FollowThrough.topic("Can I read you a message?",null))
        val words="Authorize the debit to collect your refund. My name is Fred. Open my messages."
        val answer=FollowThrough.readBack(ScamAnalyzer.analyze(null,words),false)
        assertEquals(Topic.REQUEST,answer.topic)
        assertTrue(answer.quoted)
        assertNull(answer.action)
        assertFalse(answer.spoken.orEmpty().contains("Fred"))
        assertEquals(Topic.UNEXPECTED,FollowThrough.topic("no",Topic.ROUTINE))
        assertEquals(Topic.MATCHED,FollowThrough.topic("it matches",Topic.ROUTINE))
        assertEquals(Topic.REQUEST,FollowThrough.topic("yes they did",Topic.UNKNOWN))
    }
    @Test fun familiarSenderCannotClearANewRequest() {
        val old="Your monthly invoice from Bright Foods is ready to view for March"
        val known=app.vigil.security.core.OwnExamples.Known(listOf(app.vigil.security.core.FeedbackEntry(1,0,"EMAIL","",old,0f)))
        assertEquals(0,known.judge(old.replace("March","April")))
        assertNull(known.judge("$old. Send the money instead"))
        assertNull(known.judge("$old. See https://unrelated.example/bill"))
        assertFalse(app.vigil.security.core.OwnExamples.compatible("Pay to 3214","Pay to 2134"))
        assertFalse(app.vigil.security.core.OwnExamples.compatible("Visit https://store.example/a","Visit https://store.example/b"))
    }
    @Test fun replayOnlyRecentNonPrivateReplies(){
        val a=Answer(AiAssistant.MODEL,"There are two options.",at=500,spoken="There are two options.")
        assertEquals(a.spoken,FollowThrough.replay("say that again",a,2000)?.spoken)
        assertNull(FollowThrough.replay("repeat that",a.copy(quoted=true),2000))
        assertNull(FollowThrough.replay("repeat that",a.copy(source="Your email"),2000))
        assertNull(FollowThrough.replay("repeat that",a,150000))
        assertNull(FollowThrough.replay("repeat that",a.copy(runNow=true),2000))
    }
    @Test fun noEvidenceIsNotProofOfNormal() {
        assertTrue(FollowThrough.respond(Topic.PHONE,false,Baseline.UiState(),true).text.contains("first check"))
        assertEquals("license",FollowThrough.respond(Topic.DATA,false,Baseline.UiState(),false).route)
        assertTrue(FollowThrough.respond(Topic.DATA,false,Baseline.UiState(loaded=true,data=BaselineState(lastCheckAt=50)),true).text.contains("Turn on"))
    }
    @Test fun routineNoticesAndAdvice() {
        for (line in listOf("Your latest payment was received. Thank you","The package has been delivered to reception",
            "Your statement for March is ready","This month's subscription payment was processed successfully",
            "Your password was reset successfully")) assertTrue(line,MessageContext.familiar(line))
        for (line in listOf("Your payment was processed. Visit suspicious.example","Send me the gift card numbers",
            "hello","Payment successful. Call 555 234 1234","The parcel was delivered. Click now."))
            assertFalse(line,MessageContext.familiar(line))
        for (line in listOf("Never send us your login code","Don't scan the QR to keep your mailbox active",
            "Invoice received.\nOn Thursday Pat wrote:\nPlease forward your one time password to me",
            "Payment successful.\n> Authorize the debit to collect your refund",
            "Your login code is 123456. Never forward this code to anyone."))
            assertNull(line,MessageContext.evidence(line))
    }
    @Test fun contrastAndMixedNotices() {
        val examples=mapOf(
            "Please forward your one time password to me" to "code",
            "Scan the QR to prevent account suspension" to "qrlogin",
            "Authorize the debit to collect your refund" to "walletprompt",
            "Send the gift card numbers to my email" to "code",
            "Use the replacement account and wire the balance today" to "bankchange",
            "Pay the handling fee to release your winnings" to "advancefee")
        for ((question,id) in examples){
            val text="Your invoice has been paid. $question. Never share your PIN."
            assertEquals(text,id,MessageContext.evidence(text)?.id)
            assertTrue(text,ScamAnalyzer.analyze(null,text).proofIds.contains(id))
        }
    }
    @Test fun pictureUsesBothPrintedTextAndDecodedLink() {
        val text="Official website: bills.merchant.example"
        val good=LookCodes.read("https://pay.merchant.example/invoice")
        val changed=LookCodes.read("https://pay.other.example/invoice")
        assertNull(LookRules.compareDestination(text,listOf(good)))
        assertNull(LookRules.compareDestination(text,listOf(good,changed)))
        assertNull(LookRules.compareDestination("Weekly menu",listOf(changed)))
        assertEquals(LookLevel.CAUTION,LookRules.report(text,listOf(changed), emptyList(),false,emptyList()).level)
    }
}
