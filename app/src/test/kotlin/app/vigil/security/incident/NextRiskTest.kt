package app.vigil.security.incident

import app.vigil.security.ai.CaseDialogue
import app.vigil.security.ai.CaseDialogue.Intent
import app.vigil.security.email.EmailScanner
import app.vigil.security.email.SenderCheck
import app.vigil.security.ml.FalseAlarmTest
import org.junit.Assert.*
import org.junit.BeforeClass
import org.junit.Test

class NextRiskTest {
    companion object { @BeforeClass @JvmStatic fun setup() = FalseAlarmTest.loadModels() }
    private val now=100*StoryPatterns.DAY
    private val url="url:claim.vendor-example.test"
    private fun signal(id:Long,at:Long,kind:String,tags:List<String>,level:Int=3) =
        SignalMapper.fromEvent(id,at,kind,level,"private name","private details","private sender",tags).first()
    private fun story(s:Signal) = Story("case"+s.eventId,firstTs=s.ts,lastTs=s.ts,changedAt=s.ts,title="private",signals=listOf(s))
    private val mail=story(signal(1,now-14*StoryPatterns.DAY,"EMAIL",listOf(url))).copy(state=StoryState.CLOSED,closeReason=CloseReason.EXPIRED)
    private val sms=story(signal(2,now,"SMS",listOf(url,"reason:code")))
    @Test fun twoWeeksLaterWithoutSharingPrivateFields() {
        val stories=listOf(mail,sms)
        val risk=NextRisk.assess(stories,now)!!
        assertTrue(risk.crossChannel)
        assertEquals(NextRisk.Path.CODE,risk.path)
        val answer=CaseDialogue.answer(Intent.FORECAST,null,stories,now)
        assertTrue(answer.text.contains("same site"))
        assertFalse(answer.text.contains("private sender") || answer.text.contains("vendor-example"))
        assertTrue(CaseDialogue.answer(Intent.REPEAT,answer.caseTurn,stories,now).text.contains("same site"))
        assertNull(answer.action)
    }
    @Test fun respectsCorrectionsAndTime() {
        for (old in listOf(mail.copy(muted=true),mail.copy(closeReason=CloseReason.THIS_WAS_ME),
            mail.copy(closeReason=CloseReason.CLEARED),mail.copy(clearedEventIds=listOf(1)),
            story(signal(3,now-31*StoryPatterns.DAY,"EMAIL",listOf(url))),
            story(signal(3,now,"EMAIL",listOf(url))),story(signal(3,now-1,"EMAIL",listOf(url),2)),
            story(signal(3,now-1,"EMAIL",listOf("url:different.vendor-example.test")))))
            assertFalse(NextRisk.assess(listOf(old,sms),now)!!.earlier)
        assertNull(NextRisk.assess(listOf(sms.copy(muted=true)),now))
        assertNull(NextRisk.assess(listOf(sms),now+StoryPatterns.DAY+1))
        assertNull(NextRisk.assess(listOf(sms),now-1))
    }
    @Test fun noForecastFromKeywordsOrSharedSites() {
        for (tags in listOf(listOf("payment","credential"),listOf("url:bit.ly"),listOf("reason:invented"),emptyList()))
            assertNull(NextRisk.assess(listOf(story(signal(4,now,"SMS",tags))),now))
        assertNull(NextRisk.assess(listOf(story(signal(7,now,"EMAIL",listOf(url),2))),now))
    }
    @Test fun followUpStaysOnSameWarning() {
        val q=CaseDialogue.intent("Hey Vigil, what should I watch for?",null)!!
        val a=CaseDialogue.answer(q,null,listOf(sms),now)
        val newer=story(signal(6,now+10,"EMAIL",listOf("reason:reroute")))
        val both=listOf(sms,newer)
        val next=CaseDialogue.answer(Intent.NEXT,a.caseTurn,both,now+11)
        assertTrue(next.text.contains("codes private"))
        assertEquals(Intent.EXPOSED,CaseDialogue.intent("yes",next.caseTurn))
        assertNull(CaseDialogue.intent("yes",a.caseTurn))
        assertNull(CaseDialogue.answer(Intent.WHY,a.caseTurn,listOf(newer),now+12).caseTurn)
        assertNull(CaseDialogue.answer(Intent.WHY,a.caseTurn,both,now+300001).caseTurn)
    }
    @Test fun strongRequestFromMailReachesAdvice() {
        val r=EmailScanner.scanRaw(null,"Update","Accounts <billing@vendor.example>",
            "Our bank details have changed. Please wire the outstanding balance to the new account.",senderCheck=SenderCheck.VERIFIED)
        assertTrue(r.eventTags.toString(),"reason:reroute" in r.eventTags)
        val s=story(signal(8,now,"EMAIL",r.eventTags))
        assertEquals(NextRisk.Path.TRANSFER,NextRisk.assess(listOf(s),now)?.path)
    }
    @Test fun recurringTacticIsLearnedThenForgotten() {
        val old=story(signal(11,now-9*StoryPatterns.DAY,"EMAIL",listOf(url,"reason:code")))
        val again=story(signal(12,now-4*StoryPatterns.DAY,"SMS",listOf(url,"reason:code")))
        val fresh=story(signal(13,now,"SMS",listOf(url)))
        fun forecast(other:Story)=NextRisk.assess(listOf(old,other,fresh),now)!!
        val learned=forecast(again)
        assertTrue(learned.learned)
        assertEquals(NextRisk.Path.CODE,learned.path)
        assertEquals(NextRisk.Path.SITE,forecast(again.copy(clearedEventIds=listOf(12))).path)
        assertFalse(forecast(old).learned)
        assertFalse(forecast(story(signal(14,now-4*StoryPatterns.DAY,"SMS",listOf(url,"reason:remote")))).learned)
        assertFalse(forecast(story(signal(15,now-4*StoryPatterns.DAY,"SMS",listOf(url,"url:other.example.test","reason:code")))).learned)
        assertFalse(forecast(story(signal(16,now-9*StoryPatterns.DAY+1000,"SMS",listOf(url,"reason:code")))).learned)
        val actual=story(signal(17,now,"SMS",listOf(url,"reason:walletprompt")))
        assertEquals(NextRisk.Path.DEBIT,NextRisk.assess(listOf(old,again,actual),now)?.path)
    }

    @Test fun reasonAllowlist() {
        for ((key,path) in mapOf("code" to NextRisk.Path.CODE,"remote" to NextRisk.Path.ACCESS,
            "safeacct" to NextRisk.Path.TRANSFER,"walletprompt" to NextRisk.Path.DEBIT,"qrlogin" to NextRisk.Path.QR)) {
            val tags=NextRisk.tags(listOf(key,"unknown"))
            assertEquals(listOf("reason:$key"),tags)
            assertEquals(path,NextRisk.path(tags))
        }
    }
}
