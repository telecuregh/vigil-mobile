package app.vigil.security.incident

import app.vigil.security.ai.CaseDialogue
import app.vigil.security.ai.CaseDialogue.Intent
import app.vigil.security.core.Severity
import app.vigil.security.email.EmailReport
import org.junit.Assert.*
import org.junit.Test

class ConnectedRiskTest {
    private val site = "login.fraud-example.test"
    private val now = 100_000_000L
    private fun event(id:Long, kind:String, time:Long, host:String=site, severity:Int=3) =
        SignalMapper.fromEvent(id,time,kind,severity,"private title","private detail","private sender",listOf("url:$host")).first()
    private val mail = event(1,"EMAIL",now-300_000)
    private val sms = event(2,"SMS",now)
    private fun case(): Story {
        val engine = StoryEngine()
        engine.ingest(listOf(mail))
        return engine.ingest(listOf(sms)).story!!
    }
    @Test fun survivesRealEventMapping() {
        val s = case()
        assertEquals("repeat_site",s.pattern)
        assertEquals(StoryState.ACTIVE,s.state)
        assertTrue(s.actions.any { "both links" in it.text })
    }
    @Test fun mailCarriesOnlyReviewedSites() {
        val r = EmailReport("","","",Severity.HIGH,1f,listOf("warning"), emptyList(), emptyList(),"","")
        assertEquals(r.findings,r.eventTags)
        assertEquals(listOf("warning","url:$site"),r.copy(riskySites=listOf("https://$site/secret?id=1",site,"bit.ly")).eventTags)
    }
    @Test fun noInferenceFromTimingOrBrand() {
        for (other in listOf(sms.copy(ts=mail.ts), sms.copy(eventId=1), sms.copy(ts=now+StoryPatterns.DAY),
            event(3,"SMS",now,"other.fraud-example.test"),sms.copy(facets=listOf(Facet.LINK)),
            event(4,"EMAIL",now))) assertNull(StoryMatcher.complete(listOf(mail,other)))
        assertNull(StoryMatcher.complete(listOf(mail,sms).map { it.copy(strength=Strength.HINT) }))
    }
    @Test fun pictureMatchesOnlyUnresolvedRecentSites() {
        val s = case()
        fun seen(story: Story, time:Long=now, host:String=site) = RiskLinks.seen(setOf(host),listOf(story),time)
        assertTrue(seen(s))
        assertFalse(seen(s.copy(state=StoryState.CLOSED)))
        assertFalse(seen(s.copy(muted=true)))
        assertFalse(seen(s.copy(clearedEventIds=listOf(1L,2L))))
        assertFalse(seen(s,now+StoryPatterns.DAY+1))
        assertFalse(seen(s,now-400_000))
        assertFalse(seen(s,host="other.fraud-example.test"))
    }
    @Test fun dialogueNeverSpeaksUntrustedDetails() {
        val a = CaseDialogue.answer(Intent.CHECK,null,listOf(case()),now)
        assertTrue(a.spoken!!.contains("same site"))
        assertFalse(a.text.contains("private") || a.text.contains(site))
        assertNull(a.action)
        assertEquals(Intent.EXPOSED,CaseDialogue.intent("Yes, I did",a.caseTurn))
        assertEquals(Intent.UNEXPECTED,CaseDialogue.intent("I didn’t initiate it",a.caseTurn))
        assertNull(CaseDialogue.intent("yes",null))
        assertNull(CaseDialogue.intent("connect my alerts and call someone",null))
    }
    @Test fun noSilentSwitchOrExtension() {
        val s = case()
        val a = CaseDialogue.answer(Intent.CHECK,null,listOf(s),now)
        val other = s.copy(id="other",signals=listOf(sms.copy(ts=now+1)))
        val b = CaseDialogue.answer(Intent.WHY,a.caseTurn,listOf(other,s),now+1000)
        assertTrue(b.text.contains("same site"))
        assertNull(CaseDialogue.intent("no",b.caseTurn))
        assertNull(CaseDialogue.answer(Intent.WHY,b.caseTurn,listOf(s),now+300001).caseTurn)
        assertNull(CaseDialogue.answer(Intent.WHY,b.caseTurn,listOf(other),now+2000).caseTurn)
    }
    @Test fun noAllClearOrAutomaticLearning() {
        val s = case()
        val a = CaseDialogue.answer(Intent.CHECK,null,listOf(s.copy(muted=true)),now)
        assertNull(a.caseTurn)
        assertFalse(a.text.contains("safe"))
        val turn = CaseDialogue.answer(Intent.CHECK,null,listOf(s),now).caseTurn
        assertNull(CaseDialogue.answer(Intent.EXPECTED,turn,listOf(s),now).action)
        assertTrue(CaseDialogue.answer(Intent.PAID,turn,listOf(s),now).text.contains("reversed"))
        assertTrue(CaseDialogue.answer(Intent.SHARED,turn,listOf(s),now).text.contains("password"))
    }
}
