package app.vigil.security.incident

import app.vigil.security.ai.CaseDialogue
import app.vigil.security.ai.CaseDialogue.Intent
import app.vigil.security.incident.SignalType.*
import org.junit.Assert.*
import org.junit.Test

class ReviewOrderTest {
    private val now=5*StoryPatterns.DAY
    private fun sign(id:Long,type:SignalType,level:Int=3) =
        Signal(id,now-id*StoryPatterns.MINUTE,type,if(level>=3) Strength.PROOF else Strength.HINT,
            subject="private sender",line="private instructions",severity=level)
    private fun story(s:Signal) = Story("case"+s.eventId,firstTs=s.ts,lastTs=s.ts,changedAt=s.ts,
        title="secret",signals=listOf(s))
    private val urgent=story(sign(12,RANSOMWARE_ACTIVITY))
    private val recent=story(sign(1,SUSPICIOUS_MESSAGE,2))
    private val middle=story(sign(5,SCAM_EMAIL).copy(facets=listOf("reason:code")))
    private val all=listOf(recent,urgent,middle)
    @Test fun recencyAndPriorityDiffer() {
        val a=CaseDialogue.answer(Intent.PRIORITY,null,all,now)
        assertEquals(urgent.id,a.caseTurn?.id)
        assertTrue(a.text.contains("Disconnect"))
        assertEquals(recent.id,CaseDialogue.answer(Intent.LATEST,null,all,now).caseTurn?.id)
        assertFalse(a.text.contains("private") || a.text.contains("secret"))
        assertNull(a.action)
        assertEquals(Intent.PRIORITY,CaseDialogue.intent("Hey Vigil, what should I deal with first?",null))
        assertNull(CaseDialogue.intent("next alert",null))
        assertNull(CaseDialogue.intent("prioritize my alerts and open email",null))
    }
    @Test fun queueNeverSilentlyReopensAnEarlierCase() {
        val a=CaseDialogue.answer(Intent.PRIORITY,null,all,now)
        val b=CaseDialogue.answer(Intent.ANOTHER,a.caseTurn,all.reversed(),now+100)
        assertEquals(middle.id,b.caseTurn?.id)
        assertTrue(b.text.contains("codes private"))
        val c=CaseDialogue.answer(Intent.ANOTHER,b.caseTurn,all,now+200)
        assertEquals(recent.id,c.caseTurn?.id)
        assertNull(CaseDialogue.answer(Intent.ANOTHER,c.caseTurn,all,now+500).caseTurn)
        assertNull(CaseDialogue.answer(Intent.ANOTHER,b.caseTurn,all,now+300001).caseTurn)
    }
    @Test fun mutedClearedFutureDuplicateAndStaleObservations() {
        val hint=recent.signals.first()
        val noisy=recent.copy(score=100,band=2,signals=listOf(hint,hint,
            sign(2,RANSOMWARE_ACTIVITY,4),sign(3,STALKERWARE,4).copy(ts=now+1),
            sign(4,REMOTE_ACCESS_APP,4).copy(ts=now-StoryPatterns.DAY-1)),clearedEventIds=listOf(2L))
        val entries=ReviewOrder.rank(listOf(urgent.copy(muted=true),noisy,middle,
            urgent.copy(state=StoryState.CLOSED)),now)
        assertEquals(listOf(middle.id,recent.id),entries.map { it.story.id })
        assertEquals(listOf(hint),entries.last().signs)
    }
    @Test fun changeRechecksAndExpiresRatherThanSubstituting() {
        val a=CaseDialogue.answer(Intent.LATEST,null,all,now)
        val call=sign(7,FLAGGED_CALL).copy(ts=now+5)
        val changed=recent.copy(signals=recent.signals+call)
        val b=CaseDialogue.answer(Intent.CHANGE,a.caseTurn,listOf(changed),now+10)
        assertTrue(b.text.contains("flagged call"))
        assertTrue(CaseDialogue.answer(Intent.CHANGE,b.caseTurn,listOf(changed),now+11).text.contains("no new"))
        assertNull(CaseDialogue.answer(Intent.WHY,a.caseTurn,listOf(changed.copy(clearedEventIds=listOf(1))),now+20).caseTurn)
    }
    @Test fun privateReviewDoesNotReadSensitiveFindingsAloud() {
        val sensitive=story(sign(8,STALKERWARE))
        val a=CaseDialogue.answer(Intent.PRIORITY,null,listOf(sensitive),now)
        assertTrue(a.text.contains("trusted device"))
        assertTrue(a.quoted)
        assertFalse(a.spoken!!.contains("monitoring"))
        assertFalse(a.spoken!!.contains("stalkerware"))
        val why=CaseDialogue.answer(Intent.WHY,a.caseTurn,listOf(sensitive),now+10)
        assertEquals(a.spoken,why.spoken)
    }
    @Test fun knownDifferentDestinationCannotProvePhishingChain() {
        val text=sign(10,SCAM_MESSAGE).copy(facets=listOf(Facet.LINK,"url:one.example.test"))
        val link=sign(9,RISKY_LINK).copy(subject="two.example.test")
        val app=sign(1,RISKY_APP_INSTALLED)
        assertNull(StoryMatcher.complete(listOf(text,link,app)))
        assertEquals(StoryPatterns.PHISHING,StoryMatcher.complete(listOf(text,link.copy(subject="one.example.test"),app))?.pattern)
    }
}
