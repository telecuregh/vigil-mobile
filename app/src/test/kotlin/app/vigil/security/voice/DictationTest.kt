package app.vigil.security.voice

import org.junit.Assert.*
import org.junit.Test

class DictationTest {
    @Test fun liveDraftReplacesPartialAndKeepsEarlierPhrases() {
        val d = Dictation(0,1300)
        d.partial("did I",100)
        d.partial("did I get mail",250)
        d.segment("Did I get email",350)
        assertFalse(d.finished(1900))
        d.voice(true,2000)
        assertFalse(d.finished(3300))
        d.partial("from the",3400)
        assertEquals("Did I get email from the",d.caption)
        d.segment("from the bank today",3700)
        assertEquals("Did I get email from the bank today",d.confirmed)
        assertTrue(d.finished(6000))
    }
    @Test fun dictationPreservesNegationAndLiteralCues() {
        val d=Dictation(0,1300)
        d.segment("Do not",50)
        d.segment("send money",600)
        d.segment("stop",1200)
        assertEquals("Do not send money stop",d.confirmed)
        assertTrue(d.readyToFinish())
        d.partial("go ahead",1250)
        assertFalse(d.readyToFinish())
        d.segment("",1700)
        assertEquals("Do not send money stop",d.caption)
    }
    @Test fun hesitationsAndConfiguredPause() {
        val d=Dictation(0,1300)
        assertFalse(d.finished(14999))
        assertTrue(d.finished(15000))
        d.segment("what about um",16000)
        assertFalse(d.finished(20100))
        assertTrue(d.finished(21000))
        val slow=Dictation(0,7000)
        slow.segment("yesterday",100)
        assertFalse(slow.finished(6000))
        assertTrue(slow.finished(7100))
    }
    @Test fun loudOnsetsKeepTheirShapeAfterQuietSpeech() {
        val gain=Loudness()
        repeat(60) { gain.raise(FloatArray(256){.0012f}) }
        val x=FloatArray(256){if(it%2==0) .2f else -.1f}
        gain.raise(x)
        assertEquals(.92f,x[0],.001f)
        assertEquals(-.46f,x[1],.001f)
    }
    @Test fun oneWordCanFinishEvenBeforeTheFirstToken() {
        val b=SpeechBoundary()
        repeat(100) { assertFalse(b.finish(false,false,0)) }
        assertFalse(b.finish(true,false,0))
        repeat(30) { assertFalse(b.finish(false,false,0)) }
        assertTrue(b.finish(false,false,0))
        b.reset()
        assertFalse(b.finish(false,false,0))
        assertFalse(b.finish(true,true,100))
        assertTrue(b.finish(true,true,190))
    }
    @Test fun correctionsCanInterruptButEchoCannot() {
        assertTrue(TalkOver.stops("I meant the text","The latest bank email",500,false))
        assertFalse(TalkOver.stops("I meant the text","I meant the text",500,false))
        val t=TurnAssembler()
        t.start(0)
        t.segment("No I said",100)
        assertEquals(TurnAssembler.Verdict.Keep,t.tick(2500))
        t.segment("yesterday",2700)
        assertEquals(TurnAssembler.Verdict.Turn("No I said yesterday"),t.tick(4200))
    }
}
