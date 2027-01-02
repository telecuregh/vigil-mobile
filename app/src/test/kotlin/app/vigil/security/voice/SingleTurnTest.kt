package app.vigil.security.voice

import org.junit.Assert.*
import org.junit.Test

class SingleTurnTest {
    private fun advance(s:TalkState, e:TalkEvent) = Conversation.step(s,e,continuous=false)

    @Test fun micStaysClosedAfterBothTypesOfReply() {
        val start = advance(TalkState(),TalkEvent.Called).first
        val waiting = advance(start,TalkEvent.Heard("what next")).first
        for (event in listOf(TalkEvent.Answered("ok"),TalkEvent.Begun)) {
            val speaking = advance(waiting,event).first
            assertFalse(speaking.listenAfter)
            val (finished, action) = advance(speaking,TalkEvent.Spoken)
            assertEquals(TalkAction.End,action)
            assertEquals(Phase.IDLE,finished.phase)
            assertNull(advance(finished,TalkEvent.Heard("yes")).second)
            assertEquals(TalkAction.Listen,advance(finished,TalkEvent.Called).second)
        }
    }
    @Test fun tappingDuringReplyStillWorks() {
        val speaking = TalkState(Phase.SPEAKING,false,1)
        assertEquals(TalkAction.Listen,advance(speaking,TalkEvent.Interrupt).second)
        assertFalse(advance(TalkState(Phase.LISTENING,true,1),TalkEvent.Resume("ok")).first.listenAfter)
    }
    @Test fun rejectRoomNoiseEvenWithScreenOpen() {
        for (word in listOf("[music]", "background noise","[inaudible]","uh hmm", "indistinct chatter"))
            assertTrue(word,SpokenContext.noise(word))
        for (text in listOf("Welcome back to the show everybody","The weather will be cloudy across the north with some rain","I think we should paint the kitchen blue")) {
            assertFalse(text,TalkOver.stops(text,"",4000,open=true))
            assertFalse(text,FollowUp.forVigil(text,"",true,2000,0))
        }
        assertFalse(SpokenContext.noise("stop"))
        assertTrue(TalkOver.stops("stop","",300,open=true))
    }
}
