package app.vigil.security.ai

import app.vigil.security.knowledge.AnswerCard
import app.vigil.security.voice.SpokenContext
import app.vigil.security.update.UpdateState
import org.junit.Assert.*
import org.junit.Test

class ConversationReplyTest {
    private val card = AnswerCard("id","title","","summary","",listOf("A","B"),"",listOf("1","2"),
        emptyList(),emptyList(),0,0,0)
    private val first = Answer(AiAssistant.KNOWLEDGE_SOURCE,"",card=card)
    @Test fun stepsAndReasonsAdvanceIndependently() {
        val one = ConversationReply.guide("What next?",first)!!
        assertEquals("1",one.text)
        val why = ConversationReply.guide("why?",one)!!
        assertEquals("A",why.text)
        assertEquals("B",ConversationReply.guide("more",why)?.text)
        val two = ConversationReply.guide("next",why)!!
        assertEquals("2",two.text)
        assertNull(two.action)
        assertFalse(two.runNow)
        assertEquals("summary",ConversationReply.guide("short version",two)?.text)
        assertNotEquals("1",ConversationReply.guide("next",two)?.text)
    }
    @Test fun neverUseQuotedOrStoppedAnswers() {
        for (a in listOf(first.copy(quoted=true),first.copy(stopped=true),first.copy(runNow=true))) {
            assertNull(ConversationReply.guide("next",a))
            assertTrue(AiAssistant.remembered(listOf("private" to a)).isEmpty())
        }
        assertNull(ConversationReply.guide("next\nstep",first))
        assertNull(ConversationReply.guide("yes",first))
        assertNull(ConversationReply.smallTalk("message: thanks",null))
    }
    @Test fun followUpsKeepContextAndNeverGrantConsent() {
        for (q in listOf("I tried that","still nothing","plain English","shorter")) {
            assertTrue(SpokenContext.follows(q,"previous"))
            assertTrue(FollowThrough.cue(q,"previous").isNotBlank())
        }
        assertFalse(SpokenContext.follows("new question about that","previous"))
        assertNull(ConversationReply.smallTalk("yes",null))
        assertNull(ConversationReply.smallTalk("send a message",null))
    }
    @Test fun settingsClarificationRequiresAnUpdateThread() {
        val question="in the app apk settings"
        assertFalse(ConversationReply.updateQuestion(question,null))
        assertTrue(ConversationReply.updateQuestion("i tap update but nothing",null))
        val a=ConversationReply.updateHelp("v",false,UpdateState.Idle,false)
        assertTrue(ConversationReply.updateQuestion(question,a))
        assertNotEquals(a.text,ConversationReply.updateHelp("v",false,UpdateState.Idle,true).text)
        assertTrue(ConversationReply.updateHelp("v",true,UpdateState.Error("PRIVATE"),false).text.contains("Status"))
        assertFalse(ConversationReply.updateHelp("v",true,UpdateState.Error("PRIVATE"),false).text.contains("PRIVATE"))
    }
}
