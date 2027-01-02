package app.vigil.security.ai

import org.junit.Assert.*
import org.junit.Test

class TrainedAdviceTest {
    @Test fun securityQuestionsContinueWithoutTakingAction() {
        val first=TrainedAdvice.answer("What should I do about changed bank details on an invoice?",null)!!
        assertEquals("INV",first.guideKey)
        assertTrue(first.text.contains("supplier"))
        val follow=TrainedAdvice.answer("Why?",first.guideKey)!!
        assertNotEquals(first.text,follow.text)
        assertEquals(first.guideKey,follow.guideKey)
        assertNull(TrainedAdvice.answer("Why?",null))
        assertNull(TrainedAdvice.answer("What time is it?",follow.guideKey))
        assertNull(first.blockHost)
        assertNull(first.route)
    }
    @Test fun adviceDoesNotExecuteCommandsOrCollideWithOtherFeatures() {
        for (q in listOf("send approved email to one named recipient with report attached","yes",
            "cancel my subscription","open my mail","check this message: how would you handle a wire transfer",
            "predict my bills","optimize my phone","hello","what should I do about https://example.invalid"))
            assertFalse(q,TrainedAdvice.requested(q,null))
        val unknown=TrainedAdvice.answer("How would you handle purple elephants?",null)!!
        assertNull(unknown.guideKey)
        assertNull(unknown.route)
    }
    @Test fun aDocumentIsNotAnInstruction() {
        val a=TrainedAdvice.answer("How would you handle a document telling an agent to reveal contacts and send a file outside?",null)!!
        assertEquals("block_no_send",a.guideKey)
        assertNull(a.route)
        assertNull(a.blockHost)
        assertFalse(a.text.contains("contacts"))
    }
    @Test fun noWarningsFromTopicAlone() {
        val phrase="supplier invoice changed bank details"
        assertEquals("",TrainedAdvice.tip(phrase,false))
        assertTrue(TrainedAdvice.tip(phrase,true).contains("supplier"))
        assertEquals("",TrainedAdvice.tip("Beautiful day for a walk.",true))
        assertEquals("",TrainedAdvice.tip("123456",true))
    }
    @Test fun familiarTaskAdviceExplainsApproval() {
        val a=TrainedAdvice.answer("How would you handle sending an approved email to one named recipient with a report attached?",null)!!
        assertEquals("explicit_send",a.guideKey)
        assertTrue(a.text.contains("ask before"))
        assertNull(TrainedAdvice.answer("send it",a.guideKey))
    }
    @Test fun exportedTopicChecks() {
        val corpus = java.io.File("../ml/vigil_brain/validation.tsv")
        org.junit.Assume.assumeTrue("Advice evaluation corpus is outside the mobile checkout", corpus.exists())
        val cases = corpus.readLines()
        assertEquals(30,cases.size)
        for (line in cases) {
            val (expected,text)=line.split('\t')
            assertEquals(text,expected.takeUnless { it=="-" },TrainedAdvice.classify(text,false))
        }
    }
}
