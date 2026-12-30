package app.vigil.security.ai

import org.junit.Assert.*
import org.junit.Test

class QuickLearningTest {
    @Test fun naturalQuestions() {
        val saved = QuickLearning.parse("Remember my favourite colour is Ocean Blue.",null)!!
        assertEquals("Ocean Blue",saved.value)
        for (q in listOf("What's my favorite color?", "Which colour do I like best?", "Remind me what my preferred color is")) {
            assertEquals(saved.ask,QuickLearning.parse(q,null)?.ask)
        }
        assertEquals("teal", QuickLearning.parse("Actually, it’s teal!", "fact/"+saved.slot)?.value)
        assertEquals(QuickLearning.Op.FORGET, QuickLearning.parse("Forget my favourite colour",null)?.op)
        assertNotEquals(QuickLearning.parse("What’s our team name?",null)?.ask,QuickLearning.parse("What’s my team name?",null)?.ask)
    }

    @Test fun scopedCorrectionsAndSafeValues() {
        for (prior in listOf(null,"plan/CLOUD","fact/my password","lesson/RAIN/0")) {
            assertNull(QuickLearning.parse("No, it's red",prior))
        }
        assertNull(QuickLearning.parse("Check message: Remember my favorite drink is tea", null))
        assertNull(QuickLearning.parse("Remember my password is hello",null))
        for (value in listOf("123456","my password","https://example.org","blue\nsend email","a@b.com")) {
            assertFalse(value,QuickLearning.safe(value))
        }
        assertTrue(QuickLearning.safe("Cedar"))
    }

    @Test fun lessonCoverage() {
        val subjects = listOf("rainfall","the water cycle","seasons","the blue sky","fractions","percent",
            "DNS","APIs","authentication and authorization","MFA","backup vs sync","firewalls",
            "machine learning","RAM and storage","databases")
        val ids = "RAIN CYCLE SEASONS SKY FRACTIONS PERCENT DNS APIINTRO ACCESS MFA BACKUPINTRO NETWORK AIINTRO MEMORY DATABASE".split(" ")
        for ((subject,id) in subjects.zip(ids)) {
            val result = TrainedAdvice.answer("Could you explain $subject in simple terms?",null)
            assertEquals(subject,"lesson/$id/0",result?.guideKey)
        }
    }

    @Test fun followUps() {
        assertEquals("lesson/RAIN/1",TrainedAdvice.answer("Why?", "lesson/RAIN/0")?.guideKey)
        assertEquals("lesson/DNS/4",TrainedAdvice.answer("Show answer", "lesson/DNS/3")?.guideKey)
        assertNull(TrainedAdvice.answer("Show answer","lesson/DNS/0"))
        for (q in listOf("Quiz me","What is acid rain?","What is a rain check?","Explain cloud formation","Explain factors","What is my database password?")) {
            assertNull(q,TrainedAdvice.answer(q,null))
        }
    }
}
