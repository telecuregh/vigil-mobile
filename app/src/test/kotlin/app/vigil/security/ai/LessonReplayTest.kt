package app.vigil.security.ai

import app.vigil.security.core.FeedbackEntry
import app.vigil.security.core.LessonReplay
import app.vigil.security.core.LessonReplay.Trial
import org.junit.Assert.*
import org.junit.Test

class LessonReplayTest {
    private val trials=listOf(Trial(.65,0,1),Trial(.74,1,0),Trial(.90,1,1),Trial(.89,0,0),Trial(.99,0,0),Trial(.98,1,1))
    @Test fun mostConservativeEquallyEffectiveChange() {
        val result=LessonReplay.choose(trials)
        assertEquals(.78,result.minimum,0.0001)
        assertEquals(2,result.withheld)
        assertTrue(result.adapted)
    }
    @Test fun cannotSacrificeCorrectPredictions() {
        assertFalse(LessonReplay.choose(trials+Trial(.67,0,0)).adapted)
        assertFalse(LessonReplay.choose(trials.take(5)).adapted)
        assertFalse(LessonReplay.choose(trials.map{ it.copy(expected=0) }).adapted)
        assertFalse(LessonReplay.choose(trials.drop(1)+Trial(0.0,null,1)).adapted)
    }
    @Test fun replayUsesEarlierLabelsWithoutIdenticalCopies() {
        val texts=listOf("red green blue violet indigo orange","paris london madrid dublin rome lagos",
            "cucumber tomato garlic onion lettuce pepper","bird duck chicken goat dog mouse",
            "tea coffee water soda beer juice","hockey football basketball tennis baseball golf")
        val old=texts.mapIndexed { i,t->FeedbackEntry(i.toLong(),i%2,"SMS","older",t,0f) }
        val recent=old.mapIndexed { i,e->e.copy(sender="new",text=e.text+if(i<2) " purple lime amber lemon" else " weekly",
            label=if (i<2) 1-e.label else e.label) }
        val r=LessonReplay.review(old+recent)
        assertEquals(r.toString(),6,r.matched)
        assertEquals(r.toString(),2,r.wrong)
        assertTrue(r.toString(),r.adapted)
        assertFalse(LessonReplay.review(old+old.map { it.copy(sender="second") }).adapted)
        assertFalse(LessonReplay.review(old+recent.map { it.copy(label=old[it.ts.toInt()].label) }).adapted)
    }
    @Test fun lessonReviewHasBoundedConversation() {
        val q=LearningDialogue.intent("Hey Vigil, what have you learned from my corrections?",null)!!
        val answer=LearningDialogue.explain(q,8,4,LessonReplay.choose(trials))
        assertTrue(answer.spoken!!.contains("2 wrong"))
        assertEquals(LearningDialogue.Ask.WHY,LearningDialogue.intent("okay, how did you check?",answer))
        assertEquals(LearningDialogue.Ask.LIMITS,LearningDialogue.intent("how accurate are you",answer))
        assertNull(LearningDialogue.intent("why",answer.copy(stopped=true)))
        assertNull(LearningDialogue.intent("open my bank app",answer))
        assertNull(LearningDialogue.intent("why",null))
        assertNull(answer.action)
    }
    @Test fun similarQuestionsKeepImportantDifferences() {
        val q="What is my travel budget today"
        val notes=MemoryRules.teach(emptyList(),q,"A hundred",100)
        assertNotNull(MemoryRules.taught(notes,"Today what is my travel budget"))
        for (ask in listOf("What is my travel budget tomorrow","What is her travel budget today",
            "What is not my travel budget today","What is my travel budget today 25")) {
            assertNull(ask,MemoryRules.taught(notes,ask))
            assertTrue(ask,MemoryRules.relevant(notes,ask).isEmpty())
        }
    }
}
