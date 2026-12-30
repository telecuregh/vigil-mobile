package app.vigil.security.core

import app.vigil.security.ml.*
import org.junit.Assert.*
import org.junit.Test

class PersonalModelTest {
    private val examples = listOf("alpha","bravo","charlie","delta","echo").flatMap { name ->
        listOf(FeedbackEntry(1,0,"TRAIN","","Community reading group meets $name",0f),
            FeedbackEntry(1,1,"TRAIN","","Unexpected lottery prize winner $name",0f))
    }
    private val routine = "Community reading group meets tomorrow"
    private val suspicious = "Unexpected lottery prize winner today"

    @Test fun learnsAndForgetsOnDevice() {
        val trained = PersonalModel.train(examples)
        assertTrue(trained.active)
        assertEquals(4, trained.tested)
        assertEquals(0, trained.predict(routine))
        assertEquals(1, trained.predict(suspicious))
        assertNull(trained.predict("Different news altogether"))
        assertNull(trained.predict("$routine $suspicious"))
        assertFalse(PersonalModel.train(examples.dropLast(1)).active)
        assertFalse(PersonalModel.train(List(20) { examples[it % 2] }).active)
        assertFalse(PersonalModel.train(examples + examples.first().copy(label=1)).active)
    }

    @Test fun rejectsFailedHoldout() {
        val changed = examples.dropLast(1) + examples.last().copy(text="Community reading group meets Friday")
        assertFalse(PersonalModel.train(changed).active)
    }

    @Test fun personalLearningDoesNotOverrideIndependentEvidence() {
        val model = PersonalModel.train(examples)
        val base = TextVerdict(.62f, Severity.MEDIUM, emptyList(), emptyList(), "Check", proofs=listOf(Proof(ScamAnalyzer.WORDING,"wording",false)))
        assertEquals(Severity.LOW, model.apply(routine,base).severity)
        for (extra in listOf("Reply with your code.", "Pay 500 now.", "https://example.org/login")) {
            assertSame(base, model.apply("$routine $extra",base))
        }
        val strong = base.copy(proofs=listOf(Proof("sender","different address",true)))
        assertSame(strong, model.apply(routine,strong))
        val uncertain = base.copy(severity=Severity.LOW,proofs=emptyList(),lookTwice=true)
        assertEquals(Severity.MEDIUM,model.apply(suspicious,uncertain).severity)
        assertEquals(Severity.LOW,model.apply(suspicious,uncertain.copy(lookTwice=false)).severity)
    }
    @Test fun learnsOrderWhenPairsAreIdentical() {
        val first = "plan review plan confirm plan close plan"
        val second = "plan close plan confirm plan review plan"
        val data = listOf("alpha","bravo","charlie","delta","echo").flatMap { name ->
            listOf(examples.first().copy(text="$first $name"), examples.last().copy(text="$second $name"))
        }
        val learned = PersonalModel.train(data)
        assertTrue(learned.active)
        assertEquals(3,learned.width)
        assertEquals(0,learned.predict("$first tomorrow"))
        assertEquals(1,learned.predict("$second tomorrow"))
        assertNull(learned.predict("unrelated message"))
    }
}
