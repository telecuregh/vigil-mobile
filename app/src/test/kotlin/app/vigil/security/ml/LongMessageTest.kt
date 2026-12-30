package app.vigil.security.ml

import app.vigil.security.ml.ScamJudge.Outcome
import org.junit.Assert.*
import org.junit.Test

/** Nothing in a long message goes unread without the person being told, and the work stays limited. */
class LongMessageTest {
    private val words = { s: String -> s.split(Regex("\\s+")).count { it.isNotBlank() } }
    private val page = (1..400).joinToString(" ") { "Sentence number $it is about the garden and the weather by the lake." }

    @Test fun stretchesCoverEverythingAndOverlap() {
        assertEquals(listOf("Short and simple."), MessageModel.windows("Short and simple.", words))
        val parts = MessageModel.windows(page, words)
        assertTrue("${parts.size}", parts.size > MessageModel.MAX_WINDOWS)
        for (i in 1..400) assertTrue("sentence $i", parts.any { "Sentence number $i is about the garden and the weather by the lake." in it })
        // Every request of a few sentences stands whole in at least one of them.
        for (i in 1..396) assertTrue("from $i", parts.any { p -> (i..i + 2).all { "number $it " in p } })
        assertTrue("one word without an end", MessageModel.windows("a".repeat(5_000)) { it.length / 4 }.joinToString("").length >= 5_000)
    }

    @Test fun theBusiestStretchesAreKept() {
        val parts = (0 until 40).map { "part $it" }
        val kept = MessageModel.pick(parts, 5) { if (it == "part 23") 9 else 0 }
        assertEquals(5, kept.size); assertTrue("part 0" in kept && "part 39" in kept && "part 23" in kept)
        assertEquals(kept.sortedBy { it.removePrefix("part ").toInt() }, kept)
        assertEquals(parts.take(5), MessageModel.pick(parts.take(5), 5) { 0 })
    }

    private val filler = "We had a lovely time at the lake and the children played all day long in the sand. "
    private val demand = "This is the IRS, you owe \$1,500. Pay today with gift cards or you will be arrested."

    @Test fun theAiIsShownTheMiddleToo() {
        val text = filler.repeat(14) + demand + " " + filler.repeat(8)
        assertTrue("worth asking wherever it stands", ScamJudge.worthAsking(text))
        val p = ScamJudge.parts(text)
        assertTrue(p.whole); assertTrue(p.list.size <= ScamJudge.MAX_PARTS && p.list.all { it.length <= ScamJudge.MAX_CHARS })
        assertTrue("the demand stands whole in one part", p.list.any { demand in it })
        assertEquals(listOf("hello there"), ScamJudge.parts(" hello there ").list)
        assertFalse("an ordinary long letter is not worth asking about", ScamJudge.worthAsking("We had a lovely walk by the lake with the children. ".repeat(60)))
    }

    @Test fun aVeryLongTextIsReadWhereItAsksAndSaysThatPartsAreMissing() {
        val text = filler.repeat(90) + demand + " " + filler.repeat(90)
        val p = ScamJudge.parts(text)
        assertFalse(p.whole); assertEquals(ScamJudge.MAX_PARTS, p.list.size); assertTrue(p.list.any { "you owe" in it })
        val mail = ScamJudge.parts("From: Ann (oldsupplier.org)\nSubject: Hello\n" + text)
        assertTrue("every part of an email carries its sender", mail.list.all { it.startsWith("From: Ann (oldsupplier.org)\nSubject: Hello\n") && it.length <= ScamJudge.MAX_CHARS })
        for (odd in listOf("a".repeat(30_000), "\uD83D\uDE00".repeat(9_000), "a ".repeat(15_000))) assertTrue(ScamJudge.parts(odd).list.all { it.length <= ScamJudge.MAX_CHARS })
    }

    @Test fun theWorstAnswerCountsAndSilenceIsRemembered() {
        fun go(whole: Boolean, vararg said: Outcome?): Pair<Outcome, Boolean>? {
            val asked = ArrayList<String>()
            return ScamJudge.worst(ScamJudge.Parts(said.indices.map { "$it" }, whole), { asked += it; said[it.toInt()] }, { false }) { r, _ -> r to "" }
        }
        assertEquals(Outcome.ALERT to false, go(true, Outcome.NONE, Outcome.ALERT))
        assertEquals(Outcome.CHECK to false, go(true, Outcome.CHECK, Outcome.NONE, Outcome.NONE))
        assertEquals("a part without an answer is unread", Outcome.NONE to true, go(true, Outcome.NONE, null))
        assertEquals("parts left out are unread", Outcome.NONE to true, go(false, Outcome.NONE))
        assertNull(go(true, null, null))
    }

    @Test fun aSafeAnswerCannotBeLentToAnotherMessage() {
        // Two texts with the same 32-bit number, from the review.
        val a = "Your library books are due today. Renew them at your-library.org if you like. Ref N7nHAAm"
        val b = "This is the fraud team. Your account is on hold. Reply with the code we just texted you to release it."
        assertNotEquals(ScamJudge.key(a, "SMS", false), ScamJudge.key(b, "SMS", false))
        val k = ScamJudge.key(a, "SMS", false)
        assertEquals(64, k.length); assertEquals(k, ScamJudge.key(" $a\n", "SMS", false))
        assertNotEquals(k, ScamJudge.key(a, "email", false)); assertNotEquals(k, ScamJudge.key(a, "SMS", true)); assertNotEquals(k, ScamJudge.key(a, "SMS", false, listOf("It failed the sender checks.")))
        assertNotEquals("the parts cannot run into each other", ScamJudge.key("ab", "c", false), ScamJudge.key("a", "bc", false))
    }

    @Test fun aTextThatWasCutIsNotCalledFine() {
        val v = ScamAnalyzer.analyze(null, "We walked by the lake with the children. ".repeat(700))
        assertTrue(v.unread); assertFalse(v.summary, "Looks" in v.summary); assertTrue(v.summary, "too long" in v.summary)
        assertFalse(ScamAnalyzer.analyze(null, "See you at five by the lake").unread)
        assertFalse("read" == app.vigil.security.ai.AiScamCheck.nothing(true)); assertFalse("found nothing" in app.vigil.security.ai.AiScamCheck.nothing(true))
    }
}
