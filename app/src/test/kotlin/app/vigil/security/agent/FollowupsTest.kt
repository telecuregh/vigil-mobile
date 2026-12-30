package app.vigil.security.agent

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class FollowupsTest {
    private var clock = 1_000_000L
    private val talk = Followups { clock }
    private val apps = setOf("youtube", "chrome")

    private fun say(words: String, facts: List<Fact> = emptyList()): Followups.Result {
        val r = talk.resolve(words, facts, apps)
        if (r is Followups.Result.Say) talk.note(r.words, apps)
        return r
    }

    private fun words(r: Followups.Result) = (r as Followups.Result.Say).words
    private fun question(r: Followups.Result) = (r as Followups.Result.Ask).question

    @Test fun `again and it come from what was said before`() {
        assertTrue(question(say("do that again")).startsWith("What should I do again"))
        say("turn on wifi")
        assertEquals("turn off wifi", words(say("turn it off")))
        assertEquals("turn off wifi", words(say("do that again")))
    }

    @Test fun `him and the address are filled in`() {
        say("call Sam")
        say("directions to 12 Oak Street")
        assertEquals("text Sam saying 12 Oak Street", words(say("text him the address")))
    }

    @Test fun `asks one question and takes the short answer`() {
        assertEquals("Who do you mean?", question(say("text him saying hello")))
        assertEquals("text Sam saying hello", words(say("Sam")))
        assertTrue(question(say("turn it on")).startsWith("Turn on what"))
        assertEquals("turn on bluetooth", words(say("bluetooth")))
    }

    @Test fun `a new request is not taken as the answer`() {
        say("turn it on")
        assertEquals("open youtube", words(say("open youtube")))
    }

    @Test fun `a level asked for is answered by a number`() {
        say("turn the volume up")
        assertEquals("set volume to 40%", words(say("40%")))
    }

    @Test fun `remembered things fill in`() {
        val facts = listOf(Fact("mom", "Jane Doe"), Fact("work address", "5 Main Road"))
        assertEquals("call Jane Doe", words(say("call my mom", facts)))
        assertEquals("text Sam saying 5 Main Road", words(say("text Sam my work address", facts)))
        assertEquals("text Sam saying 5 Main Road", words(say("text Sam the address", facts)))
    }

    @Test fun `old context is dropped`() {
        say("turn on wifi")
        clock += 11 * 60_000L
        assertTrue(say("turn it off") is Followups.Result.Ask)
    }

    @Test fun `memory and routines are read from the owner's words`() {
        assertEquals(listOf(Request.Remember(Fact("work address", "5 Main Road"))), Understand.parse("remember that my work address is 5 Main Road"))
        assertNull(Facts.read("remember to call mom"))
        assertTrue(Understand.parse("remember my bank password is hunter2!")!!.single() is Request.Refuse)
        assertEquals(listOf(Request.Forget("work address")), Understand.parse("forget my work address", keys = setOf("work address")))
        assertNull(Understand.parse("forget my keys", keys = setOf("work address")))
        assertEquals(listOf(Request.Save("goodnight", "turn off bluetooth and set volume to 10%")),
            Understand.parse("when I say goodnight, turn off bluetooth and set volume to 10%"))
        assertEquals(listOf(Request.RunSaved("goodnight")), Understand.parse("Good night", routines = setOf("goodnight")))
        assertTrue(Understand.parse("create a routine called focus: make me a sandwich")!!.single() is Request.Unclear)
        assertEquals(listOf(Request.Briefing), Understand.parse("brief me"))
    }

    @Test fun `a newer value replaces the older one`() {
        val all = Facts.add(Facts.add(emptyList(), Fact("mom", "A")), Fact("mom", "B"))
        assertEquals(listOf(Fact("mom", "B")), all)
    }
}
