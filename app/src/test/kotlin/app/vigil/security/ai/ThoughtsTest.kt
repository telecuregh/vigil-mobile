package app.vigil.security.ai

import app.vigil.security.agent.AgentStep
import app.vigil.security.agent.StepParser
import app.vigil.security.ui.Rich
import org.junit.Assert.*
import org.junit.Test

class ThoughtsTest {
    // What Gemma 4 really wrote, shortened.
    private val raw = "Thinking Process:\n\n1.  **Analyze the Request:** The user is asking \"Should I pay off my credit card or save first?\"\n2.  **Determine Persona/Tone:** ShieldLark. Clear, calm expert.\n" +
        "3.  **Identify Core Conflict:** Debt reduction or an emergency fund.\n4.  **Key Points:**\n    *   *Emergency fund first:* unexpected costs derail a payoff plan.\n    *   High interest costs more than savings earn.\n" +
        "5.  **Review Constraints:**\n    *   Start with the answer. (Check)\n    *   Use everyday words. (Check)\n6.  **Final Output Generation.**"

    @Test fun thoughtsAreAboutTheQuestion() {
        val t = Thoughts.finished(raw)
        assertTrue(t, t.startsWith("The user is asking")); assertTrue("Emergency fund first: unexpected costs" in t); assertTrue("Debt reduction" in t)
        for (no in listOf("Persona", "Constraints", "Check", "Final", "*", "Thinking Process")) assertFalse("$no in $t", no in t)
        // Every half-written stage is safe to show.
        for (i in raw.indices step 7) Thoughts.tidy(raw.take(i))
        assertEquals("", Thoughts.finished("")); assertEquals("", Thoughts.finished("Thinking Process:"))
    }

    @Test fun smallTalkIsAnsweredAtOnce() {
        for (q in listOf("hi", "Hey Vigil", "thanks!", "Good morning ShieldLark", "how are you?", "ok cool")) assertFalse(q, Thoughts.worth(q))
        for (q in listOf("Why is the sky blue?", "Write a letter to my landlord", "Thank you letter for my teacher, please write it")) assertTrue(q, Thoughts.worth(q))
    }

    @Test fun lineBreaksAreRealOnes() {
        assertEquals("Dear Sam,\n\nThanks.", ChatPrompt.clean("\\n\\nDear Sam,\\n\\nThanks."))
        assertEquals("Hello", ChatPrompt.clean("/nHello")); assertEquals("Hello", ChatPrompt.partial("\\n/n \nHello\\"))
        assertEquals("costs $20", ChatPrompt.clean("costs \\$20"))
        assertEquals("/new starts a chat", ChatPrompt.clean("/new starts a chat"))
        // In code the two letters are what the code says.
        val code = "Use `\\n` here:\n```js\nconsole.log('a\\nb')\n```"; assertEquals(code, ChatPrompt.clean(code))
        assertEquals("C:\\Users\\sam", ChatPrompt.clean("C:\\Users\\sam"))
        assertEquals(AgentStep.Type(4, "Hi Kofi,\nI am late."), StepParser.parse("{\"action\":\"type\",\"id\":4,\"text\":\"\\\\nHi Kofi,\\\\nI am late.\"}"))
        assertNull(StepParser.parse("{\"action\":\"type\",\"id\":4,\"text\":\"\\\\n\"}"))
    }

    @Test fun formattingIsShownNotSpelledOut() {
        val b = Rich.blocks("### Plan\nFirst **do** this.\n\n1.  One\n2. Two\n    * inside\n***\n> quoted\n> more\n```js\nx * y ** z\n```\nend")
        assertEquals(listOf(Rich.Kind.HEADING, Rich.Kind.TEXT, Rich.Kind.ITEM, Rich.Kind.ITEM, Rich.Kind.ITEM, Rich.Kind.QUOTE, Rich.Kind.CODE, Rich.Kind.TEXT), b.map { it.kind })
        assertEquals("First do this.", Rich.inline(b[1].text).text); assertEquals("1.", b[2].mark); assertEquals(2, b[4].depth); assertEquals("quoted\nmore", b[5].text); assertEquals("x * y ** z", b[6].text)
        assertEquals("2 * 3 * 4 = 24", Rich.inline("2 * 3 * 4 = 24").text); assertEquals("half written", Rich.inline("half **written").text)
        assertEquals("the unfinished code is shown", Rich.Kind.CODE, Rich.blocks("a\n```\nb").last().kind)
    }

    @Test fun theStrongModelsMayWrite() {
        val s = AssistantPrompt.system(AiModels.SMART)
        assertTrue("give one finished piece" in s && Creator.NAME in s && "GUIDES" in s && "<<<MSG" in s && "Never make up a phone number" in s)
        assertFalse("2 to 5 short plain sentences" in s); assertEquals(AssistantPrompt.SYSTEM, AssistantPrompt.system(AiModels.FAST))
    }
}
