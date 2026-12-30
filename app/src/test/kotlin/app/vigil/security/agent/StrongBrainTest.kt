package app.vigil.security.agent

import app.vigil.security.ai.AiChoice
import app.vigil.security.ai.AiModels
import app.vigil.security.ai.AiTier
import app.vigil.security.ai.LlmText
import app.vigil.security.ai.PhoneSpecs
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class StrongBrainTest {
    private val s25 = PhoneSpecs(true, 11_300)
    private val eight = PhoneSpecs(true, 7_500)
    private val all = AiModels.ALL.map { it.id }.toSet()

    @Test fun maxIsOnlyForTwelveGigabytesAndNeverPickedForThePerson() {
        assertTrue(AiTier.runs(AiModels.MAX, s25))
        assertFalse(AiTier.runs(AiModels.MAX, eight))
        assertEquals(AiChoice.SMART, AiTier.recommended(s25))
        assertEquals(AiModels.SMART, AiTier.modelFor(AiChoice.MAX, eight))
    }

    @Test fun maxFallsToSmartThenTheSmallOne() {
        assertEquals(AiModels.MAX, AiTier.active(AiChoice.MAX, s25, all))
        assertEquals(AiModels.SMART, AiTier.active(AiChoice.MAX, s25, all, broken = setOf(AiModels.MAX.id)))
        assertEquals(AiModels.FAST, AiTier.active(AiChoice.MAX, s25, all, broken = setOf(AiModels.MAX.id, AiModels.SMART.id)))
        assertEquals(listOf(AiModels.SMART, AiModels.FAST, AiModels.OLD), AiTier.smaller(AiModels.MAX))
    }

    @Test fun longerConversationOnlyWhereThereIsMemory() {
        assertEquals(8192, AiTier.context(AiModels.MAX, 11_300))
        assertEquals(8192, AiTier.context(AiModels.SMART, 11_300))
        assertEquals(4096, AiTier.context(AiModels.SMART, 7_500))
        assertEquals(2048, AiTier.context(AiModels.FAST, 11_300))
    }

    @Test fun nonsenseIsNoticed() {
        assertTrue(LlmText.garbled("the the the the the the the the the the the the the "))
        assertTrue(LlmText.garbled("a\uFFFDb\uFFFDc\uFFFD"))
        assertFalse(LlmText.garbled("Total: 1000000000000000000000000. ------------------------------"))
        assertFalse(LlmText.garbled("{\"action\":\"tap\",\"id\":3}"))
    }

    private fun screen(n: Int) = ScreenState("com.mail", "Mail", listOf(ScreenNode(0, "button", "Archive", true, false, false, null)) +
        (1..n).map { ScreenNode(it, "text", "Line number $it of a long message about the meeting", false, false, false, null) } +
        ScreenNode(n + 1, "button", "Reply", true, false, false, null), false)

    @Test fun longScreensFitAndKeepTheButtons() {
        val s = ScreenSummary.of(screen(300), 1500)
        assertTrue(s.length < 1600)
        assertTrue("Archive" in s && "Reply" in s && "more items not shown" in s)
        val prompts = StrongPlanner.prompts("reply", screen(300), emptyList(), Memory(), 8192)
        assertTrue(prompts[0].length > prompts[1].length && prompts[1].length > prompts[2].length)
    }

    @Test fun aNoteIsTakenOutAndTheStepStaysStrict() {
        assertEquals(AgentStep.Tap(3) to "Meeting is at 5", StrongPlanner.split("{\"action\":\"tap\",\"id\":3,\"note\":\"Meeting is at 5\"}"))
        assertNull(StrongPlanner.split("{\"action\":\"tap\",\"id\":3,\"also\":\"x\"}").first)
        assertNull(StrongPlanner.split("sure! tap 3").first)
        assertNotEquals("", StrongPlanner.SCHEMA)
        assertTrue("\"note\"" in StrongPlanner.SCHEMA)
    }

    private class Driver : ScreenDriver {
        var tried = 0
        override fun ready() = true
        override suspend fun read() = ScreenState("com.example", "Example", listOf(ScreenNode(1, "button", "Next", true, false, false, null)), false)
        override suspend fun perform(step: AgentStep, state: ScreenState?) = StepResult(false, "no").also { tried++ }
        override fun needsConfirm(step: AgentStep, state: ScreenState?): String? = null
    }

    private class Host : LoopHost {
        val told = ArrayList<String>()
        override fun locked() = false
        override fun stopped() = false
        override suspend fun approve(text: String) = false
        override fun log(line: String) {}
        override fun tell(line: String) { told += line }
        override suspend fun settle() {}
    }

    @Test fun theStrongPlannerGetsTwoMorePlansThenSaysWhy() = runBlocking {
        val driver = Driver()
        val host = Host()
        var i = 0
        // A different step each time, so only the failures count.
        val planner = object : Planner {
            override suspend fun next(goal: String, screen: ScreenState?, history: List<String>, memory: Memory): Planned =
                Planned.Next(if (i++ % 2 == 0) AgentStep.Scroll(i % 4 == 1) else AgentStep.Back)
        }
        val r = AgentLoop(driver, planner, host, true, limits = Limits.PHONE).run("go on")
        assertTrue(r.end == End.STUCK)
        assertTrue(driver.tried <= Limits.PHONE.steps)
        assertTrue(host.told.isNotEmpty())
        assertFalse("Done before that" in r.reason)
    }

    @Test fun limitsStayWithinTheScreenControlCeiling() {
        assertTrue(Limits.PHONE.steps <= ControlSession({ 0L }).limit)
    }

    @Test fun aMailTaskInSeveralStepsIsATaskAndAPlainQuestionIsNot() {
        val owners = "find the latest email from my bank and summarize it"
        assertTrue(Understand.mailChain(owners))
        assertNull(Understand.refusal(owners))
        assertFalse(Understand.mailChain("how do I find an email and delete it"))
        assertFalse(Understand.mailChain("check this email for scams"))
    }
}
