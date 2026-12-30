package app.vigil.security.agent

import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.time.ZoneId
import java.time.ZonedDateTime

private fun node(id: Int, text: String, clickable: Boolean = true) = ScreenNode(id, "button", text, clickable, false, false, null)

private class FakeDriver(var screen: ScreenState = ScreenState("com.example", "Example", listOf(node(1, "Next page"), node(2, "Send")), false)) : ScreenDriver {
    var isReady = true
    var ok = true
    var extraConfirm: String? = null
    val done = ArrayList<AgentStep>()
    var after: (AgentStep) -> Unit = {}
    override fun ready() = isReady
    override suspend fun read() = screen
    override suspend fun perform(step: AgentStep, state: ScreenState?): StepResult { done += step; after(step); return StepResult(ok, if (ok) "" else "no") }
    override fun needsConfirm(step: AgentStep, state: ScreenState?) = extraConfirm
}

private class Host : LoopHost {
    var lock = false
    var stop = false
    var answer = false
    var whileAsking: () -> Unit = {}
    val asked = ArrayList<String>()
    val lines = ArrayList<String>()
    var seen = Memory()
    override fun locked() = lock
    override fun stopped() = stop
    override suspend fun approve(text: String): Boolean { asked += text; whileAsking(); return answer }
    override fun log(line: String) { lines += line }
    override fun progress(memory: Memory) { seen = memory }
    override suspend fun settle() {}
}

private fun planner(f: (Int) -> Planned) = object : Planner {
    var i = 0
    override suspend fun next(goal: String, screen: ScreenState?, history: List<String>, memory: Memory) = f(i++)
}

private fun steps(vararg s: AgentStep) = planner { Planned.Next(s.getOrNull(it) ?: AgentStep.Done("finished")) }

class AgentLoopTest {
    private fun run(d: FakeDriver, p: Planner, h: Host = Host(), allowed: Boolean = true, limits: Limits = Limits.SMALL, goal: String = "go to the next page") =
        runBlocking { AgentLoop(d, p, h, allowed, limits = limits).run(goal) }

    @Test fun runsAndFinishes() {
        val d = FakeDriver()
        val r = run(d, steps(AgentStep.Tap(1)))
        assertEquals(End.DONE, r.end)
        assertEquals(listOf<AgentStep>(AgentStep.Tap(1)), d.done)
    }

    @Test fun playEditionAndMissingAccessDoNothing() {
        val d = FakeDriver()
        assertEquals(End.NOT_ALLOWED, run(d, steps(AgentStep.Home), allowed = false).end)
        d.isReady = false
        assertEquals(End.NOT_ALLOWED, run(d, steps(AgentStep.Home)).end)
        assertTrue(d.done.isEmpty())
    }

    @Test fun sendWaitsForATap() {
        val d = FakeDriver(); val h = Host()
        assertEquals(End.DENIED, run(d, steps(AgentStep.Tap(2)), h).end)
        assertTrue(d.done.isEmpty())
        h.answer = true
        assertEquals(End.DONE, run(d, steps(AgentStep.Tap(2)), h).end)
        assertEquals(1, d.done.size)
    }

    @Test fun theDriversOwnQuestionIsAskedToo() {
        val d = FakeDriver(); d.extraConfirm = "This installs an app"
        val h = Host()
        assertEquals(End.DENIED, run(d, steps(AgentStep.Tap(1)), h).end)
        assertEquals(listOf("This installs an app"), h.asked)
    }

    @Test fun approvalCoversOnlyWhatWasSeen() {
        val d = FakeDriver(ScreenState("com.shop", "Shop", listOf(node(1, "Send"), node(2, "Total $10", false)), false))
        val h = Host(); h.answer = true
        h.whileAsking = { d.screen = d.screen.copy(nodes = listOf(node(1, "Send"), node(2, "Total $900", false))) }
        run(d, planner { if (it == 0) Planned.Next(AgentStep.Tap(1)) else Planned.Next(AgentStep.Done("x")) }, h)
        assertTrue(d.done.isEmpty())
    }

    @Test fun stopLockAndSensitiveScreens() {
        val d = FakeDriver(); val h = Host()
        h.stop = true
        assertEquals(End.STOPPED, run(d, steps(AgentStep.Home), h).end)
        h.stop = false; h.lock = true
        assertEquals(End.LOCKED, run(d, steps(AgentStep.Home), h).end)
        h.lock = false; d.screen = ScreenState("com.bank", "My Bank", emptyList(), true)
        assertEquals(End.SENSITIVE, run(d, steps(AgentStep.Home), h).end)
        assertTrue(d.done.isEmpty())
    }

    @Test fun stopPressedWhilePlanningIsObeyed() {
        val d = FakeDriver(); val h = Host()
        assertEquals(End.STOPPED, run(d, planner { h.stop = true; Planned.Next(AgentStep.Tap(1)) }, h).end)
        assertTrue(d.done.isEmpty())
    }

    @Test fun repeatingStopsAndTheAdvancedBrainGetsToReplan() {
        val d = FakeDriver()
        assertEquals(End.STUCK, run(d, planner { Planned.Next(AgentStep.Tap(1)) }).end)
        assertEquals(2, d.done.size)
        d.done.clear()
        assertEquals(End.STUCK, run(d, planner { Planned.Next(AgentStep.Tap(1)) }, limits = Limits.ADVANCED).end)
        assertEquals(2, d.done.size)
    }

    @Test fun stepLimit() {
        val d = FakeDriver()
        var page = 0
        d.after = { d.screen = d.screen.copy(nodes = listOf(node(1, "Next page"), node(3, "Page ${++page}", false))) }
        assertEquals(End.LIMIT, run(d, planner { Planned.Next(AgentStep.Tap(1)) }).end)
        assertEquals(15, d.done.size)
        d.done.clear()
        assertEquals(End.LIMIT, run(d, planner { Planned.Next(AgentStep.Tap(1)) }, limits = Limits.ADVANCED).end)
        assertEquals(30, d.done.size)
    }

    @Test fun failuresAreSaidAndNeverCalledDone() {
        val d = FakeDriver(); d.ok = false
        val r = run(d, steps(AgentStep.Scroll(true)))
        assertEquals(End.FAILED, r.end)
        assertTrue(r.message, "did not work" in r.message)
        assertEquals(0, r.confirmed)
        assertEquals(End.STUCK, run(d, planner { Planned.Next(AgentStep.Level("media", it)) }, goal = "volume").end)
    }

    @Test fun planAndNotesAreCarried() {
        val h = Host()
        val seenNotes = ArrayList<List<String>>()
        val p = object : Planner {
            var i = 0
            override suspend fun next(goal: String, screen: ScreenState?, history: List<String>, memory: Memory): Planned {
                seenNotes += memory.notes
                return if (i++ == 0) Planned.Next(AgentStep.Home, listOf(SubTask("find price", false)), "price is 40") else Planned.Next(AgentStep.Done("ok"))
            }
        }
        run(FakeDriver(), p, h)
        assertEquals(listOf("price is 40"), seenNotes.last())
        assertEquals(listOf(SubTask("find price", false)), h.seen.plan)
    }

    @Test fun aWrongModelReplyDoesNothing() {
        val d = FakeDriver()
        val r = run(d, ModelPlanner { _, _, _ -> "I will send it now!" })
        assertEquals(End.FAILED, r.end)
        assertTrue(d.done.isEmpty())
    }

    @Test fun schedules() {
        val now = ZonedDateTime.of(2026, 12, 23, 15, 0, 0, 0, ZoneId.of("America/New_York"))
        fun at(d: Int, h: Int, m: Int = 0) = ZonedDateTime.of(2026, 12, d, h, m, 0, 0, now.zone).toInstant().toEpochMilli()
        assertEquals(at(23, 23), Schedule.next(When.Daily(23 * 60), now))
        assertEquals(at(24, 8), Schedule.next(When.Daily(8 * 60), now))
        assertEquals(at(24, 17), Schedule.next(When.At(17 * 60, tomorrow = true), now))
        assertEquals(at(23, 15, 20), Schedule.next(When.In(20), now))
        assertTrue(Schedule.unattended(listOf(Request.Act(AgentStep.Toggle("wifi", false)))))
        assertTrue(!Schedule.unattended(listOf(Request.Goal("send it"))))
    }

    @Test fun `one switch that fails is retried and does not stop the others`() {
        val d = FakeDriver()
        d.ok = false
        val wifi = AgentStep.Toggle("wifi", false)
        val tooth = AgentStep.Toggle("bluetooth", true)
        val r = runBlocking { AgentLoop(d, ScriptedPlanner(listOf(wifi, tooth)), Host(), true, scripted = true).run("turn off wifi and turn on bluetooth") }
        assertEquals(End.FAILED, r.end)
        assertEquals(listOf<AgentStep>(wifi, wifi, tooth, tooth), d.done)
        assertTrue(r.message, "Not done:" in r.message)
    }

    @Test fun `a task that ends early says how far it got`() {
        val d = FakeDriver()
        val r = run(d, steps(AgentStep.Scroll(true), AgentStep.Tap(2)), goal = "look around")
        assertEquals(End.DENIED, r.end)
        assertTrue(r.message, "Done before that: Scroll down." in r.message)
    }

    @Test fun directionsWorkAcrossInstalledAppNames() {
        val apps=setOf("clock","city map","city map plus","settings")
        for (q in listOf("Open Clock and tap Timer", "In Clock, tap Timer", "Hey Vigil, use Clock to tap Timer")) {
            val instruction=AppInstructions.parse(q,apps)!!
            assertEquals("clock",instruction.app)
            assertEquals("Timer",instruction.moves()!!.single().label)
            assertTrue(q,Understand.parse(q,apps)?.singleOrNull() is Request.Goal)
        }
        assertEquals("city map plus",AppInstructions.parse("In City Map Plus, find the nearest park",apps)?.app)
        assertTrue(Understand.parse("When I say tea time, open Clock and tap Timer",apps)?.singleOrNull() is Request.Save)
        for(q in listOf("In Clock, do not tap Timer","My email says open Clock and tap Timer","In Unknown, tap Timer",
            "In Clock, tap Next\nthen send", "How do I open Clock and tap Timer?"))
            assertEquals(q,null,AppInstructions.parse(q,apps))
    }

    @Test fun newAppPathUsesFreshControlsAndApproval() = runBlocking {
        val d=FakeDriver()
        val h=Host().apply { answer=true }
        val q="Open Example and tap Next page then tap Start"
        val moves=AppInstructions.parse(q,setOf("example"))!!.moves()!!
        d.after={ step -> if (step is AgentStep.Tap) d.screen=d.screen.copy(nodes=listOf(if(step.id==1)node(8,"Start") else node(9,"Running"))) }
        val result=AgentLoop(d,AppPathPlanner("example",moves),h,true,reviewSteps=true).run(q)
        assertEquals(End.DONE,result.end)
        assertEquals(3,h.asked.size)
        assertEquals(listOf(AgentStep.OpenApp("example"),AgentStep.Tap(1),AgentStep.Tap(8)),d.done)
    }

    @Test fun approvalRequiredForSettingsAndChangingTargets() = runBlocking {
        val d=FakeDriver()
        val h=Host()
        val result=AgentLoop(d,steps(AgentStep.Level("brightness",35)),h,true,scripted=true,reviewSteps=true).run("set brightness to 35%")
        assertEquals(End.DENIED,result.end)
        assertTrue(d.done.isEmpty())
        h.answer=true
        h.whileAsking={ d.screen=d.screen.copy(nodes=listOf(node(1,"Different button"))) }
        assertEquals(End.FAILED,AgentLoop(d,steps(AgentStep.Tap(1)),h,true,reviewSteps=true).run("tap Next page").end)
        assertTrue(d.done.isEmpty())
    }

    @Test fun ambiguousOrUnchangedCannotBeReportedDone() = runBlocking {
        for (duplicate in listOf(true,false)) {
            val d=FakeDriver()
            if (duplicate) d.screen=d.screen.copy(nodes=listOf(node(1,"Next page"),node(3,"Next page")))
            val p=AppPathPlanner("example",listOf(AppInstructions.Move("Next page")))
            assertEquals(End.FAILED,AgentLoop(d,p,Host().apply { answer=true },true,reviewSteps=true).run("open Example and tap Next page").end)
            assertEquals(if (duplicate) 1 else 2,d.done.size)
        }
    }

    @Test fun scopedPlannerDoesNotLeaveTheSelectedApp() = runBlocking {
        val p=ScopedAppPlanner(AppInstructions("example","find today's schedule"),steps(AgentStep.OpenApp("other")))
        val d=FakeDriver()
        assertEquals(End.FAILED,AgentLoop(d,p,Host().apply { answer=true },true,reviewSteps=true).run("in Example find today's schedule").end)
        assertEquals(listOf(AgentStep.OpenApp("example")),d.done)
    }
}
