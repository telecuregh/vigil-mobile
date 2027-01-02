package app.vigil.security.agent

import app.vigil.security.agent.AgentText.t

interface LoopHost {
    /** The phone is locked or the screen is off. */
    fun locked(): Boolean
    fun stopped(): Boolean
    /** Shows [text] and waits for the person's tap. False when they say no, or nothing is tapped in time. */
    suspend fun approve(text: String): Boolean
    /** One plain line for the log the person can read. */
    fun log(line: String)
    /** The planner's breakdown of the task, when it has one. */
    fun progress(memory: Memory) {}
    /** A short fixed sentence about how the task is going, to say aloud. Never words from the screen. */
    fun tell(line: String) {}
    /** Gives the phone a moment to show the result of a step. */
    suspend fun settle()
}

enum class End { DONE, ASK, STOPPED, LOCKED, SENSITIVE, REFUSED, DENIED, STUCK, LIMIT, FAILED, NOT_ALLOWED }

/** [reason] is [message] without the list of what was done: Vigil's own words, fit to be said aloud. */
data class LoopResult(val end: End, val message: String, val confirmed: Int = 0, val reason: String = message)

/** How far one run may go. The advanced brain plans further and gets more room to recover. */
data class Limits(val steps: Int, val failures: Int, val replans: Int, val named: Boolean = false) {
    companion object {
        val SMALL = Limits(steps = 15, failures = 3, replans = 0)
        // Screen control itself ends a task after 30 steps, so more would be a promise it cannot keep.
        val ADVANCED = Limits(steps = 30, failures = 5, replans = 3)
        /** Smart or Max on this phone. [named] tells the planner what each past step pressed. */
        val PHONE = Limits(steps = 30, failures = 4, replans = 2, named = true)
    }
}

/**
 * Read the screen, plan one step, check it, ask if needed, do it, look again. [allowed] is false in an edition that may not
 * control the screen. [scripted] steps come from the rules, so the first one that fails ends the run.
 */
class AgentLoop(
    private val driver: ScreenDriver,
    private val planner: Planner,
    private val host: LoopHost,
    private val allowed: Boolean,
    private val scripted: Boolean = false,
    private val limits: Limits = Limits.SMALL,
    private val reviewSteps: Boolean = false,
) {
    fun describe(step: AgentStep, state: ScreenState?): String {
        fun label(id: Int) = state?.nodes?.firstOrNull { it.id == id }?.text?.take(60)?.ifBlank { null }?.let { "“$it”" } ?: t("an item")
        return when (step) {
            is AgentStep.OpenApp -> t("Open") + " " + step.name
            is AgentStep.OpenUrl -> t("Open") + " " + step.url.take(120)
            is AgentStep.Tap -> t("Tap") + " " + label(step.id)
            is AgentStep.Type -> t("Type") + " “" + step.text.take(60) + "” " + t("into") + " " + label(step.id)
            is AgentStep.Scroll -> t(if (step.down) "Scroll down" else "Scroll up")
            AgentStep.Back -> t("Go back")
            AgentStep.Home -> t("Go to the home screen")
            is AgentStep.Toggle -> t(if (step.on) "Turn on" else "Turn off") + " " + t(step.setting.replace('_', ' '))
            is AgentStep.Level -> t("Set") + " " + t(step.kind) + " " + step.percent + "%"
            AgentStep.Wait -> t("Wait")
            is AgentStep.Ask -> t("Ask")
            is AgentStep.Done -> t("Finish")
        }
    }

    suspend fun run(goal: String): LoopResult {
        var confirmed = 0
        // What did happen, so a task that ends early says where it got to.
        val did = ArrayList<String>()
        val notDone = ArrayList<String>()
        fun end(e: End, message: String): LoopResult {
            val told = if (scripted || did.isEmpty() || e == End.DONE || e == End.ASK) message
                else message + " " + t("Done before that:") + " " + did.takeLast(6).joinToString("; ") + "."
            host.log(told)
            return LoopResult(e, told, confirmed, message)
        }
        if (!allowed) return end(End.NOT_ALLOWED, t("This edition of ShieldLark cannot control the screen."))
        if (!driver.ready()) return end(End.NOT_ALLOWED, t("Screen control is off. Turn on ShieldLark under Accessibility in Android settings."))
        Understand.refusal(goal)?.let { return end(End.REFUSED, t(it)) }

        val history = ArrayList<String>()
        val seen = HashMap<String, Int>()
        var memory = Memory()
        var failures = 0
        var replans = 0
        var waits = 0
        var done = 0
        var lastFailed = false
        val approved = HashSet<Asks.Kind>()
        fun halted(): LoopResult? = when {
            host.stopped() -> end(End.STOPPED, t("Stopped."))
            host.locked() -> end(End.LOCKED, t("The screen is locked, so I stopped."))
            else -> null
        }

        while (done < limits.steps) {
            halted()?.let { return it }
            val state = driver.read()
            if (AgentSafety.sensitive(state)) return end(End.SENSITIVE, t("This is a banking, payment, password or security screen. I do not act there."))
            var planned = planner.next(goal, state, history, memory)
            // One lost connection is not the end of a long task.
            if (planned is Planned.Cannot && !scripted && limits.replans > 0) {
                halted()?.let { return it }
                host.settle()
                planned = planner.next(goal, state, history, memory)
            }
            halted()?.let { return it }
            val next = when (planned) {
                is Planned.Cannot -> return end(End.FAILED, planned.why)
                is Planned.Next -> planned
            }
            memory = memory.update(next.plan, next.note)
            if (next.plan != null) host.progress(memory)
            var step = next.step
            when (step) {
                is AgentStep.Ask -> return end(End.ASK, step.question)
                is AgentStep.Done -> return if (notDone.isNotEmpty()) end(End.FAILED, buildString {
                    if (did.isNotEmpty()) append(t("Done:")).append(' ').append(did.joinToString("; ")).append(". ")
                    append(t("Not done:")).append(' ').append(notDone.joinToString("; "))
                }) else if (!scripted && lastFailed) end(End.FAILED, t("The last step did not work, so I cannot say this is finished.") + " " + step.summary)
                else end(End.DONE, when {
                    scripted -> t("Done. The phone confirmed each step above.")
                    confirmed == 0 -> t("Nothing was changed on the phone.") + " " + step.summary
                    else -> t("The assistant reports (check the screen):") + " " + step.summary
                }.trim())
                else -> Unit
            }
            done++
            AgentSafety.refusal(step, state)?.let { return end(End.REFUSED, it) }

            val print = AgentSafety.fingerprint(state)
            waits = if (step == AgentStep.Wait) waits + 1 else 0
            if (!scripted) {
                val times = seen.merge("$step@$print", 1, Int::plus)!!
                if (times > 2 || waits > 3) {
                    if (replans++ >= limits.replans) return end(End.STUCK, t("I was repeating the same step, so I stopped."))
                    history += "$step not done: you are repeating yourself. Make a different plan."
                    host.tell(t("That is not working, so I am trying another way."))
                    waits = 0
                    continue
                }
            }

            val pressed = driver.pressed(step, state)
            val page = state?.nodes?.joinToString(" ") { it.text }.orEmpty()
            // The owner chose what they want to be asked about, and their own request may already have said yes.
            val reason = driver.needsConfirm(step, state) ?: AgentSafety.confirm(step, state, goal)
            val needs = if (reviewSteps && step != AgentStep.Wait) {
                val context = if (step is AgentStep.Tap || step is AgentStep.Type || step is AgentStep.Scroll)
                    state?.app?.let { " in $it" }.orEmpty() else ""
                val description = when (step) {
                    is AgentStep.Type -> "Type “${step.text}”" + context
                    is AgentStep.OpenUrl -> "Open " + step.url
                    is AgentStep.Tap -> step.id.let { id -> "Tap “" + state?.nodes?.firstOrNull { it.id == id }?.text.orEmpty() + "”" + context }
                    else -> describe(step,state) + context
                }
                listOfNotNull(description,reason).distinct().joinToString("\n")
            } else reason?.takeUnless { Asks.now.answered(step, pressed, page, goal, approved) }
            var current = state
            if (needs != null) {
                host.log(if (reviewSteps) t("Waiting for your tap.") else t("Waiting for your tap:") + " " + needs)
                host.tell(t("I need your tap to go on."))
                if (!host.approve(needs)) return end(if (host.stopped()) End.STOPPED else End.DENIED, t("Not approved, so nothing more was done."))
                approved += pressed.flatMap { Asks.kinds(it, page) }
                halted()?.let { return it }
                // The screen may have moved on while the person was reading. Only the very thing they approved is done.
                current = driver.read()
                val again = if (reviewSteps && (step is AgentStep.Tap || step is AgentStep.Type || step is AgentStep.Scroll) &&
                    (current == null || state == null || current.pkg != state.pkg || current.nodes != state.nodes)) null
                    else retarget(step, state, current)
                if (again == null) {
                    host.log(t("The screen changed, so that step was not done."))
                    if (scripted || reviewSteps) return end(End.FAILED, t("The screen changed, so that step was not done."))
                    history += "$step not done: the screen changed"
                    lastFailed = true
                    continue
                }
                step = again
                AgentSafety.refusal(step, current)?.let { return end(End.REFUSED, it) }
            }

            halted()?.let { return it }
            val words = if (reviewSteps && step is AgentStep.Type) t("Type in the approved field") else describe(step, current)
            host.log(words)
            if (!scripted && step != AgentStep.Wait) host.tell(t("Step") + " " + done)
            // With names, the planner can tell later what it pressed. Typed words are left out.
            val did1 = if (limits.named && step !is AgentStep.Type) "$step ($words)" else "$step"
            var result = if (step == AgentStep.Wait) StepResult(true, "") else driver.perform(step, current)
            host.settle()
            // A switch or a level can be asked for twice without harm, so a scripted one gets a second try.
            val harmless = step is AgentStep.Toggle || step is AgentStep.Level
            if (!result.ok && scripted && !reviewSteps && harmless && halted() == null) {
                result = driver.perform(step, driver.read())
                host.settle()
            }
            lastFailed = !result.ok
            if (result.ok) {
                failures = 0
                if (step != AgentStep.Wait) { confirmed++; did += words }
                // A tap that changed nothing is said as such, so nobody (and no planner) takes it for done.
                val unchanged = step is AgentStep.Tap && AgentSafety.fingerprint(driver.read()) == AgentSafety.fingerprint(current)
                history += "$did1 " + if (unchanged) "done, screen did not change" else "done"
                if (result.message.isNotBlank()) host.log("  " + result.message.take(160))
                if (unchanged && reviewSteps) return end(End.FAILED, t("The screen did not change. I cannot confirm the result."))
                if (unchanged) host.log("  " + t("The screen did not change."))
            } else {
                failures++
                history += "$did1 failed: ${result.message.take(100)}"
                host.log("  " + t("Did not work:") + " " + result.message.take(160))
                // One switch failing says nothing about the next, so those go on and are reported together.
                if (scripted && harmless) { notDone += "$words (${result.message.take(120)})"; halted()?.let { return it }; continue }
                if (scripted) return end(End.FAILED, t("Did not work:") + " " + words + ". " + result.message.take(160))
                if (failures >= limits.failures) {
                    if (scripted || !limits.named || replans++ >= limits.replans)
                        return end(End.STUCK, t("Several steps in a row did not work, so I stopped."))
                    history += "Several steps failed. Make a different plan: go back, open the app again, or ask the owner."
                    host.tell(t("That is not working, so I am trying another way."))
                    failures = 0
                }
            }
        }
        return end(End.LIMIT, t("I reached the step limit and stopped."))
    }

    /** The approved step on the screen as it is now, or null when that exact target is gone. */
    private fun retarget(step: AgentStep, before: ScreenState?, now: ScreenState?): AgentStep? {
        if (AgentSafety.sensitive(now)) return null
        val id = when (step) {
            is AgentStep.Tap -> step.id
            is AgentStep.Type -> step.id
            else -> return step
        }
        val old = before?.nodes?.firstOrNull { it.id == id } ?: return null
        if (now == null || now.pkg != before.pkg) return null
        // A button that says the same on a screen that now shows another amount, name or message is not what was approved.
        fun words(s: ScreenState) = s.nodes.map { it.text }.filterNot { CLOCKLIKE.matches(it.trim()) }
        if (words(before) != words(now)) return null
        fun same(n: ScreenNode) = n.text == old.text && n.role == old.role && n.editable == old.editable
        val target = now.nodes.firstOrNull { it.id == id && same(it) } ?: now.nodes.singleOrNull(::same) ?: return null
        return if (step is AgentStep.Tap) AgentStep.Tap(target.id) else (step as AgentStep.Type).copy(id = target.id)
    }

    private companion object {
        /** A clock or a battery level changes by itself. */
        val CLOCKLIKE = Regex("(?i)\\d{1,2}:\\d{2}( ?[ap]m)?|\\d{1,3}%")
    }
}
