package app.vigil.security.agent

/** Match the owner's app name against this phone's launcher, never a generated package name. */
internal data class AppInstructions(val app: String, val task: String) {
    data class Move(val label: String, val desired: Boolean? = null, val scrollDown: Boolean? = null)
    private val separator = Regex("""(?i)\s*(?:,\s*(?:and )?(?:then )?|\s+(?:and then|then|and)\s+)(?=tap |press |click |select |choose |scroll |turn |switch |enable |disable )""")
    fun moves(): List<Move>? {
        val parts = task.split(separator)
        if (parts.size !in 1..10) return null
        return parts.map { part ->
            val s = part.trim()
            val tap = Regex("(?i)(?:tap|press|click|select|choose) (?:on )?(.{1,64})").matchEntire(s)
            val toggle = Regex("(?i)(?:turn |switch )?(on|off|enable|disable) (.{1,64})").matchEntire(s)
            val suffix = Regex("(?i)(?:turn|switch) (.{1,64}) (on|off)").matchEntire(s)
            when {
                tap != null -> Move(tap.groupValues[1].trim(' ', '"','“','”'))
                toggle != null -> Move(toggle.groupValues[2],toggle.groupValues[1].lowercase() in setOf("on","enable"))
                suffix != null -> Move(suffix.groupValues[1],suffix.groupValues[2].equals("on",true))
                s.equals("scroll down",true) -> Move(s, scrollDown=true)
                s.equals("scroll up",true) -> Move(s, scrollDown=false)
                else -> return null
            }.also { if (it.label.isBlank()) return null }
        }
    }

    companion object {
        private val start = Regex("""(?i)^(in|inside|using|use|open|launch|go to) (?:the |my )?(.+)$""")
        private val join = Regex("""(?i)^(?: app)?(?:,\s*(?:and )?(?:then )?| (?:and then|then|and|to) |: *| +)(.+)$""")
        private val order = Regex("""(?i)^(?:tap|press|click|choose|select|scroll|turn|switch|enable|disable|set|change|find|search|show|sort|filter|create|make|rename|move|add|edit|update|start|play|pause|save|organize|organise|read|check|look|list|summari[sz]e|draft|pin|mute|unmute|mark|schedule|adjust|navigate|go|open)\b""")
        private val negative = Regex("""(?i)^(?:don'?t|do not|never|avoid|stop|cancel|why|what|how|when|can i|is it|should i)\b""")

        fun parse(raw: String, apps: Set<String>): AppInstructions? {
            if (raw.length !in 5..400 || '\n' in raw || '\r' in raw || "://" in raw) return null
            val text = Understand.clean(raw)
            val m = start.matchEntire(text) ?: return null
            val rest = m.groupValues[2]
            val app = apps.filter { it.length in 2..60 && rest.startsWith(it,true) &&
                rest.getOrNull(it.length) in listOf(' ', ',', ':') }.maxByOrNull { it.length } ?: return null
            val tail = rest.drop(app.length)
            val task = join.matchEntire(tail)?.groupValues?.get(1)?.trim() ?: return null
            if (task.isEmpty() || negative.containsMatchIn(task) || AgentSafety.sensitiveApp("",app)) return null
            val directive = AppInstructions(app,task)
            val verb = m.groupValues[1].lowercase()
            if (verb in setOf("open","launch","go to") && directive.moves() == null) return null
            if (!order.containsMatchIn(task) && !(verb=="use" && tail.startsWith(" to ",true))) return null
            return directive
        }
    }
}

/** Resolve labels again after each transition. An expected switch state is verified on the next frame. */
internal class AppPathPlanner(private val app: String, private val moves: List<AppInstructions.Move>): Planner {
    private var index = -1
    private var pkg: String? = null
    private var pending: AppInstructions.Move? = null
    private var prior: Int? = null

    override suspend fun next(goal: String, screen: ScreenState?, history: List<String>, memory: Memory): Planned {
        if (index < 0) {
            index = 0
            return Planned.Next(AgentStep.OpenApp(app))
        }
        if (screen == null || screen.sensitive || !screen.app.equals(app,true) || (pkg != null && pkg != screen.pkg))
            return Planned.Cannot("I can't verify that $app is still in front. I stopped.")
        pkg = screen.pkg
        fun matches(label: String) = screen.nodes.filter { it.text.trim().equals(label.trim(),true) }
        pending?.let { old ->
            if (old.desired != null && matches(old.label).singleOrNull()?.checked != old.desired)
                return Planned.Cannot("I couldn't verify the switch changed. Please check it in $app.")
            if (old.desired == null && prior == AgentSafety.fingerprint(screen))
                return Planned.Cannot("The screen didn't change. I stopped instead of repeating that step.")
            pending = null
        }
        while (index < moves.size) {
            val move = moves[index++]
            prior = AgentSafety.fingerprint(screen)
            val step = if (move.scrollDown != null) AgentStep.Scroll(move.scrollDown) else {
                val found = matches(move.label)
                if (found.size != 1) return Planned.Cannot(if (found.isEmpty())
                    "I couldn't find “${move.label}” on this screen." else "There are several items called “${move.label}”. Please choose one yourself.")
                val node = found.single()
                if (node.editable || !node.clickable) return Planned.Cannot("That label isn't a selectable control.")
                if (move.desired != null) {
                    if (node.checked == null) return Planned.Cannot("I can't read the state of that switch.")
                    if (node.checked == move.desired) continue
                }
                AgentStep.Tap(node.id)
            }
            pending = move
            return Planned.Next(step)
        }
        return Planned.Next(AgentStep.Done("The requested screen steps are complete."))
    }
}

/** A free-form request in one app uses only its live, non-sensitive controls and the on-device planner. */
internal class ScopedAppPlanner(private val instruction: AppInstructions, private val local: Planner): Planner {
    private var started = false
    private var pkg: String? = null

    override suspend fun next(goal: String, screen: ScreenState?, history: List<String>, memory: Memory): Planned {
        if (!started) {
            started = true
            return Planned.Next(AgentStep.OpenApp(instruction.app))
        }
        if (screen == null || AgentSafety.sensitive(screen) || !screen.app.equals(instruction.app,true) ||
            (pkg != null && pkg != screen.pkg)) return Planned.Cannot("I stopped because the requested app isn't in front.")
        pkg = screen.pkg
        val plan = local.next("Stay inside ${instruction.app}. ${instruction.task}", screen, history, memory)
        if (plan !is Planned.Next) return plan
        return when (plan.step) {
            is AgentStep.Tap, is AgentStep.Type, is AgentStep.Scroll, AgentStep.Wait,
            is AgentStep.Ask, is AgentStep.Done -> plan
            else -> Planned.Cannot("That step goes outside the requested app. Ask for it separately.")
        }
    }
}
