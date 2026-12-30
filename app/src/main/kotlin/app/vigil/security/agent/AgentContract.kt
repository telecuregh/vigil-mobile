package app.vigil.security.agent

/** Contract between screen control (CONTROL builder) and planning (BRAIN builder). Do not change signatures without saying so in your report. */
data class ScreenNode(val id: Int, val role: String, val text: String, val clickable: Boolean, val editable: Boolean, val scrollable: Boolean, val checked: Boolean?)

/** [sensitive] = banking, payment, password, authenticator or security screen: [nodes] must then be empty and no step may act there. */
data class ScreenState(val pkg: String, val app: String, val nodes: List<ScreenNode>, val sensitive: Boolean)

sealed class AgentStep {
    data class OpenApp(val name: String) : AgentStep()
    data class OpenUrl(val url: String) : AgentStep()
    data class Tap(val id: Int) : AgentStep()
    data class Type(val id: Int, val text: String) : AgentStep()
    data class Scroll(val down: Boolean) : AgentStep()
    data object Back : AgentStep()
    data object Home : AgentStep()
    /** setting: wifi, bluetooth, mobile_data, airplane, location, hotspot, flashlight, dnd, auto_rotate, dark_mode, battery_saver */
    data class Toggle(val setting: String, val on: Boolean) : AgentStep()
    /** kind: media, ring, brightness. percent 0..100 */
    data class Level(val kind: String, val percent: Int) : AgentStep()
    data object Wait : AgentStep()
    data class Ask(val question: String) : AgentStep()
    data class Done(val summary: String) : AgentStep()
}

data class StepResult(val ok: Boolean, val message: String)

interface ScreenDriver {
    /** Every word a tap on [step] answers to: the thing's own and those of what is pressed with it. */
    fun pressed(step: AgentStep, state: ScreenState?): List<String> =
        if (step is AgentStep.Tap) listOf(state?.nodes?.firstOrNull { it.id == step.id }?.text.orEmpty()) else emptyList()

    /** Accessibility access is on and this edition allows control. */
    fun ready(): Boolean
    suspend fun read(): ScreenState?
    /** Performs one step. Must itself refuse steps on sensitive screens. Ask and Done are never passed here. */
    suspend fun perform(step: AgentStep, state: ScreenState?): StepResult
    /** Non-null = the person must tap to approve first; the text says what will happen. */
    fun needsConfirm(step: AgentStep, state: ScreenState?): String?
}
