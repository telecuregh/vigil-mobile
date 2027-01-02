package app.vigil.security.ai.features

import android.content.Context
import app.vigil.security.ai.Answer
import app.vigil.security.ai.FeatureGuide
import app.vigil.security.ai.LocalLlm
import app.vigil.security.ai.PersonalAi
import app.vigil.security.ai.phone.ActionKind
import app.vigil.security.ai.phone.PhoneAction
import app.vigil.security.core.CrashReporter
import app.vigil.security.core.EventLog
import app.vigil.security.core.FeatureHealth
import app.vigil.security.i18n.tr
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import kotlinx.serialization.json.*

/** The assistant's hand on every Vigil feature: how it stands, its switches, and the checks it can run. */
internal object FeatureBrain {
    const val SOURCE = "ShieldLark features"

    /** Everything that can be asked for by name. */
    val names: List<FeatureWords.Name> by lazy {
        val guide = FeatureGuide.tools.associateBy { it.route }
        buildList {
            FeatureGuide.tools.forEach { t -> t.aliases.forEach { add(FeatureWords.Name(FeatureWords.key(it), t.route, "", FeatureWords.Kind.FEATURE)) } }
            FeatureLinks.all.filter { it.route in guide }.forEach { f ->
                f.names.forEach { add(FeatureWords.Name(FeatureWords.key(it), f.route, "", FeatureWords.Kind.FEATURE)) }
                f.switches.forEach { s -> (s.names + s.label).forEach { add(FeatureWords.Name(FeatureWords.key(it), f.route, s.key, FeatureWords.Kind.SWITCH)) } }
                f.actions.forEach { a -> (a.names + a.label).forEach { add(FeatureWords.Name(FeatureWords.key(it), f.route, a.key, FeatureWords.Kind.ACTION)) } }
            }
        }.distinct()
    }

    fun ask(said: String): FeatureWords.Ask? = FeatureWords.parse(said, names)

    private fun say(text: String, route: String?, action: PhoneAction? = null, outside: Boolean = false, spoken: String = text) =
        Answer(SOURCE, text, route = route, verbatim = true, action = action, quoted = outside, spoken = spoken)

    /** [sure] is false when a model guessed what was meant: then a switch waits for the person's tap. */
    suspend fun run(ctx: Context, a: FeatureWords.Ask, sure: Boolean = true): Answer = withContext(Dispatchers.IO) {
        val f = FeatureLinks.of(a.route)
        val s = f?.switches?.firstOrNull { it.key == a.key }
        try {
            when (a.verb) {
                FeatureWords.Verb.STATUS -> status(ctx, a.route)
                FeatureWords.Verb.RUN -> {
                    val job = f?.actions?.firstOrNull { it.key == a.key } ?: return@withContext status(ctx, a.route)
                    told(job.run(ctx), a.route)
                }
                FeatureWords.Verb.ON -> when {
                    s == null -> status(ctx, a.route)
                    s.on(ctx) -> say(tr(s.label) + ": " + tr("already on."), a.route)
                    sure -> told(turnOn(ctx, a.route, a.key), a.route)
                    else -> say(tr("Check this, then tap the button.") + "\n\n" + tr("Turn on") + ": " + tr(s.label), a.route,
                        PhoneAction(ActionKind.FEATURE_ON, tr("Turn on") + " " + tr(s.label), app = a.route, target = a.key))
                }
                FeatureWords.Verb.OFF -> when {
                    s == null -> status(ctx, a.route)
                    !s.on(ctx) -> say(tr(s.label) + ": " + tr("already off."), a.route)
                    // Protection only goes off by the person's own tap, on the screen that asks who is behind it.
                    s.turnOff == null || !sure -> say(tr("Turning protection off takes your own tap. Nothing was changed."), a.route,
                        offScreen(a.route, a.key).let { PhoneAction(ActionKind.OWN_TAP, tr("Open") + " " + tr(name(it)), app = it) })
                    else -> told(s.turnOff.invoke(ctx).let { o -> if (o is Outcome.Done && s.on(ctx)) Outcome.Cannot("That did not work. Nothing was confirmed.") else o }, a.route)
                }
            }
        } catch (e: kotlinx.coroutines.CancellationException) { throw e }
        catch (e: Exception) { CrashReporter.recordCaught("FeatureBrain", e); say(tr("ShieldLark could not do that on this phone."), a.route) }
    }

    /** Where the switch that turns it off really is: a few features have theirs only in Settings. */
    private fun offScreen(route: String, key: String) = if (route == "ai_gateway" || (route == "privacy" && key == "overlay") || (route == "links" && key == "screen")) "settings" else route

    /** The person tapped the button. What came of it is said, and the screen opens when they are needed there. */
    suspend fun tappedOn(ctx: Context, route: String, key: String): Answer = withContext(Dispatchers.IO) {
        val a = told(turnOn(ctx, route, key), route)
        if (a.action?.kind == ActionKind.OPEN_SCREEN) a.copy(runNow = true) else a
    }

    /** Also called for the person's tap on the button. "Done" only when the switch really reads as on afterwards. */
    fun turnOn(ctx: Context, route: String, key: String): Outcome {
        val s = FeatureLinks.of(route)?.switches?.firstOrNull { it.key == key } ?: return Outcome.Cannot("ShieldLark has no switch called that.")
        val o = s.turnOn(ctx)
        return if (o is Outcome.Done && !s.on(ctx)) Outcome.NeedsYou("Finish turning it on here.", route) else o
    }

    private fun told(o: Outcome, route: String): Answer = when (o) {
        is Outcome.Done -> say(tr(o.text), route)
        is Outcome.NeedsYou -> say(tr(o.text), o.route, PhoneAction(ActionKind.OPEN_SCREEN, tr("Open") + " " + tr(name(o.route)), app = o.route))
        is Outcome.Cannot -> say(tr(o.text), o.route ?: route)
    }

    private fun name(route: String) = FeatureGuide.tools.firstOrNull { it.route == route }?.name ?: route

    private fun facts(ctx: Context, f: FeatureLink?) = f?.let { runCatching { it.facts(ctx) }.onFailure { e -> CrashReporter.recordCaught("FeatureBrain.facts", e) }.getOrNull() }.orEmpty()
    private fun state(ctx: Context, route: String): FeatureHealth.Item? = runCatching { FeatureHealth.routeStatus(PersonalAi.health(ctx).filter { it.route == route }) }.getOrNull()
    private fun switchOn(ctx: Context, s: FeatureSwitch) = runCatching { s.on(ctx) }.getOrDefault(false)

    private fun status(ctx: Context, route: String): Answer {
        val f = FeatureLinks.of(route)
        val item = state(ctx, route)
        val facts = facts(ctx, f)
        val lines = ArrayList<String>()
        lines += tr(name(route)) + (item?.let { " · " + tr(PersonalAi.label(it.state)) } ?: "")
        item?.detail?.takeIf { it.isNotBlank() }?.let { lines += tr(it) }
        facts.forEach { lines += "• " + tr(it.text) }
        if (item?.state != FeatureHealth.State.REQUIRES_LICENSE) {
            f?.switches?.forEach { lines += "• " + tr(it.label) + ": " + tr(if (switchOn(ctx, it)) "On" else "Off") }
            FeatureGuide.alertSummary(route, EventLog.current(), System.currentTimeMillis())?.let { lines += tr(it) }
        }
        val can = f?.actions?.map { "“" + tr(it.label) + "”" }.orEmpty()
        if (can.isNotEmpty()) lines += "\n" + tr("You can say:") + " " + can.joinToString(", ")
        if (lines.size == 1) FeatureGuide.tools.firstOrNull { it.route == route }?.let { lines += tr(it.help) }
        return say(lines.joinToString("\n"), route, outside = facts.any { it.outside }, spoken = lines.take(2).joinToString(". "))
    }

    // ── For the model ────────────────────────────────────────────────

    /** What the model may read about one feature: Vigil's own words, states and numbers, never a name or text from outside. */
    fun forModel(ctx: Context, wanted: String): String {
        val k = FeatureWords.key(wanted)
        val route = names.firstOrNull { it.words == k }?.route ?: names.firstOrNull { k.length > 3 && (k in it.words || (it.words.length > 3 && it.words in k)) }?.route
            ?: return buildJsonObject { put("error", "ShieldLark has no feature called that.") }.toString()
        val f = FeatureLinks.of(route)
        val tool = FeatureGuide.tools.firstOrNull { it.route == route }
        return buildJsonObject {
            put("feature", name(route))
            tool?.let { put("what", it.help.take(300)) }
            state(ctx, route)?.let { put("state", PersonalAi.label(it.state)) }
            putJsonArray("now") { facts(ctx, f).filter { !it.outside }.take(8).forEach { add(JsonPrimitive(it.text.take(160))) } }
            putJsonObject("switches") { f?.switches?.take(12)?.forEach { put(it.label, if (switchOn(ctx, it)) "on" else "off") } }
            putJsonArray("person_can_say") { f?.actions?.take(6)?.forEach { add(JsonPrimitive(it.label)) }; f?.switches?.take(4)?.forEach { add(JsonPrimitive("turn on ${it.label}")) } }
        }.toString()
    }

    /**
     * An order about Vigil in words the rules did not know. The on-phone model picks from the nearest real names, or none.
     * It cannot make one up, and anything it picks that changes something still waits for the person's tap.
     */
    suspend fun guess(ctx: Context, said: String): Answer? = withContext(Dispatchers.IO) {
        val near = FeatureWords.candidates(said, names)
        if (near.isEmpty() || !LocalLlm.strongPlanner(ctx)) return@withContext null
        fun label(n: FeatureWords.Name): String {
            val f = FeatureLinks.of(n.route)
            return when (n.kind) {
                FeatureWords.Kind.SWITCH -> "switch: " + (f?.switches?.firstOrNull { it.key == n.key }?.label ?: n.words)
                FeatureWords.Kind.ACTION -> "do now: " + (f?.actions?.firstOrNull { it.key == n.key }?.label ?: n.words)
                FeatureWords.Kind.FEATURE -> "show how it stands: " + name(n.route)
            }
        }
        val system = "Match a phone owner's order to one item of the LIST from the security app ShieldLark. Reply with JSON only: {\"item\":2,\"want\":\"on\"}. " +
            "want is on, off, run or status. Use item 0 when none clearly fits, or when it is a question or chat and not an order about the app."
        val schema = """{"type":"object","properties":{"item":{"type":"integer"},"want":{"enum":["on","off","run","status"]}},"required":["item","want"],"additionalProperties":false}"""
        val reply = LocalLlm.judge(ctx, { system }, schema, listOf("LIST:\n" + near.mapIndexed { i, n -> "${i + 1}. ${label(n)}" }.joinToString("\n") + "\nORDER: " + said.take(160))) ?: return@withContext null
        val o = runCatching { Json.parseToJsonElement(reply.substring(reply.indexOf('{'), reply.lastIndexOf('}') + 1)).jsonObject }.getOrNull() ?: return@withContext null
        val n = near.getOrNull(((o["item"] as? JsonPrimitive)?.intOrNull ?: 0) - 1) ?: return@withContext null
        val verb = when (n.kind) {
            FeatureWords.Kind.FEATURE -> FeatureWords.Verb.STATUS
            FeatureWords.Kind.ACTION -> FeatureWords.Verb.RUN
            FeatureWords.Kind.SWITCH -> when ((o["want"] as? JsonPrimitive)?.content) { "on" -> FeatureWords.Verb.ON; "off" -> FeatureWords.Verb.OFF; else -> FeatureWords.Verb.STATUS }
        }
        run(ctx, FeatureWords.Ask(verb, n.route, n.key), sure = false)
    }
}
