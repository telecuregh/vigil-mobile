package app.vigil.security.agent

import kotlinx.serialization.json.*

/*
 * What goes to and comes from the owner's server for the advanced brain. Everything sent is redacted here before it
 * leaves the phone; everything received is checked here as strictly as a reply from the on-phone model.
 */
object BrainWire {
    fun request(goal: String, screen: ScreenState?, history: List<String>, memory: Memory, redactor: Redactor): String = buildJsonObject {
        put("goal", redactor.goal(goal).take(2000))
        // Vigil's own screen holds the chat and the person's records: it is never sent.
        val s = redactor.screen(screen?.takeUnless { it.pkg.startsWith("app.vigil.security") })
        if (s != null) putJsonObject("screen") {
            put("app", s.app.take(60)); put("pkg", s.pkg.take(120))
            putJsonArray("nodes") {
                s.nodes.filter { it.text.isNotBlank() || it.clickable || it.editable || it.scrollable }.take(150).forEach { n ->
                    addJsonObject {
                        put("id", n.id); put("role", n.role.take(30)); put("text", n.text.take(300))
                        if (n.clickable) put("clickable", true)
                        if (n.editable) put("editable", true)
                        if (n.scrollable) put("scrollable", true)
                        n.checked?.let { put("checked", it) }
                    }
                }
            }
        }
        // Steps and notes can quote screens and typed text, so they are scrubbed like a screen.
        putJsonArray("history") { history.takeLast(16).forEach { add(Redactor.scrub(it).take(200)) } }
        putJsonArray("plan") { memory.plan.forEach { p -> addJsonObject { put("task", Redactor.scrub(p.task).take(200)); put("done", p.done) } } }
        putJsonArray("notes") { memory.notes.forEach { add(Redactor.scrub(it).take(500)) } }
    }.toString()

    private fun obj(body: String?) = body?.let { runCatching { Json.parseToJsonElement(it) as? JsonObject }.getOrNull() }
    private fun JsonElement?.text(max: Int) = (this as? JsonPrimitive)?.takeIf { it.isString }?.content?.takeIf { it.isNotBlank() }?.take(max)

    fun reply(body: String?, redactor: Redactor): Planned.Next? {
        val o = obj(body) ?: return null
        val step = (o["step"] as? JsonObject)?.let(StepParser::step) ?: return null
        val plan = (o["plan"] as? JsonArray)?.mapNotNull { e ->
            val p = e as? JsonObject ?: return@mapNotNull null
            p["task"].text(200)?.let { SubTask(redactor.back(it), (p["done"] as? JsonPrimitive)?.booleanOrNull == true) }
        }?.take(12)?.takeIf { it.isNotEmpty() }
        return Planned.Next(redactor.restore(step), plan, o["note"].text(500))
    }

    /** A question's reply: words to show, or [task] true when the person asked for something to be done on the phone. */
    data class Answered(val task: Boolean, val answer: String)

    fun question(question: String, turns: List<Pair<Boolean, String>>, redactor: Redactor): String = buildJsonObject {
        put("question", redactor.goal(question).take(2000))
        putJsonArray("history") { turns.takeLast(8).forEach { (user, t) -> addJsonObject { put("role", if (user) "user" else "assistant"); put("text", Redactor.scrub(t).take(1500)) } } }
    }.toString()

    fun answered(body: String?, redactor: Redactor): Answered? {
        val o = obj(body) ?: return null
        return when (o["type"].text(10)) {
            "task" -> Answered(true, "")
            "answer" -> o["answer"].text(12_000)?.let { Answered(false, redactor.back(it)) }
            else -> null
        }
    }
}
