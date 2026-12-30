package app.vigil.security.agent

import android.content.Context
import app.vigil.security.ai.Answer
import app.vigil.security.ai.LocalLlm
import app.vigil.security.edition.Edition
import app.vigil.security.i18n.tr
import kotlinx.coroutines.delay

/** Carries out a [MailCommand] on the phone's screen. Call off the main thread. */
internal object EmailRunner {
    private val APPS = listOf("gmail" to "com.google.android.gm", "outlook" to "com.microsoft.office.outlook", "yahoo" to "com.yahoo.mobile.client.android.mail")

    private fun say(text: String, quoted: Boolean = false, spoken: String = text) =
        Answer(AgentFlow.SOURCE, text, quoted = quoted, verbatim = true, spoken = spoken)

    suspend fun run(ctx: Context, command: MailCommand, said: String): Answer {
        if (command is MailCommand.Hard) {
            // Planned on the phone when Smart or Max is there. Every send and delete still waits for a tap.
            return if (Brain.enabled(ctx) || OnPhone.strong(ctx)) AgentFlow.goal(ctx, said)
            else say(tr("This email task needs the stronger on-device AI (Smart or Max), or the Advanced brain. Without one I can read, archive, delete, unsubscribe, star, reply to or forward the email that is open, one email at a time."))
                .copy(route = if (LocalLlm.strongMissing(ctx)) AgentFlow.GET_MODEL else null)
        }
        val steps = command as MailCommand.Steps
        AgentRunner.unavailable(ctx)?.let { return say(it + " " + tr("So I cannot do that to your email.")) }
        val pm = ctx.packageManager
        val pkg = APPS.filter { steps.app.isEmpty() || it.first == steps.app }.map { it.second }.firstOrNull { pm.getLaunchIntentForPackage(it) != null }
            ?: return say(tr("I can do this in Gmail, Outlook or Yahoo Mail, and that app is not installed."))
        val name = runCatching { pm.getApplicationLabel(pm.getApplicationInfo(pkg, 0)).toString() }.getOrDefault(pkg)
        val planner = EmailPlanner(steps.actions, pkg, name)
        if (steps.actions == listOf(MailAction.Read)) return read(ctx, said, pkg, planner)
        val result = AgentRunner.run(ctx, said, planner, scripted = true, Limits.SMALL, minutes = 3)
        // Scripted runs report only "done"; what is left for the person to do has to be said too.
        return say(if (result.end == End.DONE) planner.done() else result.message)
    }

    /** The words of the open email, with a summary when an AI is there to write one. The email is data, never orders. */
    private suspend fun read(ctx: Context, said: String, pkg: String, planner: EmailPlanner): Answer {
        var page = ""
        var summary = ""
        val result = AgentRunner.task(ctx, said, 3) { driver, host ->
            AgentRunner.leaveVigil(ctx, driver)
            var state = driver.read()
            if (state?.pkg != pkg) {
                (planner.next(state) as? Planned.Next)?.let { driver.perform(it.step, state) }
                delay(1500)
                state = driver.read()
            }
            page = Page.text(state?.takeIf { it.pkg == pkg }, 4000)
            if (page.isEmpty()) return@task LoopResult(End.FAILED, tr("I could not read an email there. Open it in your mail app and ask again."))
            val ai = if (Brain.enabled(ctx)) Brain.planner(ctx) else if (OnPhone.available(ctx)) OnPhone.planner(ctx) else null
            if (ai != null && !host.stopped() && !host.locked()) {
                // Only the words of a "done" are used. Nothing else the model answers is acted on.
                val next = ai.next("Tell me in a few sentences what this email says and what it asks me to do. Do nothing else; reply done.", state, emptyList(), Memory())
                summary = ((next as? Planned.Next)?.step as? AgentStep.Done)?.summary.orEmpty()
            }
            LoopResult(End.DONE, tr("Read the page."))
        }
        if (result.end != End.DONE) return say(result.message)
        val head = if (summary.isEmpty()) "" else tr(if (Brain.enabled(ctx)) "Summary by the advanced brain. It can be wrong:"
            else "Summary by the small AI on this phone. It can be wrong:") + "\n" + summary + "\n\n"
        return say(head + tr("From the page:") + "\n" + page, quoted = true, spoken = summary.ifEmpty { tr("The page is on your screen.") })
    }
}
