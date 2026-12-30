package app.vigil.security.agent

import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.launch
import android.content.Context
import android.content.Intent
import android.net.Uri
import app.vigil.security.ai.Answer
import app.vigil.security.ai.LocalLlm
import app.vigil.security.ai.PersonalAi
import app.vigil.security.ai.Subscriptions
import app.vigil.security.ai.phone.PhoneAssist
import app.vigil.security.ai.phone.PhoneCommand
import app.vigil.security.ai.phone.ShownMessages
import app.vigil.security.core.CrashReporter
import app.vigil.security.core.EventLog
import app.vigil.security.core.isThreat
import app.vigil.security.edition.Edition
import app.vigil.security.i18n.tr
import app.vigil.security.license.Licensing
import app.vigil.security.screening.VigilNotificationListener
import kotlinx.coroutines.delay
import java.time.Instant
import java.time.ZoneId
import java.time.format.DateTimeFormatter

/** Carries out what [Understand] read, and turns the result into the chat's answer. Call off the main thread. */
internal object AgentFlow {
    const val SOURCE = "Assistant task"
    const val BRAIN = "Advanced brain"
    /** An answer with this route gets a button that opens AI settings. */
    const val GET_MODEL = "ai-model"

    @Volatile private var apps: Set<String> = emptySet()
    @Volatile private var appsAt = 0L

    /** The names of the installed apps, in small letters. */
    fun apps(ctx: Context): Set<String> {
        val now = android.os.SystemClock.elapsedRealtime()
        if (apps.isEmpty() || now - appsAt > 300_000) runCatching {
            val pm = ctx.packageManager
            apps = pm.queryIntentActivities(Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_LAUNCHER), 0)
                .map { it.loadLabel(pm).toString().lowercase() }.toSet()
            appsAt = now
        }
        return apps
    }

    private val RESEARCH = Regex("(?i)^(?:research|investigate|find out|compare prices?|shop around) .{3,}")

    /** [said] is the person's own words, nothing else. Null: the assistant answers as it did before. */
    fun requests(ctx: Context, said: String): List<Request>? {
        AgentRunner.init()
        // No mailbox is connected to Vigil, but the mail app on the phone is signed in: look there instead.
        if (Edition.FULL && app.vigil.security.ai.phone.PhoneCommands.parse(said) is PhoneCommand.ReadMail && !mailbox(ctx) &&
            AgentRunner.unavailable(ctx) == null && (Brain.enabled(ctx) || OnPhone.strong(ctx)) && mailApp(ctx) != null)
            return listOf(Request.Goal("open the email app and " + Understand.clean(said)))
        Understand.parse(said, apps(ctx), routines(ctx), FactStore.all(ctx).map { it.key }.toSet())?.let { return it }
        // Planned on the phone by Smart or Max; without either downloaded, goal() says so and offers it.
        if (!Brain.enabled(ctx) && Edition.FULL && Understand.mailChain(said) && AgentRunner.unavailable(ctx) == null &&
            (OnPhone.strong(ctx) || LocalLlm.strongMissing(ctx)))
            return listOf(Request.Goal(Understand.clean(said)))
        // With the strong model, research means going and looking.
        if (Brain.enabled(ctx) && Edition.FULL && said.length <= 500 && '\n' !in said && RESEARCH.matches(Understand.clean(said)))
            return listOf(Request.Goal(Understand.clean(said)))
        return null
    }

    private fun mailbox(ctx: Context) = runCatching {
        app.vigil.security.email.ImapMail.isConnected(ctx) || app.vigil.security.email.EmailOAuthManager.Provider.entries.any { app.vigil.security.email.EmailOAuthManager.isConnected(ctx, it) }
    }.getOrDefault(false)

    /** The name of the mail app on this phone, as its icon shows it. */
    private fun mailApp(ctx: Context): String? = VigilNotificationListener.MAIL_APPS.firstNotNullOfOrNull { pkg ->
        val pm = ctx.packageManager
        if (pm.getLaunchIntentForPackage(pkg) == null) null else runCatching { pm.getApplicationLabel(pm.getApplicationInfo(pkg, 0)).toString() }.getOrNull()
    }

    /** Saved tasks with no time are run by saying their name. */
    private fun routines(ctx: Context) = TaskStore.all(ctx).filter { it.daily < 0 && it.at == 0L }.map { it.name }.toSet()

    /** What the person meant by this sentence, given what they said before. */
    fun followUp(ctx: Context, followups: Followups, said: String): Followups.Result {
        val result = followups.resolve(said, FactStore.all(ctx), apps(ctx))
        if (result is Followups.Result.Say) followups.note(result.words, apps(ctx))
        return result
    }

    fun question(text: String) = say(tr(text))

    private fun say(text: String, source: String = SOURCE, quoted: Boolean = false, spoken: String = text, route: String? = null) =
        Answer(source, text, route = route, quoted = quoted, verbatim = true, spoken = spoken)

    private val CLOCK = DateTimeFormatter.ofPattern("MMM d, h:mm a")
    private fun time(ms: Long) = Instant.ofEpochMilli(ms).atZone(ZoneId.systemDefault()).format(CLOCK)

    /** Several requests run in order, and the first that fails or needs the person ends the list. */
    /** The request just carried out, for "that was wrong" said next; and the one held back, for "do it anyway". */
    @Volatile private var last: Pair<String, List<Request>>? = null
    @Volatile private var held: Triple<String, List<Request>, Boolean>? = null
    @Volatile private var lastAt = 0L

    /** Call with every message, before anything else. Non-null: the message was about the request before it. */
    fun correction(ctx: Context, said: String): (suspend () -> Answer)? {
        val fresh = android.os.SystemClock.elapsedRealtime() - lastAt < Learning.PROBATION
        val done = last.takeIf { fresh }
        val waiting = held.takeIf { fresh }
        last = null
        held = null
        if (done != null && Learning.isWrong(said)) return {
            LearningStore.mistake(ctx, done.first, done.second)
            say(tr(if (LearningStore.enabled(ctx) && (Learning.keep(done.first).isNotEmpty() || Learning.plan(done.second).isNotEmpty()))
                "Noted. I will ask before doing that again. I have not undone anything."
                else "I did not keep that: learning is off, or it could hold private words. I have not undone anything."))
        }
        if (waiting != null && Learning.isAnyway(said)) return {
            LearningStore.avoided(ctx, waiting.first, waiting.second)?.let { LearningStore.delete(ctx, it) }
            run(ctx, waiting.second, waiting.first, waiting.third)
        }
        return null
    }

    private fun holdBack(said: String, requests: List<Request>, tainted: Boolean): Answer {
        held = Triple(said, requests, tainted)
        lastAt = android.os.SystemClock.elapsedRealtime()
        return say(tr("You said this was wrong or stopped it before, so I did not do it. Say “do it anyway” to run it, or say it another way."))
    }

    /** After a request: what "that was wrong" now refers to, and a Stop or Cancel is remembered. */
    private fun note(ctx: Context, said: String, requests: List<Request>) {
        last = said to requests
        lastAt = android.os.SystemClock.elapsedRealtime()
        if (AgentRunner.refused) LearningStore.mistake(ctx, said, requests)
    }

    private fun doesSomething(r: Request) = r is Request.Act || r is Request.Phone || r is Request.Goal || r is Request.Follow ||
        r is Request.Search || r is Request.Site || r is Request.Web || r is Request.RunSaved

    suspend fun run(ctx: Context, requests: List<Request>, said: String, tainted: Boolean): Answer {
        val acts = requests.any(::doesSomething)
        if (acts && LearningStore.avoided(ctx, said, requests) != null) return holdBack(said, requests, tainted)
        if (acts) LearningStore.asked(ctx, requests)
        AgentRunner.refused = false
        var worked = true
        val parts = ArrayList<Answer>()
        var i = 0
        while (i < requests.size) {
            val r = requests[i]
            val steps = requests.drop(i).map { (it as? Request.Act)?.step?.takeUnless { s -> s is AgentStep.OpenApp } }.takeWhile { it != null }.filterNotNull()
            val (answer, on) = if (steps.isNotEmpty()) script(ctx, said, steps) else one(ctx, r, said, tainted)
            parts += answer
            i += maxOf(1, steps.size)
            if (!on) { worked = false; break }
        }
        if (acts) note(ctx, said, requests)
        // Only switches the phone confirmed count, and only after a while with no sign they were a mistake.
        if (worked && !AgentRunner.refused) LearningStore.success(ctx, requests)
        if (parts.size == 1) return parts[0]
        val left = if (i < requests.size) "\n\n" + tr("The rest was not done. Ask for it again.") else ""
        return say(parts.joinToString("\n\n") { it.text } + left, quoted = parts.any { it.quoted },
            spoken = parts.joinToString(" ") { it.spoken ?: it.text } + left)
            .copy(action = parts.last().action, runNow = false)
    }

    private suspend fun script(ctx: Context, said: String, steps: List<AgentStep>): Pair<Answer, Boolean> {
        val result = AgentRunner.run(ctx, said, ScriptedPlanner(steps), scripted = true, Limits.SMALL, minutes = 3)
        val detail = if (result.end == End.DONE) AgentRunner.status.value.lines.drop(1).dropLast(1).joinToString("\n") else ""
        return say(listOf(detail, result.message).filter { it.isNotBlank() }.joinToString("\n"), spoken = result.message) to (result.end == End.DONE)
    }

    /** The answer, and whether the next request may follow. */
    private suspend fun one(ctx: Context, r: Request, said: String, tainted: Boolean): Pair<Answer, Boolean> = when (r) {
        is Request.Act -> {
            val step = r.step
            if (step is AgentStep.OpenApp) phone(ctx, PhoneCommand.Open(step.name), tainted) else script(ctx, said, listOf(step))
        }
        is Request.Phone ->
            if (r.command is PhoneCommand.Scan) PersonalAi.ask(ctx, r.command.phrase) to true else phone(ctx, r.command, tainted)
        Request.Alerts -> alerts(ctx) to true
        Request.Briefing -> briefing(ctx, tainted) to true
        is Request.Remember -> {
            FactStore.save(ctx, Facts.add(FactStore.all(ctx), r.fact))
            say(tr("I will remember:") + " " + Facts.show(r.fact) + ". " + tr("You can see, change or remove it under Assistant tasks.")) to true
        }
        Request.Recall -> {
            val all = FactStore.all(ctx)
            say(if (all.isEmpty()) tr("You have not asked me to remember anything.") else all.joinToString("\n") { "• " + Facts.show(it) }) to true
        }
        is Request.Forget -> {
            if (r.key == null) LearningStore.clear(ctx)
            FactStore.save(ctx, if (r.key == null) emptyList() else FactStore.all(ctx).filterNot { it.key == r.key })
            say(if (r.key == null) tr("I forgot everything you asked me to remember.") else tr("Forgotten:") + " my " + r.key) to true
        }
        is Request.Search -> web(ctx, said, AgentSafety.searchUrl(r.query), r.tell, r.query)
        is Request.Site -> web(ctx, said, r.url, r.tell, r.url)
        is Request.Web -> onWeb(ctx, r)
        Request.ReadPage -> readPage(ctx, said, open = null, about = said)
        is Request.Follow -> {
            val result = AgentRunner.task(ctx, said, 3) { driver, host ->
                showBrowser(ctx, driver)
                AgentLoop(driver, FollowPlanner(r.words), host, Edition.FULL, reviewSteps = true).run(said)
            }
            val tapped = result.end == End.DONE && result.confirmed > 0
            say(if (tapped) tr("Tapped it. Check the screen.") else result.message) to tapped
        }
        is Request.Goal -> goal(ctx, r.text) to false
        is Request.Later -> save(ctx, r.text.take(40), r.text, r.time) to true
        is Request.Save -> save(ctx, r.name, r.text, null) to true
        is Request.RunSaved -> {
            val task = TaskStore.find(ctx, r.name)
            val inner = task?.let { requests(ctx, it.text) }
            when {
                task == null -> say(tr("I have no saved task called that.") + " " + r.name) to false
                // A saved task cannot start another one.
                inner != null && inner.any { it is Request.RunSaved } -> say(tr("A saved task cannot run another saved task.")) to false
                inner != null -> { TaskStore.setWaiting(ctx, task.id, false); run(ctx, inner, task.text, tainted) to true }
                else -> {
                    TaskStore.setWaiting(ctx, task.id, false)
                    val older = app.vigil.security.ai.phone.PhoneCommands.parse(task.text)
                    if (older != null) phone(ctx, older, tainted) else goal(ctx, task.text) to false
                }
            }
        }
        is Request.CancelSaved -> {
            val task = TaskStore.find(ctx, r.name)
            if (task != null) TaskStore.remove(ctx, task.id)
            say(if (task != null) tr("Removed the task:") + " " + task.name else tr("I have no saved task called that.") + " " + r.name) to true
        }
        Request.ListTasks -> {
            val all = TaskStore.all(ctx)
            say(if (all.isEmpty()) tr("You have no saved tasks.") else all.joinToString("\n") { t ->
                "• ${t.name}: ${t.text}" + when {
                    t.daily >= 0 -> " (" + tr("daily at") + " %d:%02d)".format(t.daily / 60, t.daily % 60)
                    t.at > 0 -> " (" + time(t.at) + ")"
                    else -> ""
                }
            }) to true
        }
        is Request.Refuse -> say(tr(r.why)) to false
        is Request.Unclear -> say(tr(r.question)) to false
    }

    private fun save(ctx: Context, name: String, text: String, time: When?): Answer {
        val task = TaskStore.add(ctx, name, text, time) ?: return say(tr("You have too many saved tasks. Remove one first."))
        val at = Schedule.next(task, java.time.ZonedDateTime.now())
        return say(if (at == null) tr("Saved the task:") + " " + task.name
            else tr(if (task.daily >= 0) "Saved. It comes up every day, first on" else "Saved for") + " " + time(at) + ". " +
                tr("Android may run it a little late. Anything that needs your approval waits for your tap."))
    }

    /** The older commands, through the same checks as before. */
    private fun phone(ctx: Context, command: PhoneCommand, tainted: Boolean): Pair<Answer, Boolean> {
        val answer = PhoneAssist.handle(ctx, command, tainted) ?: return say(tr("Vigil could not do that on this phone.")) to false
        val action = answer.action ?: return answer to true
        if (!answer.runNow) return answer to false
        return if (PhoneAssist.perform(ctx, action)) answer.copy(action = null, runNow = false) to true
        else PhoneAssist.done(action, false) to false
    }

    private fun alerts(ctx: Context): Answer {
        val now = System.currentTimeMillis()
        val warnings = PersonalAi.recent(EventLog.current(), now).filter { it.isThreat }
            .map { AlertsReport.Warning(it.severity.name, it.title, time(it.ts)) }
        val posted = if (ShownMessages.allowed(ctx)) VigilNotificationListener.shownNow() else null
        val chat = Licensing.has(Licensing.Feature.NOTIFICATION_GUARD)
        val notes = posted?.filter { s ->
            s.packageName != ctx.packageName && !s.isOngoing && s.notification.flags and android.app.Notification.FLAG_GROUP_SUMMARY == 0 &&
                (chat || s.packageName !in VigilNotificationListener.CHAT_APPS || s.packageName in VigilNotificationListener.SMS_APPS)
        }?.sortedByDescending { it.postTime }?.mapNotNull { s ->
            val ex = s.notification.extras ?: return@mapNotNull null
            val title = ex.getCharSequence(android.app.Notification.EXTRA_TITLE)?.toString().orEmpty()
            val text = ex.getCharSequence(android.app.Notification.EXTRA_TEXT)?.toString().orEmpty()
            if (title.isBlank() && text.isBlank()) return@mapNotNull null
            val label = runCatching { ctx.packageManager.getApplicationLabel(ctx.packageManager.getApplicationInfo(s.packageName, 0)).toString() }.getOrDefault(s.packageName)
            AlertsReport.Note(s.packageName, label, title, text, time(s.postTime))
        }
        val report = AlertsReport.build(warnings, notes)
        return say(report.text, "Your alerts", report.quoted, report.spoken, route = "log")
    }

    private fun briefing(ctx: Context, tainted: Boolean): Answer {
        val alerts = alerts(ctx)
        val mail = PhoneAssist.handle(ctx, PhoneCommand.ReadMail(unread = true, today = true), tainted)
        val calendar = tr("Vigil cannot read your calendar. Say “show my calendar” to open it.")
        val dates = runCatching { Subscriptions.due(Subscriptions.load(ctx), java.time.LocalDate.now()) }.getOrDefault(emptyList())
        val due = if (dates.isEmpty()) null else tr("Subscription dates in the next 7 days:") + "\n" + dates.joinToString("\n") { "• ${it.service} · ${it.date}" }
        val text = listOfNotNull(alerts.text, due, mail?.let { tr("Unread email today:") + "\n" + it.text }, calendar).joinToString("\n\n")
        return say(text, "Your briefing", quoted = alerts.quoted || mail?.quoted == true,
            spoken = (alerts.spoken ?: "") + " " + (mail?.spoken ?: mail?.text?.take(200) ?: ""), route = "log")
    }

    private fun view(ctx: Context, url: String) = runCatching {
        ctx.startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(url)).addCategory(Intent.CATEGORY_BROWSABLE).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
    }.isSuccess

    /** When the person asked from inside Vigil, the page they mean is in their browser. */
    private suspend fun showBrowser(ctx: Context, driver: ScreenDriver) {
        if (driver.read()?.pkg?.startsWith("app.vigil.security") != true) return
        val pm = ctx.packageManager
        val pkg = pm.resolveActivity(Intent(Intent.ACTION_VIEW, Uri.parse("https://example.com")), 0)?.activityInfo?.packageName
        pkg?.let { pm.getLaunchIntentForPackage(it) }?.let { ctx.startActivity(it.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)); delay(1500) }
    }

    /** The browser alone, one page, or a job that starts on that page. The page opens even when nothing can carry on from there. */
    private suspend fun onWeb(ctx: Context, r: Request.Web): Pair<Answer, Boolean> {
        if (r.start.isEmpty()) {
            val pm = ctx.packageManager
            val pkg = pm.resolveActivity(Intent(Intent.ACTION_VIEW, Uri.parse("https://example.com")), 0)?.activityInfo?.packageName
            val opened = pkg?.let { pm.getLaunchIntentForPackage(it) }?.let { i -> runCatching { ctx.startActivity(i.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)) }.isSuccess } == true ||
                view(ctx, "https://www.google.com/")
            return say(tr(if (opened) "Your browser is open." else "No app on this phone can open that.")) to opened
        }
        val why = AgentRunner.unavailable(ctx)
        if (r.plan && why == null && (Brain.enabled(ctx) || OnPhone.strong(ctx))) return goal(ctx, r.text, r.start) to false
        if (!view(ctx, r.start)) return say(tr("No app on this phone can open that.")) to false
        if (!r.plan) return say(tr("Opened in your browser.")) to true
        val missing = why == null && LocalLlm.strongMissing(ctx)
        return say(tr("Opened in your browser.") + " " + (why?.let { tr("I could not do the rest for you:") + " " + it }
            ?: tr("To do the rest for you, Vigil needs the stronger on-device AI (Smart or Max). Download it in AI settings.")),
            route = if (missing) GET_MODEL else if (why != null && Edition.FULL) "settings" else null) to false
    }

    private suspend fun web(ctx: Context, said: String, url: String, tell: Boolean, about: String): Pair<Answer, Boolean> {
        if (!AgentSafety.safeUrl(url)) return say(tr("I only open normal web addresses.")) to false
        if (!tell) return if (view(ctx, url)) say(tr("Opened in your browser.")) to true else say(tr("No app on this phone can open that.")) to false
        val why = AgentRunner.unavailable(ctx)
        // The strong model can follow results and read more than one page.
        if (why == null && Brain.enabled(ctx)) return goal(ctx, said) to false
        if (why != null) return say((if (view(ctx, url)) tr("Opened in your browser.") + " " else "") + tr("I cannot read the page to you:") + " " + why) to false
        return readPage(ctx, said, url, about)
    }

    private suspend fun readPage(ctx: Context, said: String, open: String?, about: String): Pair<Answer, Boolean> {
        var page = ""
        var summary = ""
        val result = AgentRunner.task(ctx, said, 4) { driver, host ->
            if (open != null) { view(ctx, open); delay(3500) } else showBrowser(ctx, driver)
            val state = driver.read()
            page = Page.text(state?.takeUnless { it.pkg.startsWith("app.vigil.security") })
            if (page.isEmpty()) return@task LoopResult(End.FAILED, if (AgentSafety.sensitive(state))
                tr("This is a banking, payment, password or security screen. I do not read it.") else tr("I could not read the words on that page."))
            host.log(tr("Read the page."))
            val planner = if (Brain.enabled(ctx)) Brain.planner(ctx) else if (OnPhone.available(ctx)) OnPhone.planner(ctx) else null
            if (planner != null && !host.stopped() && !host.locked()) {
                // Only the words of a "done" are used. Whatever the page says, nothing else the model answers is acted on.
                val goal = "Tell me in a few sentences what this page says about: $about. Do nothing else; reply done."
                val next = planner.next(goal, state, emptyList(), Memory())
                summary = ((next as? Planned.Next)?.step as? AgentStep.Done)?.summary.orEmpty()
            }
            LoopResult(End.DONE, tr("Read the page."))
        }
        if (result.end != End.DONE) return say(result.message) to false
        val note = if (summary.isEmpty()) "" else tr(if (Brain.enabled(ctx)) "Summary by the advanced brain. It can be wrong:"
            else "Summary by the small AI on this phone. It can be wrong:") + "\n" + summary + "\n\n"
        // The person asked for this screen aloud: the summary, or the start of the text. Numbers, links and addresses are left out.
        val aloud = app.vigil.security.voice.speakable(summary.ifBlank { page.lineSequence().filter { it.length > 20 }.joinToString(". ") }, limit = if (summary.isBlank()) 350 else 600)
        return say(note + tr("From the page:") + "\n" + page, quoted = true, spoken = aloud.ifBlank { tr("The page is on your screen.") }) to true
    }

    /** A tap on the money page. The result comes back as a notification, since that page has no chat. */
    fun startFromHub(ctx: Context, task: String) {
        val appCtx = ctx.applicationContext
        CoroutineScope(SupervisorJob() + Dispatchers.Default).launch {
            val text = runCatching { goal(appCtx, task).text }.getOrElse { tr("The task did not finish. Check the app before trying again.") }
            app.vigil.security.core.Notifier.alert(appCtx, tr("Assistant task"), text.take(300), app.vigil.security.core.Severity.LOW, "assistant")
        }
    }

    suspend fun goal(ctx: Context, asked: String, start: String? = null): Answer {
        val goal = if ("the email app" in asked) asked.replace("the email app", mailApp(ctx) ?: "the email app") else asked
        kotlin.coroutines.coroutineContext[NoPhoneControl]?.let { it.refused(); return say(tr("That needs your tap. Open Vigil from the notification.")) }
        AgentRunner.unavailable(ctx)?.let { return say(it, route = if (Edition.FULL) "settings" else null) }
        Understand.refusal(goal)?.let { return say(tr(it)) }
        val instruction = if (start == null) AppInstructions.parse(goal,apps(ctx)) else null
        if (instruction != null) {
            val moves = instruction.moves()
            val planner = when {
                moves != null -> AppPathPlanner(instruction.app,moves)
                OnPhone.available(ctx) -> ScopedAppPlanner(instruction,OnPhone.planner(ctx))
                else -> return say(tr("For a new task, download the on-device AI in AI settings. You can also name the buttons directly, like “Open Clock and tap Timer”."),route = GET_MODEL)
            }
            val run = AgentRunner.run(ctx,goal,planner,scripted = false,limits = Limits(24,1,0,named=true),minutes=10)
            return say(run.message,quoted=true,spoken=if (run.end==End.DONE) tr("Check the result on your screen.") else run.reason)
        }
        val advanced = Brain.enabled(ctx)
        val strong = !advanced && OnPhone.strong(ctx)
        // A strong model this phone can hold has not been downloaded: say so, with the button that gets it.
        val missing = !advanced && !strong && LocalLlm.strongMissing(ctx)
        if (!advanced && !OnPhone.available(ctx)) return say(tr("This needs an AI that can plan steps. Download the on-device AI in AI settings, or turn on Advanced brain under Assistant tasks."),
            route = if (missing) GET_MODEL else null)
        val facts = FactStore.all(ctx)
        val result = if (advanced) AgentRunner.run(ctx, goal, WithPreferences(Brain.planner(ctx), listOf(Facts.forPlanner(facts, 800), LearningStore.forPlanner(ctx, 500)).filter { it.isNotBlank() }.joinToString(". ")), scripted = false, Limits.ADVANCED, minutes = 20, start = start)
            else AgentRunner.run(ctx, goal, WithPreferences(OnPhone.planner(ctx), listOf(Facts.forPlanner(facts, if (strong) 600 else 200), LearningStore.forPlanner(ctx, if (strong) 400 else 250)).filter { it.isNotBlank() }.joinToString(". ")),
                scripted = false, if (strong) Limits.PHONE else Limits.SMALL, minutes = if (strong) 12 else 6, start = start)
        val plan = AgentRunner.status.value.plan.takeIf { it.isNotEmpty() }
            ?.joinToString("\n", postfix = "\n\n") { (if (it.done) "✓ " else "• ") + it.task }.orEmpty()
        val failed = !advanced && result.end != End.DONE && result.end != End.ASK
        val honest = when {
            missing -> "\n\n" + tr("This task needs the stronger on-device AI (Smart or Max), which is not downloaded yet.")
            !failed -> ""
            strong -> "\n\n" + tr("The AI on this phone can still get longer tasks wrong. Try asking for it in smaller parts.")
            else -> "\n\n" + tr("The AI on this phone is small. It can manage short tasks and often fails at longer ones. Smart or Max does better.")
        }
        // Spoken aloud: the question, or why it gave up, in Vigil's own words.
        return say(plan + result.message + honest, quoted = true, route = if (missing) GET_MODEL else null,
            spoken = if (result.end == End.ASK || failed) result.reason else tr("The result is on your screen."))
    }

    /** An order to control the phone in words the rules did not know: the on-phone model may reword it, and the person must tap. */
    suspend fun guess(ctx: Context, said: String): Answer? {
        if (!OnPhone.available(ctx) || AgentRunner.unavailable(ctx) != null) return null
        val system = "Rewrite the owner's phone order as one plain command such as: turn off wifi, turn on bluetooth, turn on do not disturb, " +
            "set volume to 30%, set brightness to 80%, mute my phone. Reply with JSON only: {\"command\":\"...\"}. Use \"\" if it is none of these."
        val schema = """{"type":"object","properties":{"command":{"type":"string","maxLength":60}},"required":["command"],"additionalProperties":false}"""
        val reply = kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.IO) {
            LocalLlm.judge(ctx, { system }, schema, listOf(said.take(160)))
        } ?: return null
        val command = runCatching {
            kotlinx.serialization.json.Json.parseToJsonElement(reply.substring(reply.indexOf('{'), reply.lastIndexOf('}') + 1))
                .let { it as kotlinx.serialization.json.JsonObject }["command"]
                .let { it as kotlinx.serialization.json.JsonPrimitive }.content
        }.getOrNull() ?: return null
        val steps = Understand.parse(command)?.map { (it as? Request.Act)?.step ?: return null }
            ?.filter { it is AgentStep.Toggle || it is AgentStep.Level } ?: return null
        if (steps.isEmpty()) return null
        val meant = steps.map { Request.Act(it) }
        if (LearningStore.avoided(ctx, said, meant) != null) return holdBack(said, meant, false)
        AgentRunner.refused = false
        // Its wording, not the person's: it is shown, and runs only on their tap.
        val result = AgentRunner.task(ctx, said, 3) { driver, host ->
            if (!host.approve(tr("Did you mean:") + " " + command)) return@task LoopResult(End.DENIED, tr("Cancelled. Nothing was done."))
            AgentRunner.leaveVigil(ctx, driver)
            AgentLoop(driver, ScriptedPlanner(steps), host, Edition.FULL, scripted = true).run(command)
        }
        note(ctx, said, meant)
        return say(result.message)
    }

    /** A question, piece of writing or task the rules do not know, for the strong model. Null: answer as before. */
    suspend fun brain(ctx: Context, said: String, turns: List<Pair<Boolean, String>>): Answer? {
        AgentRunner.init()
        if (!Brain.enabled(ctx) || said.length > 2000 || '\n' in said.trim()) return null
        return try {
            val got = Brain.question(ctx, said, turns)
            when {
                got == null -> null
                got.task -> {
                    val asked = listOf(Request.Goal(said))
                    if (LearningStore.avoided(ctx, said, asked) != null) holdBack(said, asked, false)
                    else { AgentRunner.refused = false; goal(ctx, said).also { note(ctx, said, asked) } }
                }
                else -> say(got.answer, BRAIN, spoken = got.answer.take(600)).copy(note = "Written by a strong AI through your Vigil server. It can be wrong.")
            }
        } catch (e: kotlinx.coroutines.CancellationException) { throw e }
        catch (e: Exception) { CrashReporter.recordCaught("AgentFlow.brain", e); null }
    }

}

/** In a coroutine's context while Vigil was asked in the background: no task may take over the screen. */
internal class NoPhoneControl(val refused: () -> Unit) : kotlin.coroutines.AbstractCoroutineContextElement(Key) {
    companion object Key : kotlin.coroutines.CoroutineContext.Key<NoPhoneControl>
}
