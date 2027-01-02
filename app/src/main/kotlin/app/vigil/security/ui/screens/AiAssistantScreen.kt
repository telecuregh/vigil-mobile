package app.vigil.security.ui.screens

import app.vigil.security.agent.Asks
import app.vigil.security.ai.phone.PendingConfirm
import app.vigil.security.ai.phone.ActionGate
import app.vigil.security.ai.phone.PhoneAction
import app.vigil.security.i18n.tr
import app.vigil.security.i18n.raw
import android.app.Application
import android.net.Uri
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.*
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.*
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.*
import androidx.compose.material3.*
import app.vigil.security.i18n.Icon
import app.vigil.security.i18n.Text
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.lifecycle.*
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.viewmodel.compose.viewModel
import app.vigil.security.agent.AgentCard
import app.vigil.security.agent.AgentFlow
import app.vigil.security.agent.AgentRunner
import app.vigil.security.agent.AgentSettings
import app.vigil.security.agent.Followups
import app.vigil.security.agent.Understand
import app.vigil.security.ai.*
import app.vigil.security.ai.phone.PhoneAssist
import app.vigil.security.ai.phone.PhoneCommands
import app.vigil.security.core.*
import app.vigil.security.license.Licensing
import app.vigil.security.train.Library
import app.vigil.security.ui.EventNav
import kotlinx.coroutines.*
import app.vigil.security.ui.theme.readable
import app.vigil.security.ui.toggleRow
import androidx.compose.ui.semantics.Role
import app.vigil.security.ui.asHeading

private enum class AskTab(val title: String) { CHAT("Chat"), CHECKS("Checks"), SHORTCUTS("Shortcuts"), HISTORY("History") }

internal data class Turn(val question: String, val answer: Answer)
internal class AssistantSession(app: Application) : AndroidViewModel(app) {
    init {
        Asks.load(getApplication<Application>())
        // What was learned from files is opened ahead of the first question.
        viewModelScope.launch(Dispatchers.IO) { runCatching { Library.warm(getApplication<Application>()) } }
    }
    val turns = mutableStateListOf<Turn>()
    var busy by mutableStateOf(false)
        private set
    /** The question being answered now. */
    var asking by mutableStateOf("")
        private set
    var draft by mutableStateOf("")
    var general by mutableStateOf(false)
    var excerpt by mutableStateOf("")
    var attachment by mutableStateOf<Attachment?>(null)
    var enabled by mutableStateOf(BriefingWorker.enabled(app))
    private val prefs = app.getSharedPreferences("personal_ai", android.content.Context.MODE_PRIVATE)
    var pins by mutableStateOf(prefs.getStringSet("pins", emptySet()).orEmpty().toSet())
        private set
    fun pin(route: String) {
        pins = if (route in pins) pins - route else pins + route
        prefs.edit().putStringSet("pins", pins).apply()
    }
    private var job: Job? = null
    private val followups = Followups()
    private val confirm = PendingConfirm { android.os.SystemClock.elapsedRealtime() }
    /** The button under an answer. A call or a text to send works once, while it is still the one waiting. */
    fun tapped(action: PhoneAction): String? {
        if (ActionGate.once(action.kind) && !confirm.take(action)) return "That request expired. Ask again."
        confirm.clear()
        if (action.kind == app.vigil.security.ai.phone.ActionKind.FEATURE_ON) {
            run(action.label) { app.vigil.security.ai.features.FeatureBrain.tappedOn(getApplication<Application>(), action.app, action.target) }
            return null
        }
        val ok = PhoneAssist.perform(getApplication<Application>(), action)
        // A text may be waiting for signal or held back as a repeat, so what happened is said.
        if (action.kind == app.vigil.security.ai.phone.ActionKind.SMS_SEND) { turns.add(Turn(action.label, PhoneAssist.done(action, ok))); return null }
        return if (ok) null else "No app on this phone can open that."
    }

    /** A new spoken talk starts with nothing waiting, so its first "yes" cannot answer an earlier request. */
    private var conversationStart = 0L
    private var threadStart = 0L
    private var waitingForWords = false
    fun forgetWaiting(continueRecent: Boolean = false) {
        confirm.clear()
        followups.clear()
        val now = System.currentTimeMillis()
        val last = turns.lastOrNull()?.answer
        val sameTalk = continueRecent && last != null && !last.stopped && last.action == null &&
            last.at >= conversationStart && now-last.at in 0..120_000L
        // A requested quotation remains data if the person taps to read it on the next turn.
        waitingForWords = sameTalk && waitingForWords && last?.topic == FollowThrough.Topic.READ
        if (!sameTalk) conversationStart = now
    }

    /** Spoken in the background, where there is no button to tap. */
    var handsFree = false
    /** True when nothing of Vigil's is on screen. */
    var screenless: () -> Boolean = { false }
    /** The last request was not carried out, because it needs the person at the screen. */
    var heldForTap = false
        private set

    private fun hold(question: String) {
        heldForTap = true
        run(question) { AgentFlow.question("That needs your tap. Open ShieldLark from the notification.") }
    }

    /** [task] gets the question's number from [AiAssistant.begin], which decides whether what it writes is still wanted. */
    fun run(question: String, task: suspend (Int) -> Answer) = execute(question, false, task)

    private fun execute(question: String, labChat: Boolean, task: suspend (Int) -> Answer) {
        if (busy) return
        confirm.clear()
        val away = handsFree && screenless()
        busy = true; asking = question; val n = AiAssistant.begin()
        job = viewModelScope.launch {
            try {
                val noControl = if (away) app.vigil.security.agent.NoPhoneControl { heldForTap = true } else kotlin.coroutines.EmptyCoroutineContext
                val answer = withContext(Dispatchers.IO + noControl) {
                    if (!(AiLab.enabled && labChat) && !Licensing.has(Licensing.Feature.AI_ASSISTANT)) Answer("Access", "Check your plan to continue.", "license")
                    else task(n)
                }.let { a -> AiAssistant.thinking.value.takeUnless { it.empty }?.let { t -> a.copy(thinking = t.copy(text = Thoughts.finished(t.text))) } ?: a }
                waitingForWords = answer.topic == FollowThrough.Topic.READ
                turns.add(Turn(question, answer))
                if (turns.size > 40) turns.removeAt(0)
                answer.action?.let {
                    if (!answer.runNow) confirm.offer(it)
                    else if (away) heldForTap = true
                    // Never leave "opening" or "locked" standing when it did not happen.
                    else {
                        val ok = PhoneAssist.perform(getApplication<Application>(), it)
                        if (!ok || it.kind == app.vigil.security.ai.phone.ActionKind.SMS_SEND) turns.add(Turn(question, PhoneAssist.done(it, ok)))
                    }
                }
            } catch (e: CancellationException) { throw e }
            catch (_: Exception) {
                turns.add(Turn(question, Answer("Unable to complete", "No result confirmed. Review access, file size or the original protection before retrying.")))
            } finally { busy = false; AiAssistant.end(n) }
        }
    }

    /** [own]: the person's own words, typed or spoken, which may be remembered. [talking]: spoken in a conversation. */
    fun send(text: String, chat: Boolean = false, own: Boolean = false, talking: Boolean = false) {
        if (text.isBlank() || busy) return
        val ctx = getApplication<Application>()
        Companion.spoken = talking
        heldForTap = false
        val away = handsFree && screenless()
        val material = if (chat) excerpt else ""
        val now = System.currentTimeMillis()
        val recentTurns = turns.takeLast(6).takeLastWhile {
            it.answer.at >= threadStart && !it.answer.stopped && app.vigil.security.voice.SpokenContext.fresh(it.answer.at, if (talking) conversationStart else 0L, now)
        }
        val previous = recentTurns.lastOrNull()
        val resetTopic = text.trim().lowercase().let { it == "new topic" || it.startsWith("new question") || it.startsWith("change the subject") }
        val follows = previous != null && !resetTopic && (!talking ||
            app.vigil.security.voice.SpokenContext.follows(text, previous.answer.spoken ?: previous.answer.text))
        if (!follows) {
            threadStart = now
            AiAssistant.resetSpokenTopic()
            Companion.cutOff = ""
        }
        val thread = recentTurns.takeLastWhile { AiAssistant.canRemember(it.answer) }
        val history = if (follows) AiAssistant.remembered(thread.map { it.question to it.answer }) else emptyList()
        val quotedBefore = turns.any { it.answer.quoted }
        // The assistant's own rules are English, so a question in the app's language is put into their words first.
        var asked = app.vigil.security.i18n.I18n.question(text)
        val prior = previous?.answer?.takeIf { !it.stopped && now-it.at in 0..300_000L }?.guideKey
        if (own && chat && !away && !waitingForWords && material.isBlank()) {
            QuickLearning.parse(text, prior)?.let { request ->
                execute(text, AiLab.enabled && !talking) { QuickLearning.answer(ctx, request) }
                return
            }
        }
        // Direct inbox requests stay local. Pasted material and pending quotes are data.
        if (own && !waitingForWords && material.isBlank()) {
            val direct = app.vigil.security.ai.phone.PhoneCommands.clean(text).lowercase()
            if (talking && direct in setOf("read it", "read it aloud", "read that aloud", "read it out loud", "read it to me")) {
                val priorAnswer = previous?.answer
                if (priorAnswer != null && !priorAnswer.stopped && now - priorAnswer.at in 0..120_000L &&
                    app.vigil.security.voice.requestedReading(text, priorAnswer.source)) {
                    if (away || ctx.getSystemService(android.app.KeyguardManager::class.java).isDeviceLocked) hold(text)
                    else run(text) { priorAnswer.copy(action = null, runNow = false, quoted = true) }
                    return
                }
            }
            if (direct.matches(Regex("""(?:read (?:me )?|tell me about )(?:my |the )?(?:latest |last |new )?alerts?(?: aloud| out loud| to me)?"""))) {
                if (away || ctx.getSystemService(android.app.KeyguardManager::class.java).isDeviceLocked) hold(text)
                else run(text) {
                    val limit = if ("alerts" in direct && "latest" !in direct && "last" !in direct) 5 else 1
                    val warnings = PersonalAi.recent(app.vigil.security.core.EventLog.current(), now)
                        .filter { it.isThreat }.sortedByDescending { it.ts }.take(limit)
                    val report = warnings.joinToString("\n\n") { PersonalAi.explain(it, ctx).text }
                    Answer("Your alerts", report.ifBlank { "No recent warnings in the last 24 hours." },
                        route = "log", quoted = true, verbatim = true)
                }
                return
            }
            app.vigil.security.ai.phone.InboxReader.parse(text)?.let { query ->
                if (away || ctx.getSystemService(android.app.KeyguardManager::class.java).isDeviceLocked) hold(text)
                else run(text) { app.vigil.security.ai.phone.InboxReader.answer(ctx, query) }
                return
            }
        }
        // Only manually submitted lab chat. Never route this path through actions, mail or the online planner.
        if (AiLab.enabled && chat && own && !talking) {
            execute(text,true) { n ->
                (if (material.isBlank()) TrainedAdvice.answer(asked,prior) else null)
                    ?: AiAssistant.general(ctx,asked,history,material,quotedBefore,n)
            }
            return
        }
        val title = if (!chat && PersonalAi.isInput(asked)) "Check private input" else text
        // Consume a requested quotation before any command parser, learning, or tool dispatch.
        if (waitingForWords) {
            waitingForWords = false
            val last = turns.lastOrNull()?.answer
            if (last?.topic == FollowThrough.Topic.READ) {
                run("Check private input") {
                    if (System.currentTimeMillis()-last.at !in 0..120_000L ||
                        app.vigil.security.voice.spokenWordsOf(text) in setOf("cancel","never mind","nevermind","skip","stop"))
                        Answer("Local context","I skipped that check.",spoken="I skipped that check.")
                    else {
                        val sample=text.take(20000)
                        val verdict=app.vigil.security.ml.ScamAnalyzer.analyze(ctx,sample)
                        val repeated = app.vigil.security.incident.RiskLinks.sources(
                            verdict.urls.filter { !it.safe }.map { it.host },
                            app.vigil.security.incident.IncidentCorrelationEngine.stories.value, System.currentTimeMillis())
                        FollowThrough.readBack(verdict,app.vigil.security.ml.MessageContext.familiar(sample), channels = repeated,
                            reading = app.vigil.security.email.MailIntent.read(sample,sms=true))
                    }
                }
                return
            }
        }
        // A yes or no to the one waiting action. Only these words, typed or spoken by the person, reach it.
        when (val reply = confirm.input(text)) {
            is PendingConfirm.Reply.Go -> { if (away) hold(text) else if (reply.action.kind == app.vigil.security.ai.phone.ActionKind.FEATURE_ON) run(text) { app.vigil.security.ai.features.FeatureBrain.tappedOn(ctx, reply.action.app, reply.action.target) } else run(text) { PhoneAssist.done(reply.action, PhoneAssist.perform(ctx, reply.action)) }; return }
            PendingConfirm.Reply.Cancelled -> { run(text) { PhoneAssist.cancelled() }; return }
            PendingConfirm.Reply.Expired -> { run(text) { PhoneAssist.expired() }; return }
            PendingConfirm.Reply.Other -> Unit
        }
        if (material.isBlank()) {
            val last = previous?.answer?.takeUnless { resetTopic }
            if (PhoneCheckup.requested(asked, last?.source == PhoneCheckup.SOURCE)) {
                if (away) hold(text) else run(text) { PhoneCheckup.answer(ctx, asked) }
                return
            }
            if (app.vigil.security.ai.PhoneActivity.requested(asked)) {
                run(text) { app.vigil.security.ai.PhoneActivity.answer(ctx) }
                return
            }
            if (app.vigil.security.ai.phone.ScreenCommands.parse(text) == app.vigil.security.ai.phone.ScreenCommand.Access) {
                run(text) { app.vigil.security.ai.phone.ScreenAssist.handle(ctx, app.vigil.security.ai.phone.ScreenCommand.Access, quotedBefore) }
                return
            }
            if (own && !away && !resetTopic) {
                ConversationReply.guide(asked,last)?.let { reply ->
                    run(text) { reply }
                    return
                }
                if (app.vigil.security.edition.Edition.FULL && ConversationReply.updateQuestion(asked,last)) {
                    run(text) {
                        val updates = app.vigil.security.update.UpdateManager
                        ConversationReply.updateHelp(app.vigil.security.BuildConfig.VERSION_NAME,
                            updates.channelUrl().isNotBlank(), updates.state.value, last?.source == ConversationReply.UPDATE)
                    }
                    return
                }
                ConversationReply.smallTalk(asked,last)?.let { words ->
                    run(text) { Answer(Companion.SOURCE, words, spoken = tr(words)) }
                    return
                }
            }
            if (!quotedBefore) FollowThrough.replay(asked,last,System.currentTimeMillis())?.let { replay ->
                run(text) { replay }
                return
            }
            if (app.vigil.security.baseline.PhoneCare.asked(asked)) {
                if (away) hold(text) else run(text) {
                    val baseline=app.vigil.security.baseline.Baseline
                    if (!baseline.permitted()) Answer("Phone care","Change Watch needs to be available on your plan.","baseline")
                    else {
                        val summary=app.vigil.security.baseline.PhoneCare.describe(app.vigil.security.baseline.CareReading.read(ctx),baseline.state.value)
                        Answer("Phone care",summary+" Open Change Watch to review the options. I'll ask before changing anything.","baseline",
                            spoken=summary.split(". ").take(2).joinToString(". ").trimEnd('.')+". Open Change Watch to choose an optimization. Nothing changed.")
                    }
                }
                return
            }
            ListeningReply.repair(asked)?.let { words ->
                AiAssistant.resetSpokenTopic()
                Companion.cutOff = ""
                followups.clear()
                run(text) { Answer("ShieldLark",words,spoken=words) }
                return
            }
            if (ListeningReply.review(asked) && app.vigil.security.edition.Edition.FULL) {
                if (away) hold(text) else run(text) {
                    val review = app.vigil.security.core.UpdateReview
                    val saved = review.report.value
                    val records = EventLog.reviewEvents()
                    val words = when {
                        records==null -> "I couldn't load the Activity Log."
                        saved==null || review.status.value.isNotEmpty() -> review.status.value.ifBlank { "The review isn't ready yet." }
                        else -> review.summary(saved.visible(records).values)
                    }
                    Answer("Update review",words+" Open Activity Log for individual results. A change alone doesn't establish accuracy.","log",spoken=words)
                }
                return
            }
            if (TrainedAdvice.requested(asked,last?.guideKey)) {
                val advice=TrainedAdvice.answer(asked,last?.guideKey)
                if (advice!=null) {
                    run(text) { advice }
                    return
                }
            }
            Forecast.intent(asked,last?.forecast)?.let { forecast ->
                if (away && forecast.topic != Forecast.Topic.RISKS) hold(text)
                else run(text) { Forecast.answer(ctx,forecast) }
                return
            }
            LearningDialogue.intent(asked,last)?.let { intent ->
                run(text) { LearningDialogue.answer(intent) }
                return
            }
            WarningDialogue.follow(asked,last)?.let { response ->
                run(text) { response }
                return
            }
            val focus = if (app.vigil.security.voice.spokenWordsOf(asked) in
                setOf("back to that text","what about that text","that text again","go back to that message")) {
                turns.takeLast(12).asReversed().mapNotNull { it.answer.messageFocus }
                    .firstOrNull { !it.bankMail && (!talking || it.at >= conversationStart) && System.currentTimeMillis()-it.at in 0..300_000L }
            } else last?.messageFocus
            MessageReview.intent(asked, focus)?.let { intent ->
                run(text) { MessageReview.answer(ctx, intent, asked, focus, System.currentTimeMillis()) }
                return
            }
            CaseDialogue.intent(asked, last?.caseTurn)?.let { intent ->
                run(text) {
                    val engine=app.vigil.security.incident.IncidentCorrelationEngine
                    val snapshot=engine.reviewSnapshot()
                    if (snapshot==null) Answer("Local alerts","I couldn't read your saved warnings. Open Attack stories to check.","incidents")
                    else {
                        val result=CaseDialogue.answer(intent,last?.caseTurn,snapshot,System.currentTimeMillis())
                        if (!engine.storageError) result else {
                            val note="I could only review the warnings available in this session. "
                            result.copy(text=note+result.text,spoken=note+(result.spoken ?: result.text))
                        }
                    }
                }
                return
            }
            val prior = last?.topic
            FollowThrough.topic(asked,prior)?.let { topic ->
                val follow = prior == topic && FollowThrough.topic(asked,null) == null
                run(text) { FollowThrough.respond(topic,follow,app.vigil.security.baseline.Baseline.state.value,
                    app.vigil.security.baseline.Baseline.permitted()) }
                return
            }
        }
        // Vigil's own sounds, training and mailboxes: said in many ways, and no model has to guess at them.
        app.vigil.security.core.Quiet.ask(asked)?.let { q ->
            run(text) { app.vigil.security.core.Quiet.answer(ctx, q).let { a -> Answer("ShieldLark", a, spoken = a) } }
            return
        }
        OwnWords.place(asked)?.let { p -> run(text) { Answer("ShieldLark", p.say, p.route, spoken = p.say) }; return }
        // "Unsubscribe from Target": their own words name the list, so it is done.
        if (material.isBlank()) app.vigil.security.money.Unsubscriber.named(asked)?.let { name ->
            val open: ((String, Boolean) -> Boolean)? = if (away) null else { uri, mail ->
                app.vigil.security.money.openSubscriptionRoute(ctx, uri, mail)
            }
            run(text) { app.vigil.security.money.Unsubscriber.answer(ctx, name, open).let { a -> Answer("ShieldLark", a, "subscriptions", spoken = app.vigil.security.voice.speakable(a), verbatim = true, quoted = true) } }
            return
        }
        // "Check this screen" and "sign in to my email": fixed rules on the person's own words, before anything else reads them.
        app.vigil.security.ai.phone.ScreenCommands.parse(text)?.let { c ->
            run(text) { app.vigil.security.ai.phone.ScreenAssist.handle(ctx, c, quotedBefore) }
            return
        }
        // Things to do to the open email, in the person's own words only. A tap still comes before delete, unsubscribe or send.
        app.vigil.security.agent.EmailTasks.parse(text)?.let { c ->
            run(text) { app.vigil.security.agent.EmailRunner.run(ctx, c, text) }
            return
        }
        // Kept, except greetings, questions to the memory itself and pasted messages, which are someone else's words.
        // Written on another thread: sealing the file must not hold up the screen.
        val companion = Companion.handles(ctx, text)
        if (own && !companion && !PersonalAi.isInput(asked) && '\n' !in text)
            viewModelScope.launch(Dispatchers.IO) { ConversationMemory.add(ctx, text) }
        if (companion) {
            val before = previous?.question
            val command = MemoryRules.command(text)
            // Neither teaching nor deleting is done on words heard with nothing of Vigil's on screen.
            if (app.vigil.security.ai.OwnPrompt.needsTap(command, null, handsFree, app.vigil.security.voice.AppOpens.run { watched && shown })) { hold(text); return }
            if (command == MemoryRules.Command.ForgetLast && turns.isNotEmpty()) turns.removeAt(turns.lastIndex)
            run(text) { Companion.answer(ctx, text, before) ?: AgentFlow.question("I did not follow that.") }
            return
        }
        // The owner's own prompt, set from their own words only.
        if (material.isBlank()) app.vigil.security.ai.OwnPrompt.command(text)?.let { c ->
            if (app.vigil.security.ai.OwnPrompt.needsTap(null, c, handsFree, app.vigil.security.voice.AppOpens.run { watched && shown })) hold(text) else run(text) { app.vigil.security.ai.OwnPrompt.run(ctx, c) }; return }
        // "What does my handbook say about ...?" goes to the files the person had Vigil learn, before a word in it can start something else.
        val fileBefore = previous?.takeIf { follows && it.answer.source == Learned.SOURCE }?.let { it.question to it.answer.text }
        if (material.isBlank() && Learned.named(text, Library.lessons.value.filter { it.parts > 0 && Library.counts(it) }.map { it.name })) {
            run(text) { n -> AiAssistant.fromFiles(ctx, asked, fileBefore, true, n) ?: AgentFlow.question(Learned.NOT_THERE) }
            return
        }
        // "What's new?" is how the person asks for the briefing.
        if (SmallTalk.news(text)) { run(text) { PersonalAi.ask(ctx, "briefing", n = it) }; return }
        // "That was wrong" and "do it anyway" are about the request just before.
        AgentFlow.correction(ctx, text)?.let { about -> if (away) hold(text) else run(text) { about() }; return }
        // "Again", "him", "the address": filled in from what the person said before, or asked about.
        val meant = when (val f = AgentFlow.followUp(ctx, followups, text)) {
            is Followups.Result.Ask -> { run(title) { AgentFlow.question(f.question) }; return }
            is Followups.Result.Say -> f
        }
        if (meant.changed) asked = app.vigil.security.i18n.I18n.question(meant.words)
        // Read from the person's own words only, never from attached text or an earlier answer.
        val command = PhoneCommands.parse(meant.words)
        val tainted = quotedBefore || material.isNotBlank()
        // Resolve a caller locally before the generic feature guide or task planner gets the question.
        if (material.isBlank() && command == null && AskRouting.phoneFact(meant.words) in
            listOf(AskRouting.PhoneFact.NUMBER, AskRouting.PhoneFact.RINGING, AskRouting.PhoneFact.LAST_CALL)) {
            if (away) hold(title) else run(title) { PersonalAi.ask(ctx, meant.words, n = it) }
            return
        }
        // Any Vigil feature by name: how it stands, its switches and its checks. The older protection commands keep their own path.
        val feature = if (command is app.vigil.security.ai.phone.PhoneCommand.Protect || command is app.vigil.security.ai.phone.PhoneCommand.Scan) null
            else app.vigil.security.ai.features.FeatureBrain.ask(meant.words)
        if (feature != null) {
            // Words from an email or message are part of the chat: a switch then waits for a tap.
            run(title) { app.vigil.security.ai.features.FeatureBrain.run(ctx, feature, sure = !tainted || !app.vigil.security.agent.Asks.now.everyday) }
            return
        }
        // Something their mail knows. Ahead of the tasks, so "find the invoice from Acme" looks in the mail that is remembered.
        val mail = if (material.isBlank()) app.vigil.security.email.memory.MailAsk.parse(ctx, meant.words) else null
        if (mail != null && mail.sure) {
            run(title) { app.vigil.security.email.memory.MailAsk.answer(ctx, mail) ?: AgentFlow.question("I could not read your mail just now. Try again.") }
            return
        }
        // Tasks, in looser words or several at once. Also read from the person's own words only.
        val requests = AgentFlow.requests(ctx, meant.words)
        val guess = requests == null && command == null && Understand.worthGuessing(meant.words)
        if (away && (requests != null || command != null || guess)) { hold(title); return }
        run(title) {
            val answer = (if (mail != null) app.vigil.security.email.memory.MailAsk.answer(ctx, mail) else null)
                ?: (if (requests == null && command == null && material.isBlank()) AiAssistant.fromFiles(ctx, asked, fileBefore, false, it) else null)
                ?: if (requests != null) AgentFlow.run(ctx, requests, meant.words, tainted)
            else (if (guess) AgentFlow.guess(ctx, meant.words) else null)
                ?: command?.let { c -> PhoneAssist.handle(ctx, c, tainted) }
                ?: (if (command == null && !chat && !tainted && (!talking || AskRouting.looksLikeCommand(meant.words))) app.vigil.security.ai.features.FeatureBrain.guess(ctx, meant.words) else null)
                ?: if (command is app.vigil.security.ai.phone.PhoneCommand.Scan) PersonalAi.ask(ctx, command.phrase, history, quotedBefore, it)
                else if (chat) (if (material.isBlank()) AgentFlow.brain(ctx, asked, if (quotedBefore) emptyList() else history) else null)
                    ?: AiAssistant.general(ctx,asked,history,material,quotedBefore,it)
                else (if (talking) Companion.withoutModel(ctx, asked) else null) ?: PersonalAi.ask(ctx, asked, history, quotedBefore, it)
            // Say how the sentence was filled in, so a wrong guess is seen.
            if (meant.changed) answer.copy(note = listOf(tr("I took that as:") + " " + meant.words, answer.note).filter { n -> n.isNotBlank() }.joinToString(" ")) else answer
        }
    }

    fun clear() {
        if (busy) return
        turns.clear()
        threadStart = 0L
        confirm.clear()
        followups.clear()
        waitingForWords = false
        excerpt = ""
        draft = ""
        AiAssistant.clearHistory()
    }

    override fun onCleared() { if (!AgentRunner.active) LocalLlm.stop(); job?.cancel(); AiAssistant.clearHistory() }
}

/** The text without a "Check message:" in front, in English or in the app's language. */
private fun withoutCheck(draft: String): String {
    val known = listOf("message", "link", "payment", "email", "receipt", "subscription").flatMap { listOf("Check $it:", tr("Check $it:")) }
    return known.firstOrNull { draft.startsWith(it, ignoreCase = true) }?.let { draft.drop(it.length).trimStart() } ?: draft
}

private enum class Review { SAVE, DNS, NETWORK, REPORT }

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun AiAssistantScreen() {
    val session: AssistantSession = viewModel()
    // What was asked in the background and needs the screen is put in the box, to be sent by the person.
    if (app.vigil.security.edition.Edition.FULL) androidx.lifecycle.compose.LifecycleEventEffect(Lifecycle.Event.ON_RESUME) {
        app.vigil.security.voice.PendingAsk.take()?.let { if (session.draft.isBlank()) session.draft = it }
    }
    LaunchedEffect(session) {
        SensorExcerpt.consume()?.let { reading ->
            session.excerpt = reading
            session.general = true
            if(session.draft.isBlank()) session.draft = "Explain this observation and its limitations."
        }
    }
    val ctx = LocalContext.current.applicationContext
    val events = app.vigil.security.ui.screens.currentActivity()
    val list = rememberLazyListState()
    var tools by remember { mutableStateOf(false) }
    var liveTalk by remember { mutableStateOf(false) }
    var subscriptions by remember { mutableStateOf(false) }
    var settings by remember { mutableStateOf(false) }
    var assistantTasks by remember { mutableStateOf(false) }
    var review by remember { mutableStateOf<Pair<Review, Answer?>?>(null) }
    var notice by remember { mutableStateOf("") }
    val aloud = rememberReadAloud { notice = it }
    var statuses by remember { mutableStateOf(emptyList<FeatureHealth.Item>()) }
    var now by remember { mutableLongStateOf(System.currentTimeMillis()) }
    val owner = androidx.lifecycle.compose.LocalLifecycleOwner.current
    LaunchedEffect(owner) {
        owner.lifecycle.repeatOnLifecycle(Lifecycle.State.STARTED) {
            while (isActive) {
                now = System.currentTimeMillis()
                statuses = withContext(Dispatchers.IO) { runCatching { PersonalAi.health(ctx) }.getOrDefault(emptyList()) }
                delay(30_000)
            }
        }
    }
    val recent = remember(events, now) { PersonalAi.recent(events, maxOf(now, System.currentTimeMillis())) }
    val gaps = remember(statuses) { PersonalAi.priority(statuses) }
    val picker = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri: Uri? ->
        val type = session.attachment
        session.attachment = null
        if (uri != null && type != null) session.run(type.label) { PersonalAi.attachment(ctx, uri, type) }
    }
    val scope = rememberCoroutineScope()
    fun toggle(on: Boolean) {
        scope.launch {
            val success = withContext(Dispatchers.IO) { runCatching { BriefingWorker.configure(ctx, on) }.isSuccess }
            session.enabled = BriefingWorker.enabled(ctx)
            if (!success) notice = "Could not update briefings. Check notification settings and your plan."
        }
    }
    val permission = rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) {
        if (it) toggle(true) else notice = "Allow notifications before enabling briefings."
    }
    // The model starts loading while the person types.
    LaunchedEffect(session.general) { if (session.general) withContext(Dispatchers.IO) { runCatching { LocalLlm.warm(ctx) } } }
    val soFar by AiAssistant.soFar.collectAsStateWithLifecycle()
    val thoughts by AiAssistant.thinking.collectAsStateWithLifecycle()
    val model by LocalLlm.state.collectAsStateWithLifecycle()
    val busy = session.busy
    var dictation by remember { mutableStateOf<String?>(null) }
    var cancelRecording by remember { mutableIntStateOf(0) }
    val document = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        if (uri != null) scope.launch {
            try {
                val content = withContext(Dispatchers.IO) {
                    checkNotNull(ctx.contentResolver.openInputStream(uri)).bufferedReader(Charsets.UTF_8).use { reader ->
                        val chars = CharArray(16001)
                        var n = 0
                        while (n < chars.size) {
                            val read = reader.read(chars,n,chars.size-n)
                            if (read < 0) break
                            n += read
                        }
                        require(n in 1..16000)
                        String(chars,0,n).also { require(it.isNotBlank() && '\u0000' !in it && '\uFFFD' !in it) }
                    }
                }
                session.excerpt = content
                session.general = true
            } catch (e: CancellationException) { throw e }
            catch (_: Exception) { notice = "Choose a UTF-8 text file up to 16,000 characters." }
        }
    }
    var tab by remember { mutableStateOf(AskTab.CHAT) }
    var jump by remember { mutableIntStateOf(-1) }
    var confirmClear by remember { mutableStateOf(false) }
    val focus = androidx.compose.ui.platform.LocalFocusManager.current
    fun showChat(index: Int = -1) {
        jump = index
        tab = AskTab.CHAT
    }
    androidx.activity.compose.BackHandler(tab != AskTab.CHAT) { showChat() }
    LaunchedEffect(tab, session.turns.lastOrNull(), busy) {
        if (tab == AskTab.CHAT && session.turns.isNotEmpty()) {
            list.scrollToItem(jump.takeIf { it in session.turns.indices } ?: session.turns.lastIndex)
            jump = -1
        }
    }
    if (confirmClear) AlertDialog(
        onDismissRequest = { confirmClear = false },
        title = { Text("Clear this conversation?") },
        text = { Text("This removes the questions and answers in this session.") },
        confirmButton = { TextButton({
            aloud("")
            session.clear()
            confirmClear = false
            showChat()
        }, enabled = !busy) { Text("Clear chat") } },
        dismissButton = { TextButton({ confirmClear = false }) { Text("Cancel") } }
    )
    Column(Modifier.fillMaxSize().imePadding().padding(horizontal = 16.dp)) {
        app.vigil.security.ui.SecurityPanel {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Column(Modifier.weight(1f)) {
                    Text("Ask ShieldLark", modifier = Modifier.asHeading(), style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.Bold)
                    Text(if (AiLab.enabled) "Developer test · Ask anything · Local CPU" else if (session.general) "Offline chat · Check important answers" else "ShieldLark tools and offline chat", style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.primary)
                }
                IconButton({ aloud("") }) { Icon(Icons.Default.VolumeOff, "Stop reading") }
                if (tab == AskTab.HISTORY && session.turns.isNotEmpty())
                    IconButton({ confirmClear = true }, enabled = !busy) { Icon(Icons.Default.DeleteOutline, "Clear chat") }
                IconButton({ settings = true }, enabled = !busy) { Icon(Icons.Default.Settings, "AI settings") }
            }
        }
        ScrollableTabRow(edgePadding = 0.dp, selectedTabIndex = tab.ordinal, containerColor = Color.Transparent) {
            AskTab.entries.forEach { target ->
                Tab(selected = tab == target, enabled = !busy && dictation == null, onClick = {
                    focus.clearFocus()
                    tab = target
                }, text = { Text(target.title, fontWeight = FontWeight.SemiBold) })
            }
        }
        if (tab == AskTab.HISTORY) {
            LazyColumn(Modifier.weight(1f).fillMaxWidth(), contentPadding = PaddingValues(vertical = 16.dp)) {
                item {
                    Text("This session", Modifier.asHeading(), style = MaterialTheme.typography.titleMedium)
                    if (session.turns.isEmpty()) Text("Your questions will appear here.",
                        style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    Spacer(Modifier.height(12.dp))
                }
                items(session.turns.size) { offset ->
                    val index = session.turns.lastIndex - offset
                    val turn = session.turns[index]
                    ListItem(
                        modifier = Modifier.clickable(role = Role.Button) { showChat(index) },
                        headlineContent = { Text(raw(app.vigil.security.i18n.I18n.trWhole(turn.question)),
                            maxLines = 2, overflow = androidx.compose.ui.text.style.TextOverflow.Ellipsis) },
                        supportingContent = { Text(PersonalAi.time(turn.answer.at)) },
                        trailingContent = { Icon(Icons.Default.ChevronRight, null) }
                    )
                    HorizontalDivider()
                }
            }
        } else if (tab == AskTab.CHECKS || tab == AskTab.SHORTCUTS) {
            key(tab) {
                LazyColumn(Modifier.weight(1f).fillMaxWidth(), contentPadding = PaddingValues(vertical = 16.dp)) {
                    item {
                        @Composable fun shortcut(label: String, icon: androidx.compose.ui.graphics.vector.ImageVector = Icons.Default.Shield, action: () -> Unit) {
                            ListItem(
                                modifier = Modifier.clickable(role = Role.Button, enabled = !busy) { showChat(); action() },
                                leadingContent = {
                                    Surface(shape = RoundedCornerShape(12.dp), color = MaterialTheme.colorScheme.primaryContainer) {
                                        Icon(icon, null, Modifier.padding(10.dp).size(20.dp))
                                    }
                                },
                                headlineContent = { Text(label, fontWeight = FontWeight.Medium) },
                                trailingContent = { Icon(Icons.Default.ChevronRight, null) }
                            )
                        }
                        if (tab == AskTab.CHECKS) {
                            Text("Check something", Modifier.asHeading(), style = MaterialTheme.typography.titleMedium)
                            listOf("Message", "Link", "Payment", "Email", "Receipt").forEach { label ->
                                shortcut("Check ${label.lowercase()}") {
                                    session.general = false
                                    session.excerpt = ""
                                    session.draft = tr("Check ${label.lowercase()}:") + " " + withoutCheck(session.draft)
                                }
                            }
                            shortcut("Subscriptions", Icons.Default.CalendarToday) { subscriptions = true }
                            shortcut("Tools", Icons.Default.Build) { tools = true }
                        } else {
                            @Composable fun heading(title: String) {
                                Text(title, Modifier.padding(vertical = 10.dp).asHeading(),
                                    style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.Bold)
                            }
                            heading("Daily tasks")
                            shortcut("Daily briefing", Icons.Default.Today) { session.send("Daily briefing") }
                            shortcut("Phone checkup", Icons.Default.Security) { session.send("Check my phone and tell me what to fix first") }
                            shortcut("Subscriptions", Icons.Default.CalendarToday) { subscriptions = true }
                            heading("Messages and files")
                            shortcut("Read new emails", Icons.Default.Email) { session.send("Read my new emails", own = true) }
                            if (app.vigil.security.edition.Edition.FULL)
                                shortcut("Read new SMS", Icons.Default.ChatBubbleOutline) { session.send("Read my new SMS", own = true) }
                            shortcut("Ask about text", Icons.Default.Description) { document.launch(arrayOf("text/plain","text/markdown","text/csv")) }
                            shortcut("Learn from a file", Icons.Default.School) { EventNav.request.value = "train" }
                            heading("Alerts")
                            shortcut("${recent.size} alerts · 24h", Icons.Default.Notifications) { session.send("Show alerts") }
                            shortcut(if (statuses.isEmpty()) "Protection status" else "${gaps.size} need attention") { session.send("Protection gaps") }
                            shortcut("Connect my alerts", Icons.Default.AddCircleOutline) { session.send("Connect my alerts") }
                            shortcut("Linked alerts", Icons.Default.Link) { session.send("Linked alerts") }
                            val pinned = statuses.distinctBy { it.route }.filter { it.route in session.pins }
                            if (pinned.isNotEmpty()) heading("Pinned tools")
                            pinned.forEach { tool ->
                                shortcut(tool.name, Icons.Default.Star) { session.run(tool.name) { PersonalAi.protection(PersonalAi.health(ctx), tool.route) } }
                            }
                        }
                    }
                }
            }
        } else {
            var modeMenu by remember { mutableStateOf(false) }
            Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                Box(Modifier.weight(1f)) {
                    TextButton({ modeMenu = true }, enabled = !busy && dictation == null) {
                        Text(if (session.general) "Ask anything" else "ShieldLark tools", Modifier.weight(1f, fill = false))
                        Icon(Icons.Default.ArrowDropDown, null)
                    }
                    DropdownMenu(modeMenu, { modeMenu = false }) {
                        DropdownMenuItem(text = { Text("ShieldLark tools") }, onClick = {
                            session.general = false
                            session.excerpt = ""
                            modeMenu = false
                        })
                        DropdownMenuItem(text = { Text("Ask anything") }, onClick = {
                            session.general = true
                            modeMenu = false
                        })
                    }
                }
                TextButton({ aloud(""); liveTalk = true }, enabled = !busy && dictation == null) {
                    Icon(Icons.Default.Mic, null, Modifier.size(18.dp))
                    Spacer(Modifier.width(4.dp))
                    Text("Talk")
                }
            }
            LazyColumn(Modifier.weight(1f).fillMaxWidth(), state = list, verticalArrangement = Arrangement.spacedBy(12.dp), contentPadding = PaddingValues(vertical = 8.dp)) {
                if (session.turns.isEmpty()) item {
                    Column(Modifier.fillMaxWidth(), verticalArrangement = Arrangement.spacedBy(12.dp)) {
                        app.vigil.security.ui.Filament(Modifier.fillMaxWidth().height(58.dp),
                            if (busy) app.vigil.security.ui.Pulse.Thinking else app.vigil.security.ui.Pulse.Idle)
                        Text(if (session.general) "Ask about any topic" else "How can I help?",
                            Modifier.asHeading(), style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.Bold)
                        if (session.general) {
                            Text("Check important answers. Switch to ShieldLark tools for phone scans.")
                        } else {
                            TextButton({ tab = AskTab.CHECKS }, enabled = !busy) { Text("Check a message, link or payment") }
                            val top = recent.firstOrNull()
                            if (top != null) {
                                OutlinedCard(onClick = { session.run("Explain this alert") { PersonalAi.explain(top, ctx) } },
                                    enabled = !busy, modifier = Modifier.fillMaxWidth()) {
                                    Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                                        Text("Explain alert", fontWeight = FontWeight.Bold)
                                        Text("${top.severity} · ${top.title.take(120)}")
                                        Text(PersonalAi.time(top.ts), style = MaterialTheme.typography.labelMedium)
                                    }
                                }
                            }
                            FilledTonalButton({ session.send("Check my phone and tell me what to fix first") }, enabled = !busy) {
                                Text("Phone checkup")
                            }
                        }
                    }
                }
                items(session.turns) { turn ->
                    val a = turn.answer
                    Column(Modifier.fillMaxWidth(), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                        Surface(Modifier.align(Alignment.End).widthIn(max = 320.dp), shape = RoundedCornerShape(18.dp),
                            color = MaterialTheme.colorScheme.primaryContainer) { Text(raw(app.vigil.security.i18n.I18n.trWhole(turn.question)), Modifier.padding(12.dp)) }
                        Text("${a.source} · ${PersonalAi.time(a.at)}", style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.primary)
                        ThinkingCard(a.thinking, live = false)
                        // A knowledge answer is shown as a card built from the playbook; everything else stays plain text.
                        if (a.senderChecks.isNotEmpty()) SenderCenter(a.senderChecks)
                        val card = a.card
                        if (card != null) app.vigil.security.ui.SectionCard(card.title) { app.vigil.security.knowledge.AnswerCardContent(card) }
                        else if (a.mailView != null) MailCards(a.mailView)
                        else SelectionContainer { if (a.source == AiAssistant.MODEL || a.source == Learned.SOURCE) app.vigil.security.ui.RichText(a.text)
                            else Text(if (a.verbatim) raw(a.text) else a.text, style = MaterialTheme.typography.bodyMedium) }
                        a.action?.let { action -> Button({ session.tapped(action)?.let { notice = it } }, enabled = !busy) { Text(raw(action.label)) } }
                        if (a.basedOn.isNotEmpty()) Text("Based on: ${a.basedOn.joinToString(" · ")}", style = MaterialTheme.typography.bodySmall)
                        if (a.note.isNotEmpty()) Text(if (a.source == Learned.SOURCE) raw(a.note) else a.note, style = MaterialTheme.typography.bodySmall)
                        if (a.stopped) Text("Stopped.", style = MaterialTheme.typography.bodySmall)
                        Row(Modifier.horizontalScroll(rememberScrollState()), verticalAlignment = Alignment.CenterVertically) {
                            if (session.turns.lastOrNull() === turn && session.excerpt.isBlank() && !a.quoted && !a.stopped && !AiLab.enabled) {
                                val progress = a.guideProgress
                                val guide = progress?.card ?: a.card
                                if (guide != null) {
                                    if ((progress?.step ?: -1) + 1 < guide.steps.size) {
                                        SuggestionChip({ session.send("What next?",chat=session.general,own=true) },
                                            { Text(if ((progress?.step ?: -1) < 0) "First step" else "Next step") }, enabled = !busy)
                                    }
                                    if ((progress?.sign ?: -1) + 1 < guide.signs.size) {
                                        SuggestionChip({ session.send("What should I look for?",chat=session.general,own=true) },
                                            { Text("Warning signs") }, enabled = !busy)
                                    }
                                }
                            }
                            if (a.source == PhoneCheckup.SOURCE && a.route != null) {
                                SuggestionChip({ session.send("Check my phone") }, { Text("Check again") }, enabled = !busy)
                            }
                            if (a.guideKey?.startsWith("plan/") == true && session.turns.lastOrNull() === turn && session.excerpt.isBlank()) {
                                for (label in listOf("Trade-offs", "Verification checklist")) {
                                    if (label != a.source) SuggestionChip({
                                        if (AiLab.enabled && session.general) session.send(label,chat = true,own = true)
                                        else TrainedAdvice.answer(label, a.guideKey)?.let { reply ->
                                            session.run(label) { reply }
                                        }
                                    }, { Text(label) }, enabled = !busy)
                                }
                            }
                            if (a.source != AiAssistant.MODEL && a.text.isNotBlank()) TextButton({
                                // A knowledge card is long; its summary and steps are what fits the small model's prompt.
                                session.excerpt = a.card?.let { c -> (listOf(c.title, c.summary) + c.steps.mapIndexed { i, step -> "${i + 1}. $step" }).joinToString("\n").take(1600) } ?: a.text
                                session.general = true
                                session.draft = tr("Explain this result in plain language.")
                            }, enabled = !busy) { Text("Ask about this") }
                            IconButton({ aloud(a.text) }) { Icon(Icons.Default.VolumeUp, "Read answer aloud") }
                            if (a.route == app.vigil.security.agent.AgentFlow.GET_MODEL) Button({ settings = true }, enabled = !busy) { Text("Get the stronger AI") }
                            a.route?.takeIf { it != app.vigil.security.agent.AgentFlow.GET_MODEL }?.let { route -> TextButton({ EventNav.request.value = route }) { Text("Open ${FeatureGuide.tools.firstOrNull { it.route == route }?.name ?: route}") } }
                            if (a.source == "Subscriptions") TextButton({ subscriptions = true }) { Text("Review subscriptions") }
                            if (a.saveable) TextButton({ review = Review.SAVE to a }, enabled = !busy) { Text("Save report") }
                            if (!app.vigil.security.edition.Edition.FULL && a.source == AiAssistant.MODEL) TextButton({ review = Review.REPORT to a }, enabled = !busy) { Text("Report answer") }
                            if (a.blockHost != null) TextButton({ review = Review.DNS to a }, enabled = !busy) { Text(if (a.undo) "Undo block" else "Block domain") }
                        }
                        HorizontalDivider()
                    }
                }
                // The thoughts come first, and stay above the answer while it is written.
                val shown = soFar.takeIf { busy }
                if (busy && (shown != null || !thoughts.empty)) item(key = "so-far") {
                    Column(Modifier.fillMaxWidth(), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                        Surface(Modifier.align(Alignment.End).widthIn(max = 320.dp), shape = RoundedCornerShape(18.dp),
                            color = MaterialTheme.colorScheme.primaryContainer) { Text(raw(app.vigil.security.i18n.I18n.trWhole(session.asking)), Modifier.padding(12.dp)) }
                        ThinkingCard(thoughts, live = shown == null)
                        val a = shown ?: return@Column
                        Text(a.source, style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.primary)
                        if (a.senderChecks.isNotEmpty()) SenderCenter(a.senderChecks)
                        val card = a.card
                        if (card != null) app.vigil.security.ui.SectionCard(card.title) { app.vigil.security.knowledge.AnswerCardContent(card) }
                        else app.vigil.security.ui.RichText(a.text)
                    }
                }
            }
            LaunchedEffect(soFar != null, thoughts.empty) { if (busy && (soFar != null || !thoughts.empty)) list.scrollToItem(session.turns.size) }
            if (busy) {
                LinearProgressIndicator(Modifier.fillMaxWidth())
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text(if (model is LocalLlm.State.Downloading) "Preparing offline model · ${(model as LocalLlm.State.Downloading).pct}%" else if (soFar?.card != null) "Adding a short note…" else "Working on this phone…", modifier = Modifier.weight(1f))
                    TextButton({ AgentRunner.stop(); LocalLlm.stop() }) { Text("Stop") }
                }
            }
            AgentCard(canRun = !busy) { session.send(it) }
            if (session.general && session.excerpt.isNotEmpty()) {
                OutlinedTextField(session.excerpt, { session.excerpt=it }, Modifier.fillMaxWidth(), enabled=!busy, maxLines=3,
                    label={ Text("Text included with each question · edit to shorten") },
                    trailingIcon={ IconButton({session.excerpt=""},enabled=!busy){Icon(Icons.Default.Close,"Detach text")} })
            }
            if (notice.isNotBlank()) TextButton({ notice = "" }) { Text(notice) }
            if (dictation != null) Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                Text("Listening · Tap stop to review", Modifier.weight(1f), style = MaterialTheme.typography.bodySmall)
                TextButton({ cancelRecording++ }) { Text("Cancel") }
            }
            Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                IconButton({ tools = true }, enabled = !busy && dictation == null) { Icon(Icons.Default.AddCircleOutline, "Tools") }
                OutlinedTextField(dictation?.let { (session.draft + " " + it).trim() } ?: session.draft,
                    { session.draft = it }, Modifier.weight(1f), readOnly = dictation != null, maxLines = 4,
                    placeholder = { Text(if (session.general) "Ask anything" else "Ask ShieldLark") }, shape = RoundedCornerShape(18.dp))
                Dictate(!busy, { dictation = it }, cancelRecording, { session.draft = (session.draft + " " + it).trim() }, { notice = it })
                IconButton({ session.send(session.draft, session.general, own = true); session.draft = "" }, enabled = !busy && dictation == null && session.draft.isNotBlank()) {
                    Icon(Icons.Default.Send, "Send")
                }
            }
        }
    }

    if (liveTalk) LiveConversation(session) { liveTalk = false }
    if (subscriptions) SubscriptionSheet(
        close = { subscriptions = false },
        paste = { subscriptions = false; session.general=false; session.excerpt=""; session.draft = tr("Check subscription:") + " " + withoutCheck(session.draft) },
        reminders = { subscriptions = false; tools = true }
    )
    if (settings) AssistantAiSettings { settings = false }
    if (assistantTasks) AgentSettings { assistantTasks = false }
    if (tools) ModalBottomSheet(onDismissRequest = { tools = false }) {
        var filter by remember { mutableStateOf("") }
        LazyColumn(Modifier.fillMaxWidth().padding(horizontal = 18.dp).navigationBarsPadding()) {
            item {
                Text("Personal AI tools", modifier = Modifier.asHeading(), style = MaterialTheme.typography.titleLarge)
                Row(modifier = Modifier.toggleRow(session.enabled) { on ->
                        if (on && android.os.Build.VERSION.SDK_INT >= 33 && !Notifier.canNotify(ctx)) permission.launch(android.Manifest.permission.POST_NOTIFICATIONS)
                        else toggle(on)
                    }, verticalAlignment = Alignment.CenterVertically) {
                    Column(Modifier.weight(1f)) {
                        Text("Daily briefing and reminders", fontWeight = FontWeight.SemiBold)
                        Text("Includes subscription dates due within seven days and protection changes. Android may delay delivery.", style = MaterialTheme.typography.bodySmall)
                    }
                    Switch(checked = session.enabled, onCheckedChange = null)
                }
                if (session.enabled && !BriefingWorker.available(ctx)) Text("Notifications are blocked in Android settings.")
                TextButton({ tools = false; assistantTasks = true }) { Text("Assistant tasks and advanced brain") }
                OutlinedTextField(filter, { filter = it }, placeholder = { Text("Find a tool or protection") }, modifier = Modifier.fillMaxWidth(), singleLine = true)
            }
            items(listOf("Full audit", "Privacy checkup", "Password health", "Scan for stalkerware", "Verify evidence", "Explain latest alert", "Network scan").filter { it.contains(filter, true) }) { q ->
                TextButton({ tools = false; if (q == "Network scan") review = Review.NETWORK to null else session.send(q) }) { Text(q) }
            }
            items(Attachment.entries.filter { it.label.contains(filter, true) }) { type ->
                TextButton({
                    tools = false
                    if (!Licensing.has(type.feature)) EventNav.request.value = "license" else {
                        session.attachment = type
                        runCatching { picker.launch(arrayOf(type.mime)) }.onFailure { notice = "File picker unavailable." }
                    }
                }) { Text(type.label) }
            }
            item { HorizontalDivider(); Text("ShieldLark feature guide", modifier = Modifier.asHeading(), style = MaterialTheme.typography.titleMedium) }
            items(FeatureGuide.tools.filter { tool -> tool.aliases.any { it.contains(filter,true) } || tool.help.contains(filter,true) }) { tool ->
                ListItem(headlineContent={ Text(tool.name) }, supportingContent={ Text(tool.help) },
                    modifier=Modifier.clickable(role = Role.Button) {
                        tools=false
                        session.run(tool.name) { FeatureGuide.answer(tool,PersonalAi.health(ctx)) }
                    })
            }
            item { HorizontalDivider(); Text("Protections", modifier = Modifier.asHeading(), style = MaterialTheme.typography.titleMedium) }
            items(statuses.filter { it.name.contains(filter, true) || it.center.contains(filter, true) || it.route.contains(filter, true) }) { item ->
                ListItem(headlineContent = { Text(item.name) }, supportingContent = { Text(PersonalAi.label(item.state)) },
                    trailingContent = {
                        val pinned = item.route in session.pins
                        IconButton({ session.pin(item.route) }) {
                            Icon(if (pinned) Icons.Default.Star else Icons.Default.StarBorder, if (pinned) "Unpin protection" else "Pin protection")
                        }
                    },
                    modifier = Modifier.clickable(role = Role.Button) {
                        tools = false
                        session.run(item.name) { PersonalAi.protection(PersonalAi.health(ctx), item.route) }
                    })
            }
        }
    }
    review?.let { (action, answer) ->
        val title = when (action) {
            Review.SAVE -> "Save this report?"
            Review.DNS -> if (answer?.undo == true) "Remove domain rule?" else "Block this domain?"
            Review.NETWORK -> "Check this network?"
            Review.REPORT -> "Report this AI answer?"
        }
        val detail = when (action) {
            Review.SAVE -> "Store the displayed findings in encrypted Evidence Center. The report may contain personal details."
            Review.DNS -> "Change the DNS Guard rule for ${answer?.blockHost} and its subdomains. This can affect all apps using DNS Guard."
            Review.NETWORK -> "Threat Radar will use available Wi-Fi and cell observations and contact test sites to check connection security."
            Review.REPORT -> "Send this one answer to ShieldLark because it is offensive, harmful or wrong. Your question and the rest of the chat are not sent. If the answer repeats personal details, they are in it."
        }
        AlertDialog(onDismissRequest = { review = null }, title = { Text(title) }, text = { Text(detail) },
            dismissButton = { TextButton({ review = null }) { Text("Cancel") } },
            confirmButton = { Button({
                review = null
                session.run(title) {
                    when (action) {
                        Review.SAVE -> PersonalAi.save(requireNotNull(answer))
                        Review.DNS -> PersonalAi.changeBlock(ctx, requireNotNull(answer))
                        Review.NETWORK -> PersonalAi.network(ctx)
                        Review.REPORT -> PersonalAi.reportAnswer(requireNotNull(answer))
                    }
                }
            }) { Text("Confirm") } })
    }
}

/** What Vigil did and thought. Open while it thinks, folded once the answer is there. */
@Composable
internal fun ThinkingCard(t: Thinking, live: Boolean) {
    if (t.empty) return
    var open by remember(live) { mutableStateOf(false) }
    val lines = remember(t) { t.steps + t.text.split('\n').filter { it.isNotBlank() } }
    Surface(Modifier.fillMaxWidth(), shape = RoundedCornerShape(14.dp), color = MaterialTheme.colorScheme.surfaceVariant) {
        Column(Modifier.clickable(onClickLabel = tr(if (open) "Hide the thinking" else "Show the thinking"), role = androidx.compose.ui.semantics.Role.Button) { open = !open }.padding(12.dp),
            verticalArrangement = Arrangement.spacedBy(6.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                if (live) CircularProgressIndicator(Modifier.size(14.dp), strokeWidth = 2.dp)
                Text(if (live) "Thinking" else "Analysis details", Modifier.weight(1f), style = MaterialTheme.typography.labelLarge, color = MaterialTheme.colorScheme.onSurfaceVariant)
                Icon(if (open) Icons.Default.ExpandLess else Icons.Default.ExpandMore, null, tint = MaterialTheme.colorScheme.onSurfaceVariant)
            }
            // While it thinks, the newest thoughts stay in view.
            if (open) (if (live) lines.takeLast(7) else lines).forEach { line ->
                androidx.compose.material3.Text(line, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant,
                    fontWeight = if (line.endsWith(':')) FontWeight.SemiBold else null)
            }
        }
    }
}
