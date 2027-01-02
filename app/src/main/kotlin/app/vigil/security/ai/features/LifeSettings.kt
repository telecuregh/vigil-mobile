package app.vigil.security.ai.features

import app.vigil.security.BuildConfig
import app.vigil.security.agent.Brain
import app.vigil.security.agent.ControlDriver
import app.vigil.security.agent.ControlStore
import app.vigil.security.agent.LearningStore
import app.vigil.security.ai.ConversationMemory
import app.vigil.security.ai.PersonalAi
import app.vigil.security.ai.Subscriptions
import app.vigil.security.ai.features.Life.outside
import app.vigil.security.ai.features.Life.say
import app.vigil.security.antitheft.DeviceAdmin
import app.vigil.security.core.CrashReporter
import app.vigil.security.core.Notifier
import app.vigil.security.core.Prefs
import app.vigil.security.edition.Edition
import app.vigil.security.enterprise.Enrollment
import app.vigil.security.enterprise.EnterpriseClient
import app.vigil.security.enterprise.FleetCommandVerifier
import app.vigil.security.i18n.raw
import app.vigil.security.knowledge.KnowledgeHub
import app.vigil.security.license.Licensing
import app.vigil.security.license.Licensing.Feature
import app.vigil.security.money.Item
import app.vigil.security.money.Money
import app.vigil.security.money.MoneyHub
import app.vigil.security.money.MoneyText
import app.vigil.security.money.MoneyWorker
import app.vigil.security.ui.theme.ThemeMode
import app.vigil.security.ui.theme.ThemeState
import app.vigil.security.update.PhoneUpdates
import app.vigil.security.update.UpdateManager
import app.vigil.security.update.UpdateScheduler
import app.vigil.security.update.UpdateState
import app.vigil.security.voice.BackgroundListening
import app.vigil.security.voice.BackgroundPrefs
import app.vigil.security.voice.VoicePrefs
import app.vigil.security.voice.neural.NeuralVoice
import java.time.LocalDate

/** Settings, crash reports, updates, license, organization, subscriptions and knowledge. */
internal object LifeSettings {
    private val settings = FeatureLink("settings", listOf("vigil settings", "vigil preferences", "app settings"),
        facts = Life.facts { ctx ->
            say(if (Notifier.canNotify(ctx)) "ShieldLark may show notifications." else "Android is blocking ShieldLark's notifications, so no warning can appear.")
            say(when (ThemeState.mode.value) { ThemeMode.SYSTEM -> "The look follows the phone's light or dark setting."; ThemeMode.DARK -> "The look is always dark."; else -> "The look is always light." })
            say("Things you told ShieldLark that it remembers: ${ConversationMemory.all(ctx).size}")
            say("Habits learned on this phone: ${LearningStore.all(ctx).habits.size}")
            say(if (Prefs.ownNumber.isBlank()) "Your own number is not saved, so calls that copy it cannot be spotted." else "Your own number is saved, to spot calls that copy it.")
        },
        switches = listOfNotNull(
            Life.preference("metric", "Kilometers", listOf("metric units", "km", "kilometers and km/h", "metric"), { Prefs.unitsMetric }) { _, v -> Prefs.unitsMetric = v },
            Life.preference("expert", "Expert mode", listOf("expert view", "expert details"), { Prefs.expertMode }) { _, v -> Prefs.expertMode = v },
            if (!Edition.FULL) null else FeatureSwitch("background", "Keep listening in the background",
                listOf("background listening", "listening in the background", "hey vigil in the background", "hands free listening"),
                { BackgroundListening.running.value || Life.starting("background") }, { ctx -> Life.closed("settings") ?: listen(ctx) },
                { ctx -> Life.closed("settings") ?: run { Life.onMain { BackgroundListening.stop(ctx) }; Outcome.Done("Background listening is off.") } }),
            if (!Edition.FULL) null else Life.preference("every_time", "Require \"Hey ShieldLark\" every time", listOf("hey vigil every time", "wake words every time", "wake phrase every time"),
                { BackgroundPrefs.everyTime(it) }) { ctx, v -> BackgroundPrefs.setEveryTime(ctx, v) },
            Life.preference("talk_over", "Interrupt ShieldLark by talking", listOf("talk over", "talking over you", "interrupting by voice", "barge in", "voice interruption"),
                { VoicePrefs.talkOver(it) }) { ctx, v -> VoicePrefs.setTalkOver(ctx, v) },
            Life.preference("greet", "Greet me when I open ShieldLark", listOf("greeting", "voice greeting", "welcome greeting", "greetings"),
                { VoicePrefs.greetOnOpen(it) }) { ctx, v -> VoicePrefs.setGreetOnOpen(ctx, v) },
            if (!Edition.FULL) null else FeatureSwitch("natural_voice", "Use the natural voice", listOf("natural voice", "human voice", "natural sounding voice"),
                { NeuralVoice.installed(it) && NeuralVoice.on(it) },
                { ctx -> Life.closed("settings") ?: if (!NeuralVoice.installed(ctx)) Outcome.NeedsYou("The natural voice is not on this phone yet. Download it here first.", "settings")
                    else { NeuralVoice.setOn(ctx, true); Outcome.Done("The natural voice is on.") } },
                { ctx -> Life.closed("settings") ?: run { NeuralVoice.setOn(ctx, false); Outcome.Done("The natural voice is off. The phone's own voice is used.") } }),
            Life.preference("memory", "Remember what I tell ShieldLark", listOf("conversation memory", "remembering", "remembering what i say", "vigil memory", "your memory"),
                { ConversationMemory.enabled(it) }) { ctx, v -> ConversationMemory.setEnabled(ctx, v) },
            Life.preference("learning", "Learn from how I use it", listOf("learning", "learning my habits", "habit learning", "learning from me"),
                { LearningStore.enabled(it) }) { ctx, v -> LearningStore.setEnabled(ctx, v) },
            if (!Edition.FULL) null else Life.yours("control", "Let ShieldLark control this phone", listOf("phone control", "controlling my phone", "control of my phone", "controlling this phone"), "settings",
                "Phone control lets ShieldLark tap and type for you. Only you can turn that on, here.",
                off = { ctx -> Life.onMain { ControlStore.setEnabled(ctx, false); ControlDriver.stop(ctx) }; Outcome.Done("Phone control is off.") }) { ControlStore.enabled(it) },
            Life.yours("advanced", "Advanced brain", listOf("the stronger ai", "server ai", "advanced ai", "cloud brain"), "assistant",
                "Advanced brain sends your requests and the words on the screen to your ShieldLark server. Read that and decide yourself, under Assistant tasks and advanced brain.",
                off = { ctx -> Brain.set(ctx, false); Outcome.Done("Advanced brain is off.") }) { Brain.enabled(it) },
        ))

    private fun listen(ctx: android.content.Context): Outcome {
        if (!Licensing.has(Feature.AI_ASSISTANT)) return Life.noPlan(Feature.AI_ASSISTANT)
        BackgroundListening.blocked(ctx)?.let { return Outcome.NeedsYou(it, "settings") }
        return Life.service("background", { BackgroundListening.running.value },
            { BackgroundPrefs.setOn(ctx, true); BackgroundListening.start(ctx); BackgroundListening.problem.value.isEmpty() },
            "Background listening is on. Say Hey ShieldLark at any time. It uses more battery, and Android shows its microphone sign.",
            { Outcome.NeedsYou(BackgroundListening.problem.value.ifEmpty { "Background listening has not started. Check it here." }, "settings") })
    }

    private val crashReports = FeatureLink("crash_reports", listOf("crash report", "vigil crashes", "crashes", "crash log"),
        facts = Life.facts { ctx ->
            val c = Life.crashes(CrashReporter.report(ctx))
            if (c.latest.isEmpty()) say("No crashes recorded.") else {
                say("Crashes recorded: ${c.crashes}")
                say("Times Android says it closed ShieldLark: ${c.exits}")
                say("Errors ShieldLark recovered from: ${c.caught}")
                say("Newest entry: ${c.latest}")
                if (CrashReporter.unseen(ctx)) say("There is a report you have not looked at yet.")
            }
        },
        actions = listOf(FeatureAction("check", "Check for crashes", listOf("check for vigil crashes", "crash check", "crash summary", "why did vigil close")) { ctx ->
            val c = Life.crashes(CrashReporter.report(ctx))
            Outcome.Done(if (c.latest.isEmpty()) "No crashes recorded." else Life.lines("Crashes recorded: ${c.crashes}", "Times Android says it closed ShieldLark: ${c.exits}",
                "Errors ShieldLark recovered from: ${c.caught}", "Newest entry: ${c.latest}", "Open Crash reports to read or share them. Nothing is sent by itself."))
        }))

    private val train = FeatureLink("train", listOf("train vigil", "training", "vigil training"),
        facts = Life.facts { ctx ->
            say("Examples of scams and real messages you taught: ${runCatching { app.vigil.security.core.Feedback.examples().size }.getOrDefault(0)}")
            app.vigil.security.train.Library.all(ctx).filter(app.vigil.security.train.Library::counts).partition { it.from == 0L }.let { (own, sent) ->
                say("Files you had ShieldLark learn: ${own.size}"); own.takeLast(5).forEach { say(it.name) }
                say("Files ShieldLark's makers sent: ${sent.size}"); sent.takeLast(5).forEach { say(it.name) }
            }
            say("Answers you taught: ${ConversationMemory.all(ctx).count { it.ask.isNotEmpty() }}")
            if (Edition.FULL && app.vigil.security.voice.neural.WakeTraining.available(ctx)) say(if (app.vigil.security.voice.neural.WakeTraining.trained(ctx)) "ShieldLark has learned how you say Hey ShieldLark." else "ShieldLark has not learned your voice yet.")
        })

    // ── Updates ──────────────────────────────────────────────────────

    private fun updateLine(s: UpdateState): String? = when (s) {
        is UpdateState.Available -> "A newer version is available: ${s.m.versionName}"
        is UpdateState.Downloading -> "The update is being downloaded."
        is UpdateState.Ready -> "An update is downloaded, checked and ready to install."
        is UpdateState.NeedsPermission -> "An update is ready. Android first needs you to allow ShieldLark to install it."
        UpdateState.Installing -> "The update is being installed."
        UpdateState.UpToDate -> "You have the latest version."
        else -> null
    }

    private fun updates() = FeatureLink("updates", listOf("vigil updates", "app updates", "vigil version", "vigil update"),
        facts = Life.facts { ctx ->
            say("Installed version: ${BuildConfig.VERSION_NAME}")
            say(if (UpdateManager.channelUrl().isBlank()) "This phone is not paired for updates yet." else if (PhoneUpdates.paired(ctx)) "This phone is paired for private updates." else "Updates come from your own signed channel.")
            say(if (Prefs.lastUpdateCheck > 0) "Last checked for an update: ${PersonalAi.time(Prefs.lastUpdateCheck)}" else "ShieldLark has not checked for an update yet.")
            updateLine(UpdateManager.state.value)?.let { say(it) }
        },
        switches = listOf(
            Life.preference("auto", "Download updates automatically", listOf("automatic updates", "auto updates", "auto update", "automatic update downloads", "updating automatically"),
                { Prefs.updateAutoDownload }, route = "updates", off = false) { ctx, v -> Prefs.updateAutoDownload = v; Prefs.lastUpdateCheck = 0; UpdateManager.checkIfDue(ctx) },
            Life.preference("wifi_only", "Unmetered networks only", listOf("updates on wifi only", "wifi only updates", "updating on wifi only"),
                { Prefs.updateWifiOnly }, route = "updates") { ctx, v -> Prefs.updateWifiOnly = v; UpdateScheduler.ensureScheduled(ctx) },
        ),
        actions = listOf(FeatureAction("check", "Check for updates", listOf("check for an update", "check for a new version", "check for vigil updates", "look for updates", "update check", "is there an update", "are you up to date")) { ctx ->
            if (UpdateManager.channelUrl().isBlank()) Outcome.NeedsYou("Pair this phone here first. Then ShieldLark can check for updates.", "updates")
            else {
                // As the background job asks: it only finds out. Downloading and installing stay with the screen and the schedule.
                UpdateManager.check(ctx, manual = true, backgroundTransfer = true)
                updateLine(UpdateManager.state.value)?.let { Outcome.Done(it) } ?: Outcome.Cannot("ShieldLark could not check for updates. Open Updates to see why.", "updates")
            }
        }))

    // ── License ──────────────────────────────────────────────────────

    private val license = FeatureLink("license", listOf("my plan", "vigil plan", "plan", "my subscription to vigil"),
        facts = Life.facts {
            say("Your plan: ${Licensing.tier.label}")
            Licensing.current.value?.let { l ->
                say(when { l.expiryDay == 0 -> "The license does not end."; l.expired -> "The license ended: ${day(l.expiryMillis)}"; else -> "The license is valid until: ${day(l.expiryMillis)}" })
                if (l.seats > 1) say("Phones this license covers: ${l.seats}")
                if (!l.expired && Licensing.tier != l.tier) say("The license could not be confirmed, so the free features are on. Connect to the internet and open License.")
            }
            if (Prefs.accessStatus == "pending") say("Your request for access is waiting for an answer.")
        },
        actions = listOf(FeatureAction("covers", "Check what my plan includes", listOf("check my plan", "plan check", "what does my plan include", "what is in my plan")) {
            val out = Feature.entries.filter { !Licensing.has(it) }
            Outcome.Done(Life.lines("Your plan: ${Licensing.tier.label}", "Paid features included: ${Feature.entries.count { it.plan != app.vigil.security.license.Tier.FREE && Licensing.has(it) }}",
                if (out.isEmpty()) "Your plan includes everything." else "Not included: ${out.size}", *out.take(8).map { "• " + it.label }.toTypedArray()))
        }))
    private fun day(ms: Long) = java.text.DateFormat.getDateInstance().format(java.util.Date(ms))

    private fun org() = FeatureLink("org", listOf("my organization", "work management", "company management", "device admin"),
        facts = Life.facts { ctx ->
            if (!EnterpriseClient.enrolled.value) say("This phone is not in an organization.") else {
                EnterpriseClient.loadLastOk(ctx)
                say(when (FleetCommandVerifier.enrollment(ctx)) {
                    Enrollment.ORGANIZATION -> "An organization can manage this phone."
                    Enrollment.PERSONAL -> "This is a personal phone, registered for your plan only. Nobody can control it from a console."
                    else -> "ShieldLark needs to know whether an organization manages this phone. Until you answer here, nobody can control it."
                })
                Prefs.orgName.takeIf { it.isNotBlank() }?.let { outside("Registered with: ${raw(it)}") }
                say(EnterpriseClient.lastOk.value.let { if (it > 0) "Last check-in: ${PersonalAi.time(it)}" else "Not checked in yet." })
                say("Settings your administrator keeps on: ${EnterpriseClient.policy.value.forceSettings.count { it.value }}")
            }
            say(if (DeviceAdmin.isActive(ctx)) "Device admin is active for ShieldLark." else "Device admin is not active for ShieldLark.")
        })

    // ── Subscriptions ────────────────────────────────────────────────

    /** Counts and sums only: the names of services are other people's words. */
    internal fun money(items: List<Item>, today: LocalDate): List<String> {
        val live = items.filter { it.counted }
        val totals = MoneyHub.totals(items)
        val due = live.count { i -> i.next?.date?.let { it >= today && it <= today.plusDays(7) } == true }
        return listOf("Subscriptions and bills: ${live.size}", "Due in the next 7 days: $due") +
            totals.byCurrency.map { "A month in total: ${MoneyText.format(it.monthly, it.currency)}" } +
            (if (totals.unknown > 0) listOf("Not counted, price or cycle unknown: ${totals.unknown}") else emptyList())
    }
    private val subscriptions = FeatureLink("subscriptions", listOf("my bills", "subscriptions", "my memberships"),
        facts = Life.facts(Feature.AI_ASSISTANT) { ctx ->
            money(Money.items(ctx), LocalDate.now()).take(4).forEach { say(it) }
            Money.load(ctx).lastDeepScan.let { if (it > 0) say("Last look through email and texts: ${PersonalAi.time(it)}") }
        },
        switches = listOf(FeatureSwitch("detect", "Find them automatically", listOf("finding subscriptions", "subscription finder", "finding my bills", "automatic subscription finding", "bill reminders"),
            { Subscriptions.enabled(it) },
            { ctx -> if (!Licensing.has(Feature.AI_ASSISTANT)) Life.noPlan(Feature.AI_ASSISTANT)
                else { Subscriptions.enable(ctx, true); MoneyWorker.sync(ctx); MoneyWorker.scanNow(ctx); Outcome.Done("ShieldLark now looks for subscriptions and bills by itself, on this phone.") } },
            { ctx -> Subscriptions.enable(ctx, false); MoneyWorker.sync(ctx); Outcome.Done("ShieldLark no longer looks for subscriptions. What it found stays.") })),
        actions = listOf(FeatureAction("total", "Add up my subscriptions", listOf("add up my bills", "check my subscriptions", "check my bills", "subscription total", "subscription check")) { ctx ->
            if (!Licensing.has(Feature.AI_ASSISTANT)) Life.noPlan(Feature.AI_ASSISTANT)
            else money(Money.items(ctx), LocalDate.now()).let { l -> Outcome.Done(if (Money.items(ctx).isEmpty()) "Nothing found yet. Connect email in ShieldLark, or add one yourself." else l.joinToString("\n")) }
        }))

    private val knowledge = FeatureLink("knowledge", listOf("security knowledge updates", "vigil's knowledge", "your security knowledge"),
        facts = Life.facts(Feature.AI_ASSISTANT) {
            val k = KnowledgeHub.status.value
            if (!k.loaded) say("The knowledge on this phone has not been read yet.") else {
                say(if (k.version > 0) "Knowledge version: ${k.version}" else "ShieldLark uses the knowledge that came with the app. No update has been downloaded yet.")
                say("Playbooks: ${k.playbooks} · Wording patterns: ${k.patterns} · Indicators: ${k.indicators}")
                say(if (k.lastCheck > 0) "Last checked for new knowledge: ${PersonalAi.time(k.lastCheck)}" else "ShieldLark has not checked for new knowledge yet.")
                if (k.lastFailure.isNotEmpty()) say(k.lastFailure)
            }
        },
        switches = listOf(
            FeatureSwitch("mobile", "Also update on mobile data", listOf("knowledge updates on mobile data", "knowledge on mobile data"), { KnowledgeHub.status.value.mobileData },
                { ctx -> when {
                    !Licensing.has(Feature.AI_ASSISTANT) -> Life.noPlan(Feature.AI_ASSISTANT)
                    !KnowledgeHub.status.value.updatesAllowed -> Outcome.Cannot("Knowledge updates are not included in your plan. The built-in knowledge keeps working.", "license")
                    else -> { KnowledgeHub.setMobileData(ctx, true); Outcome.Done("New knowledge can now also come over mobile data.") }
                } },
                { ctx -> KnowledgeHub.setMobileData(ctx, false); Outcome.Done("New knowledge now waits for Wi-Fi.") }),
            Life.yours("improve", "Share pattern counts", listOf("sharing pattern counts", "help improve detection", "helping improve detection", "pattern sharing"), "knowledge",
                "This sends counts of matched wording patterns to ShieldLark's server, and no message text. Turn it on here if you agree.", Feature.AI_ASSISTANT,
                off = { ctx -> KnowledgeHub.setImproveDetection(ctx, false); Outcome.Done("Pattern counts are no longer shared, and the ones on this phone are deleted.") }) { KnowledgeHub.status.value.improveDetection },
        ),
        actions = listOf(FeatureAction("check", "Check for new knowledge", listOf("check for knowledge updates", "check knowledge updates", "update your knowledge", "knowledge check", "check for new scams")) { ctx ->
            if (!Licensing.has(Feature.AI_ASSISTANT)) Life.noPlan(Feature.AI_ASSISTANT)
            else KnowledgeHub.syncBlocking(ctx)?.also { app.vigil.security.train.OwnerFiles.checkNow(ctx) }?.let { r -> if (r.ok) Outcome.Done(r.plain) else Outcome.Cannot(r.plain, "knowledge") }
                ?: Outcome.Cannot("Knowledge updates are not included in your plan. The built-in knowledge keeps working.", "license")
        }))

    val all: List<FeatureLink> = listOfNotNull(settings, train, crashReports, if (Edition.FULL) updates() else null, license, if (Edition.FULL) org() else null, subscriptions, knowledge)
}
