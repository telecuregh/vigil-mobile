package app.vigil.security.ai.features

import android.Manifest
import android.content.Context
import app.vigil.security.ai.PersonalAi
import app.vigil.security.ai.features.Life.say
import app.vigil.security.core.Prefs
import app.vigil.security.core.Units
import app.vigil.security.driving.DriveMonitorService
import app.vigil.security.edition.Edition
import app.vigil.security.enterprise.EnterpriseClient
import app.vigil.security.evidence.EvidenceRepository
import app.vigil.security.family.Caregiver
import app.vigil.security.family.FamilyLocationService
import app.vigil.security.family.FamilyLocationStore
import app.vigil.security.family.FamilySosManager
import app.vigil.security.incident.IncidentCorrelationEngine
import app.vigil.security.incident.Story
import app.vigil.security.incident.StoryState
import app.vigil.security.license.Licensing
import app.vigil.security.license.Licensing.Feature
import app.vigil.security.parental.AppCategoryManager
import app.vigil.security.parental.ContentFilter
import app.vigil.security.parental.ParentalPin
import app.vigil.security.parental.ParentalWatch
import app.vigil.security.parental.ScreenTimeManager
import app.vigil.security.remote.RemoteCaptureService
import app.vigil.security.remote.RemoteControlService
import app.vigil.security.remote.RemoteHelp
import app.vigil.security.remote.UnattendedStream
import app.vigil.security.sos.SosManager

/** Family, care, SOS, driving, remote help and the records. What tells or shows something to other people is only ever turned on by the person. */
internal object LifeFamily {
    private const val NOT_CONNECTED = "This phone is not connected to ShieldLark's server yet, so it has no family group. Activate your license first."
    private const val NO_ANSWER = "ShieldLark's server did not answer. Check your internet connection and try again."

    private val family = FeatureLink("family", listOf("my family", "family group", "family plan"),
        facts = Life.facts(Feature.FAMILY_LOCATION) {
            say(if (EnterpriseClient.enrolled.value) "This phone is connected, so it can be in a family group." else NOT_CONNECTED)
            if (Edition.FULL) say(if (FamilyLocationService.running.value) "Your family can see where this phone is." else "Your family cannot see where this phone is.")
        },
        actions = listOf(FeatureAction("check", "Check my family group", listOf("family check", "check my family", "who is in my family group", "check the family group")) {
            if (!Licensing.has(Feature.FAMILY_LOCATION)) Life.noPlan(Feature.FAMILY_LOCATION)
            else if (!EnterpriseClient.enrolled.value) Outcome.Cannot(NOT_CONNECTED, "license")
            else EnterpriseClient.getMyFamilies().fold({ l -> Outcome.Done(if (l.isEmpty()) "This phone is in no family group yet." else Life.lines("Family groups this phone is in: ${l.size}", "Open Family to see the members.")) },
                { Outcome.Cannot(NO_ANSWER, "family") })
        }))

    private val codeWord = FeatureLink("codeword", listOf("my code word", "family password", "secret word"),
        facts = { ctx -> listOf(Fact(if (app.vigil.security.family.CodeWord.read(ctx) != null) "A family code word is set. ShieldLark keeps only a scrambled form and cannot say it."
            else "No family code word is set yet. You set it on its own screen.")) })

    private fun outbox() = FeatureLink("outbox", listOf("text outbox", "texts waiting to send"),
        facts = { ctx -> runCatching { app.vigil.security.agent.Outbox.all(ctx) }.getOrNull().let { all -> listOf(Fact(if (all == null) "The list of texts could not be opened."
            else "Texts waiting for signal: ${all.count { it.state == app.vigil.security.agent.SendState.QUEUED }}. Texts Android confirmed: ${all.count { it.state == app.vigil.security.agent.SendState.SENT }}. Not sent: ${all.count { it.state == app.vigil.security.agent.SendState.FAILED }}.")) } })

    private fun location() = FeatureLink("family_location", listOf("family map", "location sharing with my family", "safe zones", "geofences"),
        facts = Life.facts(Feature.FAMILY_LOCATION) { ctx ->
            say(if (FamilyLocationService.running.value) "Your family can see where this phone is." else "Your family cannot see where this phone is.")
            say("Family members on this phone's map: ${FamilyLocationStore.members.value.count { !it.isSelf }}")
            say("Safe zones that alert: ${FamilyLocationStore.geofences.value.count { it.enabled }}")
            if (!FamilyLocationService.hasLocationPermission(ctx)) say("Location is not allowed for ShieldLark, so it cannot be shared.")
        },
        switches = listOf(Life.yours("share", "Share my location with my family", listOf("family location sharing", "sharing my location with my family", "location sharing with my family", "family location", "family tracking"), "family_location",
            "Your family would see where you are. Only you can turn that on, here.", Feature.FAMILY_LOCATION) { FamilyLocationService.running.value }))

    private fun caregiver() = FeatureLink("caregiver", listOf("caregiver mode", "caregiver sharing", "care alerts"),
        facts = Life.facts(Feature.CAREGIVER) {
            say(if (Prefs.caregiverShare) "Your family is told when ShieldLark stops a serious scam on this phone." else "Your family is not told about scams on this phone.")
            say(if (Prefs.caregiverLastAlertTs > 0) "Newest alert about someone you look after: ${PersonalAi.time(Prefs.caregiverLastAlertTs)}" else "No alert about someone you look after has come in.")
        },
        switches = listOf(Life.yours("share", "Share scam alerts with my family", listOf("sharing scam alerts", "scam alert sharing", "caregiver mode", "caregiver sharing", "family scam alerts"), "caregiver",
            "Your family would be told what kind of scam reached you and the number. Only you can turn that on, here.", Feature.CAREGIVER) { Prefs.caregiverShare }),
        actions = listOf(FeatureAction("alerts", "Check family alerts", listOf("check caregiver alerts", "check on my family", "check my parents' alerts", "any family alerts")) {
            if (!Licensing.has(Feature.CAREGIVER)) Life.noPlan(Feature.CAREGIVER)
            else if (!EnterpriseClient.enrolled.value) Outcome.Cannot(NOT_CONNECTED, "license")
            else Caregiver.load().fold({ s -> val a = s.flatMap { it.alerts }
                Outcome.Done(Life.lines("People who share alerts with you: ${s.sumOf { it.protectedNames.size }}", "Alerts nobody has handled yet: ${a.count { !it.acked }}", "Alerts in all: ${a.size}")) },
                { Outcome.Cannot(NO_ANSWER, "caregiver") })
        }))

    // ── Parental controls: shown, never changed ──────────────────────

    private fun parent(key: String, label: String, names: List<String>, on: () -> Boolean) =
        Life.yours(key, label, names, "parental", "Parental controls are changed only on their own screen, by the parent.", Feature.PARENTAL) { Licensing.has(Feature.PARENTAL) && on() }

    private val parental = FeatureLink("parental", listOf("child controls", "kids controls", "parent controls", "screen time limits"),
        facts = Life.facts(Feature.PARENTAL) {
            val c = ScreenTimeManager.getConfig()
            say(if (ParentalWatch.controlsOn()) "Parental controls are on." else "Parental controls are off.")
            say(if (ParentalPin.isSetup) "A parental PIN is set." else "No parental PIN is set yet.")
            if (ScreenTimeManager.hasPermission()) say("Screen time today, in minutes: ${ScreenTimeManager.screenTimeToday.value / 60_000}")
            else say("Usage access is off, so screen time cannot be measured.")
            if (c.totalDailyMinutes > 0) say("Minutes allowed today: ${c.totalDailyMinutes + ScreenTimeManager.todayBonusMinutes()}")
            if (c.appLimits.any { it.value > 0 }) say("Apps with their own limit: ${c.appLimits.count { it.value > 0 }}")
        },
        switches = listOfNotNull(
            parent("screen_time", "Screen time limits", listOf("screen time", "app time limits")) { ScreenTimeManager.getConfig().enabled },
            parent("bedtime", "Bedtime", listOf("bedtime for my child", "bedtime lock")) { ScreenTimeManager.getConfig().run { enabled && bedtime.enabled } },
            parent("downtime", "Downtime", listOf("school time", "homework time")) { ScreenTimeManager.getConfig().run { enabled && downtime.enabled } },
            parent("filter", "Web content filter", listOf("content filter", "web filter", "adult site filter", "parental web filter")) { ContentFilter.getConfig().enabled },
            parent("safe_search", "Safe search", listOf("safe search for my child", "parental safe search")) { ContentFilter.getConfig().run { enabled && safeSearchEnabled } },
            parent("youtube", "YouTube restricted mode", listOf("restricted youtube", "youtube restriction", "youtube for kids mode")) { ContentFilter.getConfig().run { enabled && youtubeRestricted } },
            parent("approval", "Approve new apps first", listOf("app approval", "app approvals", "new app approval")) { AppCategoryManager.approvalModeEnabled },
            if (!Edition.FULL) null else parent("settings_lock", "Close Android's settings pages about ShieldLark", listOf("settings lock", "locking the settings pages about vigil", "keep vigil switched on")) { ParentalWatch.controlsOn() && ParentalPin.isSetup && ParentalWatch.keepSettingsLocked },
            if (!Edition.FULL) null else parent("tell_parent", "Tell a parent's phone when controls are changed", listOf("parent alerts", "telling my parent phone")) { ParentalWatch.sharing },
        ))

    // ── SOS: only its readiness ──────────────────────────────────────

    private fun sosReady(ctx: Context) = listOf(
        if (Prefs.sosContacts.isEmpty()) "SOS has no emergency contact yet, so nobody would be told." else "Emergency contacts saved: ${Prefs.sosContacts.size}",
        if (SosManager.hasPermissions(ctx)) "ShieldLark may send texts for SOS." else "ShieldLark may not send texts yet, so an SOS alert cannot go out.",
        when { !Prefs.sosShareLocation -> "An SOS alert goes out without your location."; SosManager.hasLocationPermission(ctx) -> "An SOS alert includes your location."
            else -> "Location is not allowed for ShieldLark, so an SOS alert goes out without a map link." })
    private val sos = FeatureLink("sos", listOf("sos button", "sos alerts", "emergency alert"),
        facts = Life.facts { ctx -> sosReady(ctx).forEach { say(it) }; if (FamilySosManager.isActive()) say("An SOS alert is active right now.") },
        switches = listOfNotNull(
            Life.yours("location", "Include my location", listOf("location in sos", "sos location", "my location in sos alerts", "sos with location"), "sos",
                "Your emergency contacts would get your location with an SOS alert. Turn it on here yourself.") { Prefs.sosShareLocation && SosManager.hasLocationPermission(it) },
            if (!Edition.FULL) null else Life.yours("record", "Record sound in a family SOS", listOf("sos recording", "sound recording in sos", "recording during sos"), "family_location",
                "This would record sound during a family SOS. Only you can turn that on, in the SOS settings of Family location.", Feature.FAMILY_LOCATION) { FamilySosManager.recordAudio(it) },
        ),
        actions = listOf(FeatureAction("ready", "Check that SOS is ready", listOf("is sos ready", "sos check", "check sos", "check my emergency contacts")) { ctx ->
            Outcome.Done((sosReady(ctx) + "Nothing was sent. Only you can start an SOS alert.").joinToString("\n"))
        }))

    private val driving = FeatureLink("driving", listOf("drive monitoring", "crash alerts", "my driving"),
        facts = Life.facts(Feature.DRIVE_SAFETY) { ctx ->
            say(if (DriveMonitorService.running.value) "Drive and crash detection is running." else "Drive and crash detection is not running.")
            DriveMonitorService.live.value?.let { say("Driving now. Distance so far: ${Units.distance(it.distanceKm)} · Hard brakes: ${it.hardBrakes}") }
            if (!DriveMonitorService.hasPermission(ctx)) say("Location is not allowed for ShieldLark, so drives cannot be noticed.")
            if (!Edition.FULL && Prefs.sosContacts.isEmpty()) say("You have no SOS contacts yet, so nobody would be told about a crash.")
        },
        switches = listOf(Life.yours("detect", "Drive & crash detection", listOf("drive detection", "crash detection", "driving safety", "drive safety", "drive monitoring"), "driving",
            if (Edition.FULL) "After a crash this tells your family where you are, and they see a summary of your drives. Only you can turn that on, here."
            else "After a crash this texts your SOS contacts where you are. Only you can turn that on, here.", Feature.DRIVE_SAFETY) { DriveMonitorService.running.value }))

    private val remote = FeatureLink("remotehelp", listOf("remote support", "screen sharing with my family", "family tech help"),
        facts = Life.facts(Feature.REMOTE_HELP) { ctx ->
            say(if (RemoteCaptureService.active || (Edition.FULL && UnattendedStream.active.value)) "This phone's screen is being shared through Remote help right now." else "Nobody is looking at this phone through Remote help now.")
            if (Edition.FULL) {
                say("Phones that may connect without asking: ${approved(ctx)}")
                say(if (RemoteControlService.isOn()) "A helper you allow can also control this phone." else "A helper can only look, not control.")
            }
        },
        switches = listOfNotNull(if (!Edition.FULL) null else Life.yours("unattended", "Unattended access", listOf("remote help without asking", "remote access without asking", "unattended remote help"), "remotehelp",
            "This lets another phone see this one without asking you each time. Only you can allow that, here.", Feature.REMOTE_HELP) { approved(it) > 0 }),
        // Whether family may ask is kept on the server, so it is a check and not a switch that could read wrong.
        actions = listOf(FeatureAction("consent", "Check who can ask to help", listOf("check remote help", "can my family ask to help", "remote help check")) {
            if (!Licensing.has(Feature.REMOTE_HELP)) Life.noPlan(Feature.REMOTE_HELP)
            else if (!EnterpriseClient.enrolled.value) Outcome.Cannot(NOT_CONNECTED, "license")
            else RemoteHelp.getConsent().fold({ Outcome.Done(if (it) "Your family can ask to help on this phone. You still approve every time." else "Nobody can ask to help on this phone. You can change that here.") },
                { Outcome.Cannot(NO_ANSWER, "remotehelp") })
        }))
    private fun approved(ctx: Context) = System.currentTimeMillis().let { now -> UnattendedStream.approvals(ctx).count { it.validAt(now) } }

    // ── Records ──────────────────────────────────────────────────────

    /** Counts only: a story's title and text hold names and numbers from messages. */
    internal fun stories(all: List<Story>): List<String> = if (all.isEmpty()) listOf("There is no attack story. Separate warnings are in the activity log.") else listOfNotNull(
        "Attacks in progress: ${all.count { it.state == StoryState.ACTIVE }}", "Signs being watched: ${all.count { it.state == StoryState.FORMING }}", "Closed stories: ${all.count { it.state == StoryState.CLOSED }}",
        all.filter { it.open }.maxOfOrNull { it.lastTs }?.let { "Newest sign: ${PersonalAi.time(it)}" })
    private val adPrivacy = FeatureLink("ad_privacy", listOf("ad privacy", "personalized ads", "ad tracking"),
        facts = { listOf(Fact("Check published defaults and open privacy choices. Each account can have different settings.")) })
    private val changedRatings = FeatureLink("changed_ratings", listOf("changed ratings", "rechecked alerts", "corrected warnings"),
        facts = { listOf(Fact("Review the evidence for updated warnings in Activity Log.")) })
    private val notices = FeatureLink("app_notices", listOf("app privacy notices", "privacy policy", "privacy switches"),
        facts = { listOf(Fact("Check an app’s published privacy terms under Scan. A policy cannot confirm your account settings.")) })
    private val activity = FeatureLink("privacy_activity", listOf("vigil privacy activity", "pause optional checks"),
        facts = { listOf(Fact("Review recent ShieldLark checks and pause optional monitoring under Scan.")) })
    private val brokers = FeatureLink("brokers", listOf("data broker removal", "broker opt out"),
        facts = { listOf(Fact("Search by name or address, confirm your listings and track removal requests for free.")) })

    private val removalTracker = FeatureLink("broker_tracker", listOf("removal tracker", "broker tracker", "track removals", "removal requests"),
        facts = { listOf(Fact("Open the removal tracker to review requests, follow up and check whether a listing is still visible.")) })

    private val detective = FeatureLink("detective", listOf("vigil detective", "recovery checklist", "incident report"),
        facts = { listOf(Fact("ShieldLark Detective checks shared requests and saved warnings. You choose what to include before saving a report.")) })

    private val incidents = FeatureLink("incidents", listOf("attack stories", "attacks", "incidents"),
        facts = Life.facts { stories(IncidentCorrelationEngine.stories.value).forEach { say(it) } },
        actions = listOf(FeatureAction("summary", "Summarize attack stories", listOf("attack summary", "attack stories summary", "check for attacks", "incident summary", "attack check")) {
            IncidentCorrelationEngine.refresh()
            kotlinx.coroutines.delay(500)   // it reads history on its own thread
            val all = IncidentCorrelationEngine.stories.value
            Outcome.Done((stories(all) + listOfNotNull(if (all.any { it.state == StoryState.ACTIVE }) "Open Attack stories now to see what happened and what to do." else null)).joinToString("\n"))
        }))

    internal fun verdict(valid: Boolean, records: Int, problems: Int) = when {
        records == 0 && valid -> "There are no evidence records yet. They are saved by themselves when ShieldLark finds a threat."
        valid -> "Evidence records checked: $records\nEvery record is as it was saved."
        else -> "Evidence records checked: $records\nProblems found in the records: $problems\nSome evidence was changed or is missing. Open Evidence center for the details."
    }
    private val evidence = FeatureLink("evidence", listOf("evidence records", "saved evidence", "my evidence"),
        facts = Life.facts {
            val all = EvidenceRepository.all()
            say("Evidence records saved: ${all.size}")
            all.firstOrNull()?.let { say("Newest evidence record: ${PersonalAi.time(it.createdAt)}") }
            if (EvidenceRepository.storageError) say("The evidence file could not be read. It was left as it is.")
        },
        actions = listOf(FeatureAction("verify", "Verify evidence", listOf("check my evidence", "evidence check", "check evidence integrity", "verify my evidence", "has my evidence been changed")) {
            EvidenceRepository.verifyIntegrity().let { r -> Outcome.Done(verdict(r.valid, r.totalRecords, r.brokenLinks.size)) }
        }))

    val all: List<FeatureLink> = listOfNotNull(family, codeWord, if (Edition.FULL) outbox() else null, if (Edition.FULL) location() else null, if (Edition.FULL) caregiver() else null, parental, sos, driving, remote, incidents, detective, brokers, removalTracker, notices, adPrivacy, changedRatings, activity, evidence)
}
