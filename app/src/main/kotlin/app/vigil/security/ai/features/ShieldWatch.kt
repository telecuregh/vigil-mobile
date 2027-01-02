package app.vigil.security.ai.features

import android.Manifest
import android.content.Context
import android.net.VpnService
import app.vigil.security.ai.PersonalAi
import app.vigil.security.traffic.TrafficWatch
import app.vigil.security.traffic.Bytes
import app.vigil.security.traffic.byteLabel
import app.vigil.security.ai.features.ShieldKit.count
import app.vigil.security.ai.features.ShieldKit.hand
import app.vigil.security.ai.features.ShieldKit.has
import app.vigil.security.ai.features.ShieldKit.last
import app.vigil.security.ai.features.ShieldKit.noPlan
import app.vigil.security.ai.features.ShieldKit.you
import app.vigil.security.baseline.Baseline
import app.vigil.security.baseline.BaselineEngine
import app.vigil.security.baseline.Facet
import app.vigil.security.baseline.Texts
import app.vigil.security.baseline.Trigger
import app.vigil.security.core.EventKind
import app.vigil.security.core.EventLog
import app.vigil.security.core.FeatureHealth
import app.vigil.security.core.Prefs
import app.vigil.security.core.ServiceFlags
import app.vigil.security.core.Severity
import app.vigil.security.core.isThreat
import app.vigil.security.edition.Edition
import app.vigil.security.edition.VpnDisclosure
import app.vigil.security.evidence.EvidenceRepository
import app.vigil.security.guardian.AdvancedProtection
import app.vigil.security.guardian.BankPause
import app.vigil.security.guardian.Guardian
import app.vigil.security.guardian.GuardianPrefs
import app.vigil.security.guardian.GuardianText
import app.vigil.security.guardian.PhoneReader
import app.vigil.security.incident.IncidentCorrelationEngine
import app.vigil.security.license.Licensing.Feature
import app.vigil.security.ml.PhishList
import app.vigil.security.threatintel.ThreatFeedClient
import app.vigil.security.threatintel.ThreatIntelEngine
import app.vigil.security.vpnguard.DnsBlocker
import app.vigil.security.vpnguard.LocalVpnService
import app.vigil.security.vpnguard.VigilVpnService
import app.vigil.security.vpnguard.VpnConfigStore
import app.vigil.security.vpnguard.VpnState
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import app.vigil.security.guardian.State as Working

/** What watches over the rest: the overview, the log, the network, the threat list, changes and stopped protections. */
internal object ShieldWatch {
    /** The six the Protect tab counts. */
    private val LAYERS = setOf("call_screening", "sms_screening", "notif_screening", "overlay", "vpn", "vault")
    private val TROUBLE = setOf(FeatureHealth.State.WARNING, FeatureHealth.State.BLOCKED, FeatureHealth.State.REQUIRES_PERMISSION)

    private val protect: FeatureLink = FeatureLink("protect", listOf("protection hub", "protections", "protection"),
        facts = { ctx ->
            val layers = FeatureHealth.snapshot(ctx).filter { it.id in LAYERS }
            listOf(Fact("Protection layers working: ${layers.count { it.state == FeatureHealth.State.ACTIVE }} of ${layers.size}"),
                count("Protections that stopped", Guardian.stops.value.size))
        },
        actions = listOf(FeatureAction("checkup", "Protection checkup", listOf("check my protections", "check all protections", "check all features", "is everything working")) { ctx ->
            val items = PersonalAi.health(ctx)
            val bad = items.filter { it.state in TROUBLE }.map { it.name }.distinct()
            if (bad.isEmpty()) Outcome.Done("I found no permission or service warnings in ${items.size} status checks.")
            else you("Features that need you: ${bad.size}. ${GuardianText.list(bad.take(5))}.", "protect")
        }))

    private fun threats(sinceMs: Long, from: Severity): Int { val now = System.currentTimeMillis(); return EventLog.current().count { it.isThreat && it.severity >= from && it.ts in (now - sinceMs)..now } }

    private val cases: FeatureLink = FeatureLink("cases", listOf("my cases", "case hub"),
        facts = {
            listOf(count("Attacks in progress", IncidentCorrelationEngine.active.value.size), count("Attack stories so far", IncidentCorrelationEngine.stories.value.size),
                count("Evidence records", EvidenceRepository.all().size), count("Events in the activity log", EventLog.events.value.size))
        },
        actions = listOf(FeatureAction("review", "Review my cases", listOf("check my cases", "case summary", "review cases")) {
            val now = IncidentCorrelationEngine.active.value.size
            if (now > 0) you("Attacks in progress: $now. Open the story to see what to do now.", "incidents")
            else Outcome.Done("No attack is in progress. Warnings in the last 24 hours: ${threats(ShieldKit.DAY, Severity.MEDIUM)}.")
        }))

    private val log: FeatureLink = FeatureLink("log", listOf("activity", "history log", "security log"),
        facts = {
            val e = EventLog.current()
            listOf(count("Events recorded", e.size), count("Warnings in the last 24 hours", threats(ShieldKit.DAY, Severity.MEDIUM)),
                count("Warnings in the last 7 days", threats(7 * ShieldKit.DAY, Severity.MEDIUM)), last("Latest event", e.maxOfOrNull { it.ts } ?: 0L, "Nothing has been recorded yet."))
        },
        actions = listOf(
            FeatureAction("week", "Sum up this week's activity", listOf("weekly security summary", "week in review", "summarize activity log", "activity summary")) {
                Outcome.Done("In the last 7 days. Critical: ${exactly(Severity.CRITICAL)}. High: ${exactly(Severity.HIGH)}. Medium: ${exactly(Severity.MEDIUM)}. Low: ${exactly(Severity.LOW)}.")
            },
            hand("clear", "Clear the activity log", listOf("clear activity log", "clear event log", "empty the activity log"), "Clearing deletes every recorded event for good, so it takes your own tap. It is under Data in Settings.", "settings"),
        ))

    private val proof: FeatureLink = FeatureLink("proof", listOf("proof", "reasons for the warning"),
        facts = {
            val m = EventLog.current().filter { it.severity >= Severity.HIGH && it.kind in setOf(app.vigil.security.core.EventKind.SMS, app.vigil.security.core.EventKind.MESSAGE, app.vigil.security.core.EventKind.EMAIL) }
            listOf(count("Messages ShieldLark warned about", m.size), last("Latest warning about a message", m.maxOfOrNull { it.ts } ?: 0L, "ShieldLark has not warned about a message yet."))
        })
    private fun exactly(s: Severity): Int { val now = System.currentTimeMillis(); return EventLog.current().count { it.isThreat && it.severity == s && ShieldKit.week(it.ts, now) } }

    // ── Network ──────────────────────────────────────────────────────

    private fun vpnFree() = VigilVpnService.connectionState.value == VpnState.DISCONNECTED

    private fun guardOn(ctx: Context): Outcome {
        if (!has(Feature.VPN_GUARD)) return noPlan(Feature.VPN_GUARD)
        if (!vpnFree()) return Outcome.Cannot("Disconnect the VPN first: it already screens site lookups while connected.", "vpn")
        val ask = runCatching { VpnService.prepare(ctx) }.getOrElse { return Outcome.Cannot("Android did not allow a VPN on this phone.", "vpn") }
        if (ask != null) return you("Android asks before ShieldLark may filter site lookups. Turn Network Guard on there and tap OK.", "vpn")
        if (!VpnDisclosure.agreed(ctx, VpnDisclosure.Kind.GUARD)) return you("Read what Network Guard sees and turn it on there yourself.", "vpn")
        val before = Prefs.vpnGuardEnabled
        // Android refuses this when Vigil is not on the screen.
        runCatching { LocalVpnService.start(ctx) }.onFailure { Prefs.vpnGuardEnabled = before; return you("Android only starts Network Guard while ShieldLark is open. Turn it on there.", "vpn") }
        val up = ShieldKit.settle { LocalVpnService.status.value.on }
        return if (up) Outcome.Done("Network Guard is on. It is checking that site lookups pass through it.") else you("Network Guard was asked to start. Look there to see that it is running.", "vpn")
    }

    private val traffic = FeatureLink("live_traffic", listOf("live traffic", "network traffic", "traffic monitor"),
        facts = {
            val reading = TrafficWatch.current.value
            listOf(Fact(if (reading.remaining > 0) "A timed phone traffic watch is running."
                else "Open Live traffic to compare phone and ShieldLark rates. Domain display is optional."))
        },
        actions = listOf(FeatureAction("rates", "Measure live traffic", listOf("check network traffic",
            "check live traffic", "check my network traffic", "check my data usage", "what is shieldlark sending")) {
            // The assistant receives only rates. Never send names, app lists or activity to a model.
            fun format(value: Bytes?) = if (value == null) "Unavailable"
                else "↓ " + byteLabel(value.incoming) + "/s   ↑ " + byteLabel(value.outgoing) + "/s"
            val (phone, own) = TrafficWatch.measure()
            if (phone == null && own == null) Outcome.Cannot("Android traffic counters unavailable.", "live_traffic")
            else Outcome.Done("Phone   " + format(phone) + "\nShieldLark   " + format(own) +
                "\nOne sample. Data rates can include VPN traffic and cannot reveal content.")
        }))

    private val vpn: FeatureLink = FeatureLink("vpn", listOf("network guard", "vpn", "site blocking"),
        facts = {
            val g = LocalVpnService.status.value; val up = VigilVpnService.connectionState.value == VpnState.CONNECTED
            listOfNotNull(
                Fact(if (up) "The VPN is connected." else "The VPN is not connected."),
                Fact("Network Guard: ${g.line}"),
                if (g.on) count("Lookups Network Guard blocked since ShieldLark started", LocalVpnService.blockedCount.value) else null,
                if (up) count("Lookups blocked in this VPN session", VigilVpnService.dnsQueriesBlocked.value) else null,
                ShieldMessages.phishing(),
                if (DnsBlocker.adListSize > 0) Fact("Ad and tracker sites on the list: ${"%,d".format(java.util.Locale.US, DnsBlocker.adListSize)}") else null,
            )
        },
        switches = listOf(
            FeatureSwitch("guard", "Network Guard", listOf("dns guard", "network protection", "site blocker", "dangerous site blocking"), { LocalVpnService.status.value.on }, ::guardOn),
            FeatureSwitch("tunnel", "VPN connection", listOf("vpn", "vigil vpn", "vpn tunnel"), { VigilVpnService.connectionState.value == VpnState.CONNECTED }, {
                when {
                    !has(Feature.VPN_GUARD) -> noPlan(Feature.VPN_GUARD)
                    VpnConfigStore.getServers().none { ServiceFlags.vigilVpn.value || it.name != "ShieldLark VPN" } -> you("No VPN server is set up yet. Add one there first.", "vpn")
                    else -> you("The VPN sends this phone's internet traffic through a server. Tap the big button there to connect.", "vpn")
                }
            }),
            FeatureSwitch("malicious", "Block malicious sites", listOf("malicious site blocking", "bad site blocking", "phishing site blocking"), { VpnConfigStore.dnsBlockingEnabled && has(Feature.VPN_GUARD) }, {
                if (!has(Feature.VPN_GUARD)) noPlan(Feature.VPN_GUARD) else { VpnConfigStore.dnsBlockingEnabled = true; Outcome.Done("Malicious sites are blocked while Network Guard or the VPN is on.") }
            }),
            FeatureSwitch("ads", "Block ads and trackers", listOf("ad blocking", "ad blocker", "tracker blocking", "ad and tracker blocking"), { DnsBlocker.adBlockingEnabled && has(Feature.VPN_GUARD) }, {
                if (!has(Feature.VPN_GUARD)) noPlan(Feature.VPN_GUARD) else { DnsBlocker.adBlockingEnabled = true; Outcome.Done("Ads and trackers are blocked while Network Guard or the VPN is on.") }
            }),
            FeatureSwitch("kill", "Kill Switch", listOf("vpn kill switch"), { VpnConfigStore.killSwitchEnabled && has(Feature.VPN_GUARD) }, {
                if (!has(Feature.VPN_GUARD)) noPlan(Feature.VPN_GUARD) else { VpnConfigStore.killSwitchEnabled = true; Outcome.Done("The kill switch is on. It applies the next time you connect.") }
            }),
            FeatureSwitch("mobile", "Update the phishing list on mobile data", listOf("phishing list mobile updates", "phishing list on mobile data"), { PhishList.mobileDataAllowed(it) && has(Feature.LIVE_LINKS) }, { ctx ->
                if (!has(Feature.LIVE_LINKS)) noPlan(Feature.LIVE_LINKS) else { PhishList.setMobileDataAllowed(ctx, true); Outcome.Done("The phishing list may now use mobile data after 3 days without Wi-Fi.") }
            }, turnOff = { ctx -> PhishList.setMobileDataAllowed(ctx, false); Outcome.Done("The phishing list now waits for Wi-Fi.") }),
        ),
        actions = listOf(FeatureAction("check", "Check Network Guard", listOf("test network guard", "check dns guard", "network guard check")) {
            val g = LocalVpnService.status.value
            when {
                !has(Feature.VPN_GUARD) -> noPlan(Feature.VPN_GUARD)
                g.active || !g.on -> Outcome.Done("Network Guard: ${g.line}. Lookups blocked since ShieldLark started: ${LocalVpnService.blockedCount.value}.")
                else -> you("Network Guard: ${g.line}. Open it to see what to do.", "vpn")
            }
        }))

    private val browser: FeatureLink = FeatureLink("browser", listOf("private browser", "protected browser"),
        facts = {
            val now = System.currentTimeMillis()
            val opened = EventLog.events.value.filter { it.kind == EventKind.LINK && it.title.startsWith("Secure browser") && ShieldKit.week(it.ts, now) }
            listOf(count("Addresses checked in the last 7 days", opened.size), count("Of those, risky", opened.count { it.severity >= Severity.HIGH }), ShieldMessages.phishing(),
                Fact("Cookies are cleared when you leave the secure browser."))
        },
        actions = listOf(hand("open", "Browse safely", listOf("open a site safely", "open a link safely", "visit a site safely"), "Type or paste the address there. ShieldLark checks each page before it opens.", "browser", Feature.SECURE_BROWSER)))

    private val feeds = CoroutineScope(Dispatchers.IO)
    private val threatIntel: FeatureLink = FeatureLink("threat_intel", listOf("threat list", "known threats"),
        facts = { ctx ->
            val s = ThreatIntelEngine.status(); val f = ThreatFeedClient.state(ctx)
            listOfNotNull(
                Fact(ThreatIntelEngine.healthLine(has(Feature.AI_ASSISTANT))),
                count("Entries recorded on this phone", s.list.onThisPhone),
                count("Recent matches", ThreatIntelEngine.recentMatches().size),
                if (f.enabled) count("Exploited software flaws on this phone", f.entries) else null,
                if (s.packProblem != null) Fact("The latest list update could not be used.") else null,
            )
        },
        switches = listOf(FeatureSwitch("kev", "CISA exploited-flaw list", listOf("cisa list", "exploited flaw list", "exploited flaws list", "cve list"), { ThreatFeedClient.isCisaKevEnabled(it) }, { ctx ->
            val app = ctx.applicationContext
            ThreatFeedClient.setCisaKevEnabled(app, true); feeds.launch { ThreatFeedClient.pullNow(app) }
            Outcome.Done("The CISA list is on and is being downloaded from cisa.gov.")
        }, turnOff = { ctx -> ThreatFeedClient.setCisaKevEnabled(ctx, false); Outcome.Done("The CISA list is off and was removed from this phone. It only answers lookups, so no protection changed.") })),
        actions = listOf(hand("lookup", "Look something up on the threat list", listOf("check the threat list", "look up a cve", "threat lookup"),
            "Type the site, link, number, file fingerprint or CVE number there. Not listed means unknown, never safe.", "threat_intel")))

    // ── Changes ──────────────────────────────────────────────────────

    private fun facet(f: Facet) = Baseline.state.value.data.facet(f)
    private fun waiting() = BaselineEngine("").needsReview(Baseline.state.value.data)

    private val baseline: FeatureLink = FeatureLink("baseline", listOf("change checks", "drift watch"),
        facts = {
            val d = Baseline.state.value.data; val h = Baseline.health()
            listOf(last("Last check", d.lastCheckAt, "Change Watch has not looked at this phone yet."), count("Things watched", h.watchedItems), count("Changes to review", h.needsReview),
                count("Locked lists", Facet.entries.count { facet(it).locked }), Fact(if (h.learning) "It is still learning what is normal on this phone." else "It knows what is normal on this phone."))
        },
        switches = Facet.entries.filter { it.critical }.map { f ->
            val title = Texts.facetTitle(f); val said = title.lowercase()
            FeatureSwitch("lock_" + f.key, "Locked list: $title", listOf("$said lock", "$said list lock"), { facet(f).locked && Baseline.permitted() }, {
                when {
                    !has(Feature.BASELINE) -> noPlan(Feature.BASELINE)
                    facet(f).firstAt == 0L -> Outcome.Cannot("ShieldLark has not read that list on this phone yet, so there is nothing to lock.", "baseline")
                    else -> { Baseline.lock(f); Outcome.Done("That list is locked. Anything added or changed there is flagged as high risk.") }
                }
            })
        },
        actions = listOf(FeatureAction("check", "Check what changed", listOf("change check", "check for changes", "check phone changes", "look for changes", "run change watch")) { ctx ->
            if (!has(Feature.BASELINE)) noPlan(Feature.BASELINE) else {
                val new = Baseline.checkNow(ctx, Trigger.MANUAL).size
                val open = waiting()
                val h = Baseline.health()
                when {
                    !h.everChecked -> Outcome.Cannot("ShieldLark could not read this phone just now. Try again in a moment.", "baseline")
                    open.isEmpty() -> Outcome.Done("Nothing needs your review. Things watched: ${h.watchedItems}. New notes from this check: $new.")
                    else -> you("Changes to review: ${open.size}. High risk: ${open.count { it.severity >= Severity.HIGH }}. Say for each one whether it was you.", "baseline")
                }
            }
        }))

    // ── Protection watch ─────────────────────────────────────────────

    private fun bankPause(ctx: Context): Outcome {
        val before = GuardianPrefs.bankPause
        if (!runCatching { BankPause.allowed() }.getOrDefault(false)) return Outcome.Cannot("Bank pause is not in your plan.", "license")
        ShieldKit.screenGate(ctx, "guardian")?.let { return it }
        if (listOf(Manifest.permission.READ_PHONE_STATE, Manifest.permission.READ_CALL_LOG, Manifest.permission.READ_CONTACTS).any { !PhoneReader.has(ctx, it) })
            return you("Bank pause needs the Phone, Call logs and Contacts permissions to know who is calling. Tap Allow there.", "guardian")
        if (!before) GuardianPrefs.bankPause = true
        return Outcome.Done("Bank pause is on. It steps in when you open a bank app during a call from a number you haven't saved.")
    }

    private val guardian: FeatureLink = FeatureLink("guardian", listOf("protection monitor", "stopped protection watch"),
        facts = { ctx ->
            val r = PhoneReader.readAll(ctx); val on = r.count { it.state == Working.WORKING || it.state == Working.STOPPED }; val s = Guardian.stops.value
            listOfNotNull(
                Fact("Protections working now: ${r.count { it.state == Working.WORKING }} of $on switched on"),
                if (s.isEmpty()) Fact("No protection has stopped.") else Fact("Stopped: ${GuardianText.list(s.map { it.protection.label })}"),
                Fact("Bank pause: ${BankPause.missingText(BankPause.missing(ctx))}"),
                if (runCatching { AdvancedProtection.isOn(ctx) }.getOrNull() == true) Fact("Android's Advanced Protection is on.") else null,
            )
        },
        switches = listOfNotNull(
            FeatureSwitch("bank", "Bank pause", listOf("bank app pause", "bank call pause", "pause before bank apps"), { BankPause.missing(it) == BankPause.Missing.NONE }, ::bankPause),
            // Not in the Google Play edition, which tells nobody else about this phone.
            if (Edition.FULL) FeatureSwitch("family", "Tell my family when protection stops", listOf("family protection notices", "protection notices to family"),
                { GuardianPrefs.tellFamily && Prefs.caregiverShare && has(Feature.CAREGIVER) }, {
                    when {
                        !has(Feature.CAREGIVER) -> noPlan(Feature.CAREGIVER)
                        !Prefs.caregiverShare -> you("Turn on Caregiver sharing first. Only you can do that.", "caregiver")
                        else -> you("This tells your family when a protection on this phone stops. Read that and turn it on there yourself.", "guardian")
                    }
                }) else null,
        ),
        actions = listOf(FeatureAction("repair", "Check and repair", listOf("repair yourself", "fix yourself", "check yourself", "check and repair yourself", "check and repair my protections")) { ctx ->
            Outcome.Done(app.vigil.security.guardian.SelfCare.check(ctx, force=true,testModel=true).summary())
        }, FeatureAction("check", "Check for stopped protections", listOf("check stopped protections", "what stopped working", "which protections stopped", "protection watch check")) { ctx ->
            val r = PhoneReader.readAll(ctx)
            Guardian.checkSoon(ctx)
            val down = r.filter { it.state == Working.STOPPED }.map { it.protection.label }; val up = r.count { it.state == Working.WORKING }
            when {
                down.isNotEmpty() -> you("Stopped: ${GuardianText.list(down)}. Open Protection watch to turn them back on.", "guardian")
                up == 0 -> you("No protection is running yet. Turn on the ones you want on the Protect tab.", "protect")
                else -> Outcome.Done("Nothing has stopped. Protections working now: $up.")
            }
        }))

    val all: List<FeatureLink> = listOf(protect, cases, log, proof, traffic, vpn, browser, threatIntel, baseline, guardian)
}
