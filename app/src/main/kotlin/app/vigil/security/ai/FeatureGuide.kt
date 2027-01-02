package app.vigil.security.ai

import app.vigil.security.core.FeatureHealth
import app.vigil.security.core.EventLog
import app.vigil.security.core.SecurityEvent
import app.vigil.security.edition.Edition
import app.vigil.security.edition.EditionRules

internal object FeatureGuide {
    data class Tool(val route: String, val name: String, val help: String, val aliases: List<String>)
    private fun tool(route:String, name:String, help:String, vararg aliases:String) =
        Tool(route,name,help,listOf(name,route.replace('_',' ')) + aliases)

    val tools = listOfNotNull(
        tool("home","Home","See your security overview and recent activity.","dashboard"),
        tool("protect","Protect","Choose a protection center and review any missing permissions.","protection center"),
        tool("scan","Scan","Choose the type of check and supply the item to inspect.","scanner"),
        tool("sensor_vision","Sensor vision","Open Scan → Sensor vision for low-light enhancement, motion, edges, bright spots and magnetic readings. Live heat maps require an external ShieldLark MLX90640 USB bridge. The phone camera needs light.","night vision","magnetic","magnetic field","magnetometer","thermal vision","thermal imaging","thermal","heat camera","see in the dark","low light","thermal camera","infrared","heat map","see heat","edge detection","motion camera"),
        tool("cases","Cases","Review incidents, evidence and activity together."),
        tool("more","More","Find account, device and Wear OS options.","wear os","wearable"),
        tool("settings","Settings","Review ShieldLark preferences and protection switches."),
        tool("train","Train ShieldLark","Give ShieldLark files to learn from, and teach it your voice, your own examples of scams and real messages, and your own answers."),
        tool("crash_reports","Crash reports","See why ShieldLark stopped or ran into an error, and copy or share the report."),
        if (!Edition.FULL) null else tool("updates","Updates","Pair your phone in Settings → Updates with a one-time code from the admin dashboard for private automatic updates.","update"),
        tool("license","License","Review plan access and activate a license in the protected app screen.","plan","licence"),
        if (!Edition.FULL) null else tool("org","Organization","Review organization enrollment and management.","enrollment","organisation"),
        tool("proof","Why ShieldLark warned you","See the whole message behind a warning, the words ShieldLark marked, why they matter, where the links go and who really sent it.","show me the proof","proof of the last warning","why was this flagged"),
        tool("log","Activity log","Review recorded events and their timestamps.","event log","activity history"),
        tool("screening","Scam Shield","Review call and SMS screening, notification access and spam controls. Use Check message for specific text.","call screening","sms screening","notification screening","spam protection"),
        tool("callerid","Caller ID","Review number identification and spam warnings. Caller names can be spoofed.","caller identification"),
        tool("links","Link scanner","Paste a URL with Check link to inspect it without visiting the destination.","link checker","url checker","phishing links"),
        tool("email","Email protection","Connect a mailbox or review a selected message using Check email.","outlook","gmail","email scanner"),
        tool("payment","Trusted payees","Keep a list of the people and companies you pay. When a message says their details changed, or asks you to pay somewhere new, ShieldLark asks you to call the number you saved first. Use Check payment to inspect a request. Ask “Who is asking me for money?” to see recent requests.","payment protection","payment safety","payee list"),
        tool("receipt","Receipt verifier","Select a receipt image in Tools. Confirm actual settlement with the provider.","receipts","receipt verification"),
        tool("scam_intel","Scam intelligence","Review scam patterns and warning signs. Check a specific message in Tools.","scam detection"),
        tool("deepfake","Voice protection","Review voice impersonation precautions and verify callers independently.","voice clone","voice cloning","voice protection"),
        tool("deepfake_shield","Deepfake Shield","Choose a photo or video for manipulation indicators. Results can be inconclusive.","media analysis","deepfake detection"),
        tool("ai_gateway","AI Security Gateway","Review AI security checks and configured protections.","ai gateway"),
        tool("assistant","ShieldLark Personal AI","Ask general questions, inspect selected content or ask for a security briefing.","ask vigil","personal ai"),
        tool("privacy","Privacy dashboard","Review app permission risks, accessibility and overlay access.","privacy check","overlay guard","app permissions"),
        tool("subscriptions","Subscriptions and bills","See what you pay for, when it renews or ends, monthly and yearly totals, price changes, and get help cancelling. Every cancellation needs your tap.","my subscriptions","bills","renewals"),
        tool("vault_hub","Vault hub","Open the secure storage screen to review vault options."),
        tool("vault","Secure vault","Unlock the vault on your device to access saved entries. Keep secrets out of chat.\n\nTo scan a passport, license, insurance card or contract into the vault, tap +, then Scan a document. The picture goes straight into the encrypted vault and never to your gallery. The phone suggests details such as the number and the expiry date, and you confirm each one.\n\nVigil also reminds you before a document or card expires, for example “Your passport expires in 60 days”. Change the times on the item, or turn all of them off in the vault's settings.","scan a document","scan into the vault","scan my passport","scan my license","scan my insurance card","document scanner","document reminders","expiry reminders","passport reminder","when does my passport expire"),
        tool("vault_manager","Password manager","Manage saved passwords and two-factor codes in the vault. Ask for password health to check weaknesses.","2fa","two factor codes","password vault"),
        tool("applock","App lock","Choose which apps require authentication before opening.","app locking"),
        tool("ransomware","Ransomware Guard","Review file-change monitoring and suspicious activity alerts."),
        tool("honeypot","Honeypot","Review decoy protection settings and alerts.","decoy"),
        tool("breach","Breach monitor","Check configured breach monitoring and review exposed accounts.","data breach"),
        tool("hacked_sites","Hacked companies","When a company is hacked, ShieldLark compares a signed list with the logins in your vault and tells you which password to change. The comparison happens on this phone, and ShieldLark never learns which accounts you have. No list knows every hack, and logins without a saved website cannot be compared.","hacked company","company hacked","hacked sites","hacked websites","brand hack alerts","company hack alerts"),
        tool("ad_privacy","Ad privacy","Review visible apps, switch on policy alerts and open available opt-out controls. A notice cannot tell you your current account setting.","ad tracking","ad personalization","personalized ads","stop targeted ads","block ad trackers"),
        tool("changed_ratings","Changed ratings","See which warnings changed after review, the earlier rating and the evidence behind the change.","rechecked alerts","corrected warnings","reviewed alerts"),
        tool("app_notices","App privacy notices","Select an app under Scan to review its privacy notice for sales, sharing and privacy choices.","app privacy notice","privacy policy","app data sales","privacy switches"),
        tool("live_traffic","Live traffic","Compare incoming and outgoing rates for your phone and ShieldLark. Use Domains to see selected requests or Apps for Android’s delayed data totals.","network traffic","data traffic","outgoing data","incoming data","data usage","traffic monitor","what is shieldlark sending"),
        tool("privacy_activity","ShieldLark privacy activity","Review recent ShieldLark checks and network destinations, pause optional checks or clear the session record.","privacy activity","pause optional checks","what did vigil access"),
        tool("brokers","Data Broker Removal","Find public listings by name or address, review matches and track your removal requests.","data brokers","remove my information","remove my data from brokers","broker opt out"),
        tool("broker_tracker","Removal tracker","See which data brokers still have your information, follow up on requests and review removal evidence.","broker tracker","track removals","removal requests"),
        tool("identity","Identity protection","Review identity monitoring and exposure controls.","identity shield"),
        tool("look","Look at this","Point the camera at a letter, sign, QR code or bill and ShieldLark checks it on your phone.","look at this","check this letter","check this sign","scan this bill"),
        tool("safe_share","Safe to share tool","Before you send a photo or PDF, ShieldLark finds card numbers, IDs, addresses, codes and hidden details such as the place in it. You check the boxes, and ShieldLark makes a new copy where they are gone for good. It all happens on your phone. It does not find faces, signatures or most names, so cover those by hand. You can also tap Share in another app and pick Safe to share.","hide private details","cover private details","remove hidden details","remove the location from a photo","remove location from a photo","redact a photo","redact a pdf","strip metadata"),
        tool("motion","Motion safety","Turn on snatch lock or fall alert.","snatch","phone grabbed","fall alert","i fell"),
        tool("app_check","Check visible apps","Tap Check visible apps to see what the apps on your phone are built to do.","check my apps","harmful app","bad app"),
        tool("filescan","File scanner","Choose Scan a file from Tools to check a document or download.","file scan","malware scan"),
        tool("vpn","VPN Guard","Review connection state, DNS blocking and filtering rules. Confirm changes in VPN Guard.","dns guard","vpn guard","dns filtering"),
        tool("browser","Secure browser","Open the protected browsing screen before visiting a site.","safe browser"),
        tool("threat_intel","Threat intelligence","See the known bad websites, links, files and numbers ShieldLark checks against, and where each came from: signed knowledge updates, your organization and your own reports. An entry can warn about something; no entry never means it is safe.","threat indicators","known bad sites"),
        tool("baseline","Change Watch","ShieldLark learns what is normal for this phone: apps with special access, accessibility services, device admin apps, default SMS and phone apps, VPN and certificates. It lists what changed so you can mark each change “This was me” or “Not me”. Ask “What changed on my phone?”","baseline and drift","drift","phone changes","baseline"),
        tool("guardian","Protection watch","See which protections are really working, fix one that stopped, and set Bank pause, which stops you for a moment when a bank app opens during a call from a number you don't know.","bank pause","stopped protections"),
        tool("knowledge","Knowledge updates","See how current ShieldLark's security knowledge is, check for a newer signed update and browse the playbooks the assistant answers from. Updates arrive about once a day and can only add knowledge and detections.","knowledge pack","security knowledge","scam playbooks","knowledge update"),
        tool("threat_radar","Threat Radar","Choose Network scan from Tools to review Wi-Fi and cellular observations.","network scan","hidden cameras","skimmer","wifi scan"),
        tool("iot","Home Guardian","Review Wi-Fi changes, firmware and factory password warnings. ShieldLark never logs in to your devices.","smart home","iot scan","iot scanner","smart fridge","smart appliances","home network","default credentials","factory password","default password","default passwords","iot passwords"),
        tool("behavioral","Behavioral authentication","Review the local behavior profile and its monitoring status.","behavioral auth","behavioural authentication"),
        tool("followed","Tracker checks","Review nearby tracker observations. A recurring signal cannot establish intent.","bluetooth trackers","am i being followed","tracker detection"),
        tool("map","Satellite map","Open the map to review available location information."),
        tool("tracker_map","Tracker map","Review tracker observations by location, subject to available records."),
        tool("drone_watch","Drone Watch","Review nearby drone indicators and the limits of detection.","drone detection"),
        tool("cell_guard","Cell Guard","Review cell observations and unusual network conditions.","cell tower","cellular security"),
        tool("cell_guard_pro","Cell Guard Pro","Inspect advanced cellular checks and their requirements."),
        tool("family","Family",if (Edition.FULL) "Review family membership and sharing controls." else "See the phones on your Family plan and invite one.","family sharing"),
        if (!Edition.FULL) tool(EditionRules.ROUTE, EditionRules.TITLE, EditionRules.INTRO + "\n\n" + EditionRules.NOT_INCLUDED.joinToString("\n") { "• $it" } + "\n\n" + EditionRules.MIXED_FAMILY,
            "family location","family tracking","geofence","family map","caregiver","caregiver alerts","organization","this edition") else null,
        if (!Edition.FULL) null else tool("family_location","Family location","Review consented location sharing and location permissions.","geofence","family tracking"),
        if (!Edition.FULL) null else tool("caregiver","Caregiver","Review care connections and alerts.","care giver"),
        tool("parental","Parental controls","Review screen time, bedtime, content filters and app approvals.","screen time","bedtime","content filter","parental control"),
        tool("codeword","Family code word","Set a word only your family knows, and check it when a call sounds like someone you love and asks for money. ShieldLark never shows or says the word.","code word","safe word","family safe word","family word"),
        if (!Edition.FULL) null else tool("outbox","Texts ShieldLark sent","See every text you approved, whether Android confirmed it, and cancel one that waits for signal.","outbox","waiting texts","sent texts"),
        tool("sos","SOS","Review emergency contacts and SOS controls. Chat does not contact anyone.","emergency contacts"),
        tool("driving","Driving safety","Review drive monitoring, trips and crash alerts.","crash detection","drive safety"),
        tool("remotehelp","Remote help","Review assistance sessions and approve access only for someone you trust.","remote assistance"),
        tool("detective","ShieldLark Detective","Check a shared request or screenshot, compare payment details and trace related warnings. Choose I already acted for recovery steps or a report preview.","detective","recovery checklist","incident report","verify before paying"),
        tool("incidents","Attack stories","See warnings that belong together as one story: who contacted you, what they asked for and what changed on the phone, with what to do now. One warning alone never becomes a story. Ask “Am I under attack?” for a summary.","incident center","incident centre","incident review","attack story"),
        tool("evidence","Evidence center","Review saved evidence or ask Verify evidence to check record integrity.","evidence centre","evidence integrity")
    )
    private val punctuation = Regex("[^a-z0-9]+")
    private fun normalize(text:String) = punctuation.replace(text.lowercase()," ").trim()
    private val names = tools.flatMap { tool -> tool.aliases.map { normalize(it) to tool } }
        .sortedByDescending { it.first.length }

    fun find(query:String): Tool? {
        val q = normalize(query)
        if (q.isEmpty()) return null
        names.firstOrNull { it.first == q }?.let { return it.second }
        val words = " $q "
        val candidate = names.firstOrNull { (alias,_) ->
            (" $alias " in words) && (' ' in alias || " vigil " in words ||
                " my $alias " in words || q.startsWith("open $alias ") || q=="open $alias" ||
                q=="$alias status" || q=="show $alias" || q=="how do i use $alias")
        } ?: return null
        return candidate.second
    }

    fun alertSummary(route: String, events: List<SecurityEvent>, now: Long): String? {
        val matches = PersonalAi.recent(events,now).filter { PersonalAi.eventRoute(it.kind)==route }
        if (matches.isEmpty()) return null
        val latest = matches.maxBy { it.ts }
        return "Last 24 hours · ${matches.size} related alerts of medium severity or higher. Latest · ${latest.kind} · ${latest.severity} · ${PersonalAi.time(latest.ts)}"
    }

    fun answer(tool: Tool, items: List<FeatureHealth.Item>): Answer {
        val actual = when (tool.route) {
            "vault_hub","vault_manager","vault" -> items.firstOrNull { it.route.startsWith("vault") }?.route
            else -> tool.route
        }
        val status = actual?.takeIf { route -> items.any { it.route==route } }
            ?.let { PersonalAi.protection(items,it).text }
        val alerts = if (actual == null || items.none { it.route==actual } || items.any { it.route==actual && it.state==FeatureHealth.State.REQUIRES_LICENSE }) null
            else alertSummary(actual, EventLog.events.value, System.currentTimeMillis())
        return Answer("ShieldLark · "+tool.name, listOfNotNull(tool.help, status, alerts).joinToString("\n\n"),
            tool.route.takeUnless { it=="assistant" })
    }
}
