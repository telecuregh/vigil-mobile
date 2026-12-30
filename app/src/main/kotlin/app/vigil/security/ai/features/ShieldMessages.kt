package app.vigil.security.ai.features

import android.Manifest
import android.app.role.RoleManager
import android.content.Context
import android.content.Intent
import android.net.Uri
import app.vigil.security.ai.AiScamCheck
import app.vigil.security.ai.LocalLlm
import app.vigil.security.ai.PersonalAi
import app.vigil.security.ai.features.ShieldKit.allowed
import app.vigil.security.ai.features.ShieldKit.count
import app.vigil.security.ai.features.ShieldKit.hand
import app.vigil.security.ai.features.ShieldKit.has
import app.vigil.security.ai.features.ShieldKit.noPlan
import app.vigil.security.ai.features.ShieldKit.role
import app.vigil.security.ai.features.ShieldKit.screenSwitch
import app.vigil.security.ai.features.ShieldKit.seen
import app.vigil.security.ai.features.ShieldKit.you
import app.vigil.security.callerid.CallerIdOverlay
import app.vigil.security.core.EventKind
import app.vigil.security.core.Prefs
import app.vigil.security.core.Severity
import app.vigil.security.deepfake.CallAudioService
import app.vigil.security.deepfakeshield.DeepfakeVideoAnalyzer
import app.vigil.security.deepfakeshield.LivenessProver
import app.vigil.security.deepfakeshield.VoiceAuthenticator
import app.vigil.security.edition.Edition
import app.vigil.security.email.EmailOAuthManager
import app.vigil.security.email.ImapMail
import app.vigil.security.gateway.AiSecurityGateway
import app.vigil.security.gateway.GuardPrefs
import app.vigil.security.license.Licensing.Feature
import app.vigil.security.ml.PhishList
import app.vigil.security.ml.TrustedSites
import app.vigil.security.overlay.ScreenWatch
import app.vigil.security.payment.CaseStatus
import app.vigil.security.payment.PaymentGuard
import app.vigil.security.policy.SecurityPolicyEngine
import app.vigil.security.receipt.PaymentTemplates
import app.vigil.security.receipt.ReceiptScanner
import app.vigil.security.scamintel.ScamIntelligence
import app.vigil.security.scamintel.ScamPatternDatabase
import app.vigil.security.scamintel.ScamPatternDatabase.ScamCategory
import app.vigil.security.screening.NumberIntel

/** Calls, messages, links, email, payments, fakes, and the AI that reads for them. */
internal object ShieldMessages {
    private fun callRole(ctx: Context) = role(ctx, RoleManager.ROLE_CALL_SCREENING)
    private fun callsWork(ctx: Context) = Prefs.callScreening && callRole(ctx)
    private fun textsWork(ctx: Context) = Prefs.smsScreening && allowed(ctx, Manifest.permission.RECEIVE_SMS)
    private fun chatsWork(ctx: Context) = Prefs.notifScreening && ShieldKit.notices(ctx)
    private fun opensLinks(ctx: Context) = runCatching {
        ctx.packageManager.resolveActivity(Intent(Intent.ACTION_VIEW, Uri.parse("https://example.com")), 0)?.activityInfo?.packageName == ctx.packageName
    }.getOrDefault(false)

    private const val CALL_ROLE = "Android first has to make Vigil your caller ID and spam app. Tap Set as call screening app there."

    private val screening: FeatureLink = FeatureLink("screening", listOf("scam shield", "message screening", "scam protection"),
        facts = { ctx ->
            listOfNotNull(
                count("Calls, texts and chats screened in the last 7 days", seen(EventKind.CALL, EventKind.SMS, EventKind.MESSAGE)),
                count("Of those, worth a warning", seen(EventKind.CALL, EventKind.SMS, EventKind.MESSAGE, from = Severity.MEDIUM)),
                count("Numbers on your block list", NumberIntel.blocklist().size),
                if (!has(Feature.NOTIFICATION_GUARD)) Fact("Your plan screens texting apps. Chat apps and email need the Personal plan or higher.") else null,
                ScreenWatch.last.value?.let { Fact("Last screen checked: ${it.app}, ${PersonalAi.time(it.at)}", outside = true) },
            )
        },
        switches = listOf(
            FeatureSwitch("calls", "Screen incoming calls", listOf("call screening", "call checks", "scam call screening", "scam call checks"), ::callsWork, { ctx ->
                when {
                    !callRole(ctx) -> you(CALL_ROLE, "screening")
                    !Prefs.callScreening && ShieldKit.setByOrg("callScreening") -> ShieldKit.byOrg
                    else -> { Prefs.callScreening = true; Outcome.Done("Incoming calls are now checked for scams.") }
                }
            }),
            FeatureSwitch("reject", "Reject critical-risk calls by itself", listOf("auto reject", "automatic call rejection", "auto reject scam calls", "scam call blocking"),
                { Prefs.autoRejectHighRisk && callsWork(it) }, { ctx ->
                    when {
                        !callRole(ctx) -> you(CALL_ROLE, "screening")
                        !Prefs.callScreening -> you("Turn on Screen incoming calls first. Without it no call can be rejected.", "screening")
                        else -> { Prefs.autoRejectHighRisk = true; Outcome.Done("Vigil now rejects calls it rates as critical risk. You can see each one in the activity log.") }
                    }
                }),
            FeatureSwitch("texts", "Screen texts as they arrive", listOf("text screening", "sms screening", "text message checks", "scam text checks"), ::textsWork, { ctx ->
                when {
                    !allowed(ctx, Manifest.permission.RECEIVE_SMS) -> you("Vigil needs the SMS permission to check texts. Tap Grant SMS permission there.", "screening")
                    !Prefs.smsScreening && ShieldKit.setByOrg("smsScreening") -> ShieldKit.byOrg
                    else -> { Prefs.smsScreening = true; Outcome.Done("Texts are now checked for scams as they arrive.") }
                }
            }),
            FeatureSwitch("chats", "Screen chat and email notifications", listOf("chat screening", "notification screening", "chat checks", "whatsapp screening", "whatsapp checks"), ::chatsWork, { ctx ->
                when {
                    !ShieldKit.notices(ctx) -> you("Vigil needs Android's notification access for this. Tap Open notification access there.", "screening")
                    !Prefs.notifScreening && ShieldKit.setByOrg("notifScreening") -> ShieldKit.byOrg
                    else -> { Prefs.notifScreening = true; Outcome.Done("Chat and email notifications are now checked for scams.") }
                }
            }),
            screenSwitch("opened", "Check messages as you open them", listOf("open message check", "screen message checks", "on screen message checks", "message check on screen"),
                Feature.NOTIFICATION_GUARD, "screening", { Prefs.screenMessageScan }, { Prefs.screenMessageScan = it }),
        ),
        actions = listOf(
            hand("message", "Check a message for scams", listOf("check a text for scams", "check a message", "scan a message", "check a text message"),
                "Paste the message under Check something by hand and tap Check message. You can also paste it into this chat.", "screening"),
            hand("number", "Check a phone number", listOf("check a number", "check a caller", "is a number safe"),
                "Type the number or the sender's name under Check a phone number or sender name, then tap Assess.", "screening"),
        ))

    private val callerId: FeatureLink = FeatureLink("callerid", listOf("caller lookup", "who is calling"),
        facts = { ctx ->
            listOf(
                Fact(if (callRole(ctx)) "Vigil is your caller ID and spam app." else "Vigil is not your caller ID and spam app, so it can't look at incoming calls."),
                Fact(if (allowed(ctx, Manifest.permission.READ_CONTACTS)) "Names from your contacts are shown. They are read on this phone only." else "Names from your contacts are not shown: contacts are not allowed."),
                Fact(if (allowed(ctx, Manifest.permission.READ_CALL_LOG)) "Your recent callers can be listed." else "Your recent callers can't be listed: the call log is not allowed."),
                count("Numbers you blocked", NumberIntel.blocklist().size),
            )
        },
        switches = listOf(
            FeatureSwitch("online", "Look up unknown callers online", listOf("caller lookups", "online caller id", "unknown caller lookup", "caller name lookup"),
                { Prefs.callerIdOnline && has(Feature.CALLER_ID) && callRole(it) }, {
                    if (!has(Feature.CALLER_ID)) noPlan(Feature.CALLER_ID)
                    else you("This sends the numbers of unknown callers to Vigil and maybe its carrier provider. Read that and turn it on there yourself.", "callerid")
                }),
            FeatureSwitch("popup", "Caller ID popup", listOf("caller popup", "caller card", "caller id over calls"), { CallerIdOverlay.canShow(it) && has(Feature.CALLER_ID) }, { ctx ->
                when {
                    !has(Feature.CALLER_ID) -> noPlan(Feature.CALLER_ID)
                    CallerIdOverlay.canShow(ctx) -> Outcome.Done("Caller ID popup is on.")
                    else -> you("Android has to let Vigil display over other apps. Tap Allow under Caller ID popup.", "callerid")
                }
            }),
        ),
        actions = listOf(hand("lookup", "Look up a number", listOf("look up a caller", "look up a phone number", "find out who called", "who called me"),
            "Type the number under Who's calling and tap Look up. An unknown number is sent to Vigil for that.", "callerid", Feature.CALLER_ID)))

    private val links: FeatureLink = FeatureLink("links", listOf("link checks", "link safety"),
        facts = {
            listOf(
                count("Links checked in the last 7 days", seen(EventKind.LINK)),
                count("Risky links in the last 7 days", seen(EventKind.LINK, from = Severity.MEDIUM)),
                count("Sites you trust", TrustedSites.all().size),
                phishing(),
            )
        },
        switches = listOf(
            screenSwitch("screen", "On-screen link scanning", listOf("link scanning", "screen link scanning", "link scan on screen", "links on screen check"),
                Feature.LINK_SCREEN_SCAN, "settings", { Prefs.linkScanOnScreen }, { Prefs.linkScanOnScreen = it }),
            FeatureSwitch("online", "Also check links online", listOf("online link check", "online link checks", "live link checks"), { Prefs.onlineLinkCheck && has(Feature.LIVE_LINKS) }, {
                if (!has(Feature.LIVE_LINKS)) noPlan(Feature.LIVE_LINKS)
                else you("This sends each link you check to Vigil's server. Read that and turn it on there yourself.", "links")
            }),
            FeatureSwitch("every", "Every link passes through Vigil", listOf("vigil as default browser", "link interception", "check every link i tap", "tapped link checks"), ::opensLinks,
                { ctx -> if (opensLinks(ctx)) Outcome.Done("Every link you tap is checked first.") else you("Android asks you to choose Vigil as the browser app. It is the last card on the screen.", "links") }),
        ),
        actions = listOf(hand("check", "Check a link for phishing", listOf("check a link", "check a website", "scan a link", "check a url"),
            "Paste the link there and tap Check offline. You can also paste it into this chat. Vigil never opens the page to check it.", "links")))

    /** The state of the live phishing list, in the words the VPN screen uses. */
    fun phishing() = Fact(when {
        !has(Feature.LIVE_LINKS) -> "The live phishing list is not part of your plan."
        !PhishList.ready -> "The live phishing list has not been downloaded yet."
        else -> "Live phishing list: ${PhishList.ageText().lowercase()}, ${"%,d".format(java.util.Locale.US, PhishList.entries)} sites and links."
    })

    private fun mailboxes(ctx: Context) = EmailOAuthManager.accounts(ctx).size + ImapMail.accounts(ctx).size

    private val email: FeatureLink = FeatureLink("email", listOf("email checks", "email security", "inbox protection"),
        facts = { ctx ->
            val boxes = mailboxes(ctx); val s = EmailOAuthManager.getScanStats(ctx)
            listOfNotNull(
                if (boxes == 0) Fact("No mailbox is connected.") else count("Mailboxes connected, read-only", boxes),
                if (boxes > 0) count("Emails scanned in connected mailboxes", s.scanned) else null,
                if (boxes > 0) count("Threats found there", s.threats) else null,
                count("Risky emails in the last 7 days", seen(EventKind.EMAIL, from = Severity.MEDIUM)),
            )
        },
        switches = listOf(screenSwitch("opened", "Check emails as you open them", listOf("open email check", "open email checks", "email check on screen", "on screen email checks"),
            Feature.EMAIL, "email", { Prefs.emailScreenScan }, { Prefs.emailScreenScan = it })),
        actions = listOf(
            hand("check", "Check an email for scams", listOf("check an email", "scan an email", "check an email for phishing"),
                "Paste the email there or open its .eml file, then tap Scan. In a mail app you can also tap Share and choose Vigil.", "email", Feature.EMAIL),
            hand("connect", "Connect a mailbox", listOf("connect my email account", "connect gmail", "connect outlook", "connect an email account", "add a mailbox"),
                "Choose Gmail, Outlook or another mailbox there and sign in yourself. Vigil can only read mail with it.", "email", Feature.EMAIL),
        ))

    private val payment: FeatureLink = FeatureLink("payment", listOf("payee checks", "payment checks"),
        facts = {
            val open = PaymentGuard.cases.value.count { it.status == CaseStatus.OPEN.name }
            listOfNotNull(
                count("Trusted payees saved", PaymentGuard.payees.value.size),
                count("Payment requests waiting for your check", open),
                if (!PaymentGuard.hasSafeWord) Fact("No family safe word is set yet.") else null,
                if (PaymentGuard.storageError) Fact("Vigil could not open your saved payees.") else null,
            )
        },
        switches = listOf(FeatureSwitch("messages", "Check messages for payment changes", listOf("payment change checks", "payment message checks", "invoice change checks", "payee change alerts"),
            { PaymentGuard.enabled }, { PaymentGuard.enabled = true; Outcome.Done("Messages Vigil screens are now also checked against your trusted payees.") })),
        actions = listOf(
            hand("add", "Add a trusted payee", listOf("save a payee", "add a payee"), "Add the person or company with a phone number you already know. Take it from a bill or a card, not from a message.", "payment"),
            hand("safeword", "Set a family safe word", listOf("add a safe word", "set a safe word", "family safe word"), "Agree on a word only your family knows and type it there. Don't tell it to me or in a message.", "payment"),
        ))

    private val receipt: FeatureLink = FeatureLink("receipt", listOf("receipt checks", "fake receipt check"),
        facts = {
            val s = ReceiptScanner.stats.value
            listOf(count("Receipts checked", s.totalScanned), count("With signs of forgery", s.forgedCaught), count("Suspicious", s.suspiciousCaught),
                count("Payment formats Vigil knows", PaymentTemplates.ALL_TEMPLATES.size))
        },
        switches = listOf(FeatureSwitch("auto", "Scan receipt images in chat notifications", listOf("receipt scanning", "automatic receipt scanning", "receipt auto scan", "automatic receipt checks"),
            { Prefs.receiptAutoScan && has(Feature.RECEIPT) && ShieldKit.notices(it) }, { ctx ->
                when {
                    !has(Feature.RECEIPT) -> noPlan(Feature.RECEIPT)
                    !ShieldKit.notices(ctx) -> you("Vigil needs Android's notification access for this. Tap Open notification access there.", "screening")
                    else -> { Prefs.receiptAutoScan = true; Outcome.Done("Pictures that look like receipts in chat notifications are now checked on this phone.") }
                }
            })),
        actions = listOf(hand("check", "Check a receipt", listOf("verify a receipt", "scan a receipt", "check a payment screenshot", "is a receipt fake"),
            "Tap the button to pick the receipt picture. A clean result is not proof of payment: look in your own account too.", "receipt", Feature.RECEIPT)))

    private fun scamNames(c: ScamCategory) = c.label.lowercase().split('/').map { it.trim() }.let { p ->
        // "Lottery/Prize Scam" is said as "lottery scam" or "prize scam".
        p.map { if (p.size > 1 && c.label.endsWith("Scam") && !it.endsWith("scam")) "$it scam" else it }
    }.flatMap { listOf("$it checks", "$it check", "$it detection") }

    private val scamIntel: FeatureLink = FeatureLink("scam_intel", listOf("scam patterns", "scam intel"),
        facts = {
            val s = ScamIntelligence.stats.value
            listOf(count("Messages analyzed", s.totalScanned), count("Scams detected", s.totalDetected),
                count("Scam patterns on this phone", ScamPatternDatabase.TOTAL_PATTERNS),
                last("Latest detection", ScamIntelligence.history.value.maxOfOrNull { it.timestamp } ?: 0L, "No scam has been detected yet."),
                count("Scam types switched off", ScamCategory.entries.count { !ScamIntelligence.isCategoryEnabled(it) }))
        },
        // One switch for each kind of scam, as on the screen's Settings tab.
        switches = ScamCategory.entries.map { c ->
            FeatureSwitch(c.name.lowercase(), "${c.label} checks", scamNames(c), { ScamIntelligence.isCategoryEnabled(c) && has(Feature.SCAM_INTEL) }, {
                if (!has(Feature.SCAM_INTEL)) noPlan(Feature.SCAM_INTEL) else { ScamIntelligence.setCategoryEnabled(c, true); Outcome.Done("Vigil now looks for that kind of scam.") }
            })
        },
        actions = listOf(hand("check", "Compare a message with scam patterns", listOf("check a message against scam patterns", "scam pattern check"),
            "Tap Check there and paste the message.", "scam_intel", Feature.SCAM_INTEL)))

    private fun last(text: String, at: Long, never: String) = ShieldKit.last(text, at, never)

    private val deepfake: FeatureLink = FeatureLink("deepfake", listOf("voice scam protection", "fake voice protection", "voice check"),
        facts = { ctx ->
            val live = CallAudioService.state.value
            listOfNotNull(
                Fact(if (callsWork(ctx)) "Every call is checked for a faked caller ID." else "Calls are not checked for a faked caller ID: call screening is not working."),
                Fact(if (live.active) "A voice check is listening now." else "No voice check is running."),
            )
        },
        actions = listOf(
            hand("start", "Start a voice check", listOf("check a voice", "voice clone check", "fake voice check", "speakerphone check"),
                "Put the call on speakerphone, get everyone's consent, then tap Start speakerphone check. It uses the microphone, so it needs your tap.", "deepfake", Feature.DEEPFAKE),
            FeatureAction("stop", "Stop the voice check", listOf("end the voice check")) { ctx ->
                if (!CallAudioService.state.value.active) Outcome.Done("No voice check is running.") else { CallAudioService.stop(ctx); Outcome.Done("The voice check was told to stop.") }
            },
        ))

    private val media: FeatureLink = FeatureLink("deepfake_shield", listOf("fake photo check", "fake video check", "photo and video check"),
        facts = {
            listOfNotNull(
                count("Frames read in the last video check", DeepfakeVideoAnalyzer.lastResult.value?.framesAnalyzed ?: 0),
                count("Liveness certificates you made", LivenessProver.history.value.generated.size),
                count("Liveness certificates you verified", LivenessProver.history.value.verified.size),
                VoiceAuthenticator.voiceprints.value.size.takeIf { it > 0 }?.let { count("Old saved voiceprints, no longer used", it) },
            )
        },
        actions = listOf(
            hand("photo", "Check a photo for signs of AI", listOf("check a photo", "check a picture", "is a photo fake", "check a photo for deepfake"),
                "Open the Images tab and pick the picture. The answer can be inconclusive.", "deepfake_shield", Feature.DEEPFAKE_MEDIA),
            hand("video", "Check a video for signs of AI", listOf("check a video", "is a video fake", "check a video for deepfake"),
                "Open the Video tab and pick the video. The answer can be inconclusive.", "deepfake_shield", Feature.DEEPFAKE_MEDIA),
            hand("live", "Make a liveness certificate", listOf("prove i am real", "liveness check", "proof of humanity"),
                "Open the Liveness tab. You record a short video saying a random phrase, and Vigil signs it.", "deepfake_shield", Feature.DEEPFAKE_MEDIA),
        ))

    private const val AI_FIRST = "Turn on AI scam check first. This switch adds to it."
    private const val STRONG = "This needs the Smart or Max model on this phone. Download it in Ask Vigil first."
    private fun aiOn() = Prefs.aiScamCheck && has(Feature.AI_CHECK)

    private val gateway: FeatureLink = FeatureLink("ai_gateway", listOf("ai guard", "ai screening", "ai security"),
        facts = { ctx ->
            val seen = AiSecurityGateway.getRecentDecisions()
            listOfNotNull(
                Fact(AiScamCheck.engineLabel(ctx).let { if (it.isBlank()) "No AI can read messages on this phone yet." else "Vigil's AI reads messages $it." }),
                if (AiScamCheck.available(ctx)) count("Most AI reads in a day", AiScamCheck.dailyCap(ctx)) else null,
                count("Decisions on the list", seen.size),
                count("Of those, stopped", seen.count { !AiSecurityGateway.isPermitted(it) }),
                count("Enforced policies", SecurityPolicyEngine.all().count { it.enforce }),
            )
        },
        switches = listOfNotNull(
            FeatureSwitch("scam", "AI scam check", listOf("ai scam checks", "ai message check", "ai scam detection"), { AiScamCheck.available(it) }, { ctx ->
                when {
                    !has(Feature.AI_CHECK) -> noPlan(Feature.AI_CHECK)
                    // The setting itself is on after this, as on the Settings screen, but nothing can read yet: say so.
                    else -> { Prefs.aiScamCheck = true
                        if (AiScamCheck.available(ctx)) Outcome.Done("Vigil's AI now also reads messages the rules did not flag.")
                        else you("AI scam check is switched on, but no AI can read messages yet. Download Smart or Max in Ask Vigil.", "assistant") }
                }
            }),
            FeatureSwitch("all", "AI reads every message", listOf("ai reading every message", "ai reads all messages", "ai on every message", "deep message reading"),
                { aiOn() && Prefs.aiReadsAll && LocalLlm.strongPlanner(it) }, { ctx -> readMore(ctx) { Prefs.aiReadsAll = true; Outcome.Done("The AI on this phone now reads every message from people who are not in your contacts. It uses more battery.") } }),
            if (Edition.FULL) FeatureSwitch("pages", "AI reads web pages", listOf("ai web page check", "ai page reading", "web page checks", "ai website check"),
                { aiOn() && Prefs.aiReadsPages && has(Feature.LINK_SCREEN_SCAN) && LocalLlm.canJudge(it) && ShieldKit.screens(it) }, { ctx ->
                    if (!has(Feature.LINK_SCREEN_SCAN)) noPlan(Feature.LINK_SCREEN_SCAN)
                    else readMore(ctx) { ShieldKit.screenGate(ctx, "settings") ?: run { Prefs.aiReadsPages = true; Outcome.Done("The AI on this phone now reads risky-looking pages on sites Vigil does not know.") } }
                }) else null,
            FeatureSwitch("server", "Backup check on a server", listOf("ai backup check", "server backup check", "backup ai check", "server ai check"),
                { aiOn() && GuardPrefs.serverBackup(it) }, {
                    if (!has(Feature.AI_CHECK)) noPlan(Feature.AI_CHECK)
                    else you("This sends the words of a message off the phone when the phone's own AI can't read it. Read that under Protection in Settings and turn it on there yourself.", "settings")
                }),
        ),
        actions = listOf(FeatureAction("review", "Review what the AI guard stopped", listOf("ai guard report", "review ai decisions", "check the ai guard")) {
            val seen = AiSecurityGateway.getRecentDecisions()
            if (seen.isEmpty()) Outcome.Done("No decisions yet. One is recorded each time Vigil's AI reads a message or an email.")
            else Outcome.Done("Decisions on the list: ${seen.size}. Stopped: ${seen.count { !AiSecurityGateway.isPermitted(it) }}. Text written to trick an AI: ${seen.count { AiSecurityGateway.aimedAtAi(it) }}.")
        }))

    private fun readMore(ctx: Context, go: () -> Outcome): Outcome = when {
        !has(Feature.AI_CHECK) -> noPlan(Feature.AI_CHECK)
        !Prefs.aiScamCheck -> you(AI_FIRST, "settings")
        !LocalLlm.strongPlanner(ctx) -> you(STRONG, "assistant")
        else -> go()
    }

    val all: List<FeatureLink> = listOf(screening, callerId, links, email, payment, receipt, scamIntel, deepfake, media, gateway)
}
