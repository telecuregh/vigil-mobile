package app.vigil.security.incident

import app.vigil.security.incident.Phone.Companion.ANYDESK
import app.vigil.security.incident.Phone.Companion.CRITICAL
import app.vigil.security.incident.Phone.Companion.HIGH
import app.vigil.security.incident.Phone.Companion.LOW
import app.vigil.security.incident.Phone.Companion.MEDIUM
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * The attack-story rules, run on event sequences written the way the real detectors write them (see [Phone]).
 * One positive test per named chain, then the cases that must never alert.
 */
class StoryEngineTest {
    private val SCAMMER = "+1 (202) 555-0101"

    private fun Phone.only(): Story = stories.single()
    private fun assertActive(s: Story, pattern: Pattern) {
        assertEquals(s.summary, StoryState.ACTIVE, s.state)
        assertEquals(pattern.id, s.pattern)
        assertTrue("score ${s.score}", s.score >= StoryRules.ACTIVE_MIN)
    }

    // ── One positive per chain ─────────────────────────────────────────────────────────────────────────────────

    @Test fun remoteAccessScam_aFlaggedCallThenARemoteControlAppAndAccessibility() {
        val p = Phone()
        p.flaggedCall(0.0, SCAMMER, severity = MEDIUM, reason = "Reported by other ShieldLark users as possibly spam")
        assertEquals("A call on its own is only watched", StoryState.FORMING, p.only().state)
        assertEquals(StoryPatterns.REMOTE_ACCESS.id, p.only().forming)
        assertTrue(p.alerts.isEmpty())

        p.drift(6.0, "apps", pkg = ANYDESK, severity = MEDIUM, title = "New app installed: AnyDesk")
        val s = p.only()
        assertActive(s, StoryPatterns.REMOTE_ACCESS)
        assertEquals(listOf(1), p.alerts.map { it.band })
        assertEquals("A scam call was followed by a change to your phone", s.title)
        assertEquals("A flagged call from $SCAMMER was followed 6 minutes later by a remote-control app ({app:$ANYDESK}).", s.summary)
        assertEquals("A flagged call from $SCAMMER was followed 6 minutes later by a remote-control app (AnyDesk).", StoryText.render(s.summary))
        assertTrue(s.actions.first().text.startsWith("Hang up."))
        assertTrue(s.actions.any { it.text == "Uninstall {app:$ANYDESK}. It lets someone else see and control this phone." && it.route == "baseline" })
        assertEquals(listOf(SignalType.FLAGGED_CALL, SignalType.REMOTE_ACCESS_APP), s.timeline.map { it.type })
        assertTrue("phone:2025550101" in s.entities && "pkg:$ANYDESK" in s.entities)

        p.drift(9.0, "accessibility", pkg = ANYDESK, title = "New accessibility service: AnyDesk")
        assertEquals(1, p.stories.size)
        assertEquals(3, p.only().signals.size)
        assertEquals("A critical alert follows the high one", listOf(1, 2), p.alerts.map { it.band })
    }

    @Test fun phishingChain_scamTextWithLinkThenTheLinkThenARiskyApp() {
        val p = Phone()
        p.scamSms(0.0, "+12025550133", "Your package is on hold. Pay the fee: https://usps-redelivery.example/pay", "delivery", "url:usps-redelivery.example")
        p.dangerousLink(0.2, "usps-redelivery.example")
        assertEquals("One message read by two detectors is still one message", StoryState.FORMING, p.only().state)
        assertEquals(StoryPatterns.PHISHING.id, p.only().forming)
        assertTrue(p.alerts.isEmpty())

        p.drift(8.0, "apps", pkg = "com.usps.tracker.update", severity = HIGH, title = "New app from outside the Play Store: USPS Tracker")
        val s = p.only()
        assertActive(s, StoryPatterns.PHISHING)
        assertEquals(1, p.alerts.size)
        assertEquals(3, s.timeline.size)
        assertTrue(s.actions.any { it.text.startsWith("Uninstall {app:com.usps.tracker.update}") })
        assertTrue(s.summary, s.summary.startsWith("A scam message from +12025550133 arrived together with a dangerous link (usps-redelivery.example), and then 7 minutes later by a risky new app"))
    }

    @Test fun phishingChain_theSameSenderThenAsksForTheCode() {
        val p = Phone()
        p.scamSms(0.0, "+12025550133", "Unusual sign-in. Confirm at https://chase-verify.example", "fear", "url:chase-verify.example")
        p.openedInBrowser(12.0, "chase-verify.example")
        p.checkSms(15.0, "+12025550133", "Please read me the code we sent you", "credential")
        val s = p.only()
        assertActive(s, StoryPatterns.PHISHING)
        assertTrue(s.actions.any { it.text.startsWith("Do not share any code") })
    }

    @Test fun impersonationWithPaymentAsk_messagePlusPayeeCheck_thenACallAndAClonedVoice() {
        val p = Phone()
        p.add(0.0, "MESSAGE", MEDIUM, "Check this WhatsApp message from Mom: new number and a request for money", "Hi it's mom, I lost my phone, this is my new number. Can you send $900 today?", "+12025550144", listOf("family", "payment"))
        assertTrue(p.alerts.isEmpty())
        p.payee(0.05, "impersonation", "+12025550144")
        val s = p.only()
        // One text read by two checks: the story is named and watched, but it is one thing that happened, so no alert yet.
        assertEquals(StoryState.FORMING, s.state)
        assertEquals(StoryPatterns.IMPERSONATION.id, s.pattern)
        assertTrue(s.score <= StoryRules.SINGLE_MESSAGE_CAP)
        assertTrue(p.alerts.isEmpty())
        assertEquals("Do not send money or change saved payment details yet.", s.actions.first().text)
        assertTrue(s.actions.any { it.route == "payment" })

        // A second, separate occurrence: a call from the same number ten minutes later.
        p.flaggedCall(10.0, "+12025550144", severity = MEDIUM, reason = "Reported by other ShieldLark users as possibly spam")
        assertActive(p.only(), StoryPatterns.IMPERSONATION)
        assertEquals(1, p.alerts.size)
        p.syntheticVoice(11.0)
        assertEquals("The call and the voice join the same story", 1, p.stories.size)
        assertEquals(4, p.only().signals.size)
        assertTrue(p.only().actions.any { it.text.startsWith("A voice can be copied") })
        assertTrue("each level is raised at most once", p.alerts.size <= 2 && p.alerts.map { it.band }.distinct().size == p.alerts.size)
    }

    @Test fun voiceCloneCall_aComputerMadeVoiceOnAFlaggedCall() {
        val p = Phone()
        p.flaggedCall(0.0, SCAMMER, reason = "Your carrier says this call is NOT really from your saved contact: someone is faking their number. Voice-clone scams start this way.")
        p.syntheticVoice(1.5)
        val s = p.only()
        assertActive(s, StoryPatterns.VOICE_CLONE)
        assertEquals("Hang up and call the person back on a number you already have.", s.actions.first().text)
    }

    @Test fun stalkerwareInstall_newDeviceAdminThenTheScanFindsTheSameApp_days_apart() {
        val p = Phone()
        p.drift(0.0, "device_admin", pkg = "com.system.service.update", title = "New device admin app: System Service")
        p.stalkerware(3 * 24 * 60.0, "com.system.service.update")
        val s = p.only()
        assertActive(s, StoryPatterns.STALKERWARE_SETUP)
        assertEquals("Review the app in Threat Radar.", s.actions.first().text)
        assertTrue(s.actions.any { it.text.startsWith("If the person who did this could hurt you") })
        // A tracker found the same hour strengthens the same story.
        p.add(3 * 24 * 60.0 + 20, "RADAR", HIGH, "Possible tracker following you", "AirTag has been near you at 3 places over 42 minutes.", "AA:BB:CC:DD:EE:FF", listOf("tracker"))
        assertEquals(1, p.stories.size)
        assertTrue(p.only().actions.any { it.route == "followed" })
    }

    @Test fun stalkerwareInstall_needsTheSameApp_aCheckUpIsNotAnAttack() {
        // Someone tidying their phone: turns on a password manager's accessibility service, then runs a scan that
        // lists a different app as suspicious. Same hour, nothing in common.
        val p = Phone()
        p.drift(0.0, "accessibility", pkg = "com.lastpass.lpandroid", title = "New accessibility service: LastPass")
        p.add(20.0, "RADAR", MEDIUM, "Suspicious apps detected", "1 suspicious app(s) found during stalkerware scan", "com.cleaner.boost", listOf("package:com.cleaner.boost"))
        assertEquals(2, p.stories.size)
        assertTrue(p.active.isEmpty()); assertTrue(p.alerts.isEmpty())
        // The other way round (scan first, then the service) is no different.
        val q = Phone()
        q.stalkerware(0.0, "com.spy.app")
        q.drift(20.0, "accessibility", pkg = "com.lastpass.lpandroid", title = "New accessibility service: LastPass")
        assertEquals(2, q.stories.size)
        assertTrue(q.alerts.isEmpty())
    }

    @Test fun interception_aFakeTowerAndAScamTextTogether() {
        val p = Phone()
        p.fakeTower(0.0)
        assertTrue(p.alerts.isEmpty())
        p.scamSms(4.0, "CHASE", "Your card is blocked. Verify now: https://chase-card-unlock.example", "fear", "verify", "url:chase-card-unlock.example")
        val s = p.only()
        assertActive(s, StoryPatterns.INTERCEPTION)
        assertEquals("A fake cell tower and a scam text arrived together", s.title)
        assertTrue(s.actions.any { it.route == "cell_guard" })
    }

    @Test fun interception_copycatWifiThenANewCertificate() {
        val p = Phone()
        p.add(0.0, "RADAR", CRITICAL, "Evil Twin: \"Airport Free WiFi\"", "You're connected to an open network named \"Airport Free WiFi\" while an encrypted network with the same name is nearby.")
        p.drift(10.0, "ca_certs", severity = HIGH, title = "New security certificate installed")
        val s = p.only()
        assertActive(s, StoryPatterns.INTERCEPTION)
        assertTrue(s.actions.any { it.text == "Remove the certificate you did not add." })
    }

    @Test fun accountTakeoverPrep_aBreachThenPhishingThatNamesThatCompany() {
        val p = Phone()
        p.breach(0.0, "LinkedIn")
        assertEquals(listOf("linkedin"), p.engine.watchWords())
        p.add(5 * 24 * 60.0, "EMAIL", HIGH, "Gmail: Password reset lure", "LinkedIn: your account will be closed. Sign in to keep it.", "security@linkedln-help.example", listOf("Sender is not who it claims to be"))
        val s = p.only()
        assertActive(s, StoryPatterns.ACCOUNT_TAKEOVER)
        assertTrue(s.actions.any { it.text == "Change the password for LinkedIn by typing the website address yourself." && it.route == "breach" })
    }

    @Test fun accountTakeoverPrep_needsTheCompanyName() {
        val p = Phone()
        p.breach(0.0, "LinkedIn")
        p.add(5 * 24 * 60.0, "EMAIL", HIGH, "Gmail: Invoice scam", "Your Norton subscription renews today for $499.", "billing@norton-renewals.example", listOf("Fake invoice"))
        assertEquals(2, p.stories.size)
        assertTrue(p.active.isEmpty())
    }

    @Test fun ransomware_decoysScrambledAfterARiskyFileArrived() {
        val p = Phone()
        p.add(0.0, "SECURITY", HIGH, "Dangerous file: flash-update.apk", "• Asks to install other apps", "c".repeat(64), listOf("file"))
        p.ransomware(50.0)
        val s = p.only()
        assertActive(s, StoryPatterns.RANSOMWARE)
        assertEquals("Turn off Wi-Fi and mobile data now.", s.actions.first().text)
        assertEquals(2, p.alerts.single().band)
    }

    @Test fun ransomware_theAppThatReadTheDecoysWasJustInstalled() {
        val p = Phone()
        p.drift(0.0, "apps", pkg = "com.flash.pro", severity = HIGH, title = "New app from outside the Play Store: Flashlight Pro")
        p.honeypot(20 * 60.0, "com.flash.pro")
        assertActive(p.only(), StoryPatterns.RANSOMWARE)
    }

    // ── Linked by the same number, site or app (no named chain) ────────────────────────────────────────────────

    @Test fun theSameNumberCallingAndTexting_isOneStory_whateverTheNumberFormat() {
        val p = Phone()
        p.scamSms(0.0, "2025550101", "This is the IRS. You owe $1500. Pay immediately with gift cards.", "authority", "payment")
        p.flaggedCall(10.0, "+1 (202) 555-0101")
        val s = p.only()
        assertEquals(StoryState.ACTIVE, s.state)
        assertNull(s.pattern)
        assertEquals("The same number called and texted you", s.title)
        assertEquals(listOf("Linked by the same number (ending 0101)"), s.why)
        assertEquals(1, p.alerts.single().band)
    }

    // ── What must never alert ──────────────────────────────────────────────────────────────────────────────────

    @Test fun aSingleStrongSignalNeverAlerts() {
        for (strong in listOf<(Phone) -> Unit>({ it.ransomware(0.0) }, { it.stalkerware(0.0, "com.spy.app") }, { it.honeypot(0.0, "com.flash.pro") },
            { it.fakeTower(0.0) }, { it.payee(0.0, "impersonation", SCAMMER, CRITICAL) }, { it.syntheticVoice(0.0) })) {
            val p = Phone(); strong(p)
            assertEquals(StoryState.FORMING, p.only().state)
            assertTrue(p.only().score < StoryRules.ACTIVE_MIN)
            assertTrue(p.alerts.isEmpty())
        }
    }

    @Test fun manyCopiesOfOneSignalNeverAlert() {
        val p = Phone()
        repeat(12) { i -> p.scamSms(i * 5.0, SCAMMER, "Final notice $i: pay your toll now", "urgency", "delivery") }
        val s = p.only()
        assertEquals(12, s.signals.size)
        assertEquals(StoryState.FORMING, s.state)
        assertEquals("The best counts in full (30), the second at a quarter (7, five minutes older), the rest not at all", 37, s.score)
        assertTrue(p.alerts.isEmpty())

        val calls = Phone()
        repeat(8) { i -> calls.flaggedCall(i * 3.0, SCAMMER, CRITICAL) }
        assertEquals(StoryState.FORMING, calls.only().state)
        assertTrue(calls.alerts.isEmpty())
    }

    @Test fun hintsAloneNeverAlert_evenWhenTheyCompleteAChain() {
        val p = Phone()
        p.flaggedCall(0.0, SCAMMER, severity = MEDIUM, reason = "Caller ID withheld (doctors, hospitals and offices often do this)")
        p.drift(10.0, "accessibility", pkg = "com.lastpass.lpandroid", severity = MEDIUM, title = "New accessibility service: LastPass")
        val s = p.only()
        assertEquals(StoryState.FORMING, s.state)
        assertNull(s.pattern)
        assertTrue(p.alerts.isEmpty())
    }

    @Test fun unrelatedSignalsFarApartStaySeparate() {
        val p = Phone()
        p.flaggedCall(0.0, SCAMMER)
        p.drift(3 * 60.0, "accessibility", pkg = ANYDESK)                       // three hours later: not "then within 30 minutes"
        p.scamSms(5 * 60.0, "+12025550177", "You won a prize", "reward")       // another sender, hours later
        assertEquals(3, p.stories.size)
        assertTrue(p.active.isEmpty()); assertTrue(p.alerts.isEmpty())
    }

    @Test fun aChangeBeforeTheCallIsNotARemoteAccessScam() {
        val p = Phone()
        p.drift(0.0, "accessibility", pkg = "com.lastpass.lpandroid", title = "New accessibility service: LastPass")
        p.flaggedCall(10.0, SCAMMER)
        assertEquals(2, p.stories.size)
        assertTrue(p.alerts.isEmpty())
    }

    @Test fun messagesAndLinksAreNotTiedByTimingAlone() {
        val p = Phone()
        p.scamSms(0.0, "+12025550133", "Pay your toll: https://toll-pay.example", "delivery", "url:toll-pay.example")
        p.dangerousLink(15.0, "crypto-airdrop.example", app = "Telegram")      // a different site, in a different app
        p.add(20.0, "EMAIL", HIGH, "Gmail: Invoice scam", "Fake invoice", "billing@norton-renewals.example", listOf("Fake invoice"))
        assertEquals(3, p.stories.size)
        assertTrue(p.alerts.isEmpty())
    }

    @Test fun oneMessageSeenByThreeDetectorsIsNotAnAttackInProgress() {
        val p = Phone()
        p.scamSms(0.0, "+12025550133", "Invoice overdue. Pay here: https://pay-invoice.example", "payment", "url:pay-invoice.example")
        p.dangerousLink(0.1, "pay-invoice.example")
        p.add(0.02, "SECURITY", MEDIUM, "Payment link in message", "Message combines payment language with link", "https://pay-invoice.example", listOf("payment", "suspicious_link"))
        val s = p.only()
        assertEquals(3, s.signals.size)
        assertEquals(StoryState.FORMING, s.state)
        assertNull(s.pattern)
        assertTrue(p.alerts.isEmpty())
    }

    @Test fun infoNoiseStoryEventsAndNormalMessagesCreateNothing() {
        val p = Phone()
        p.normalSms(0.0, "+12025550199")
        p.normalSms(1.0, "Mom", contact = true)
        p.add(2.0, "CALL", Phone.INFO, "Incoming call screened", "Unknown number, no local red flags", "+12025550199")
        p.add(3.0, "SYSTEM", HIGH, "VPN interface build failed", "No usable Address in the config")
        p.add(4.0, "SECURITY", CRITICAL, "Attack in progress: A scam call was followed by a change to your phone", "timeline", SCAMMER, listOf("story", "story:inc-1"))
        p.add(5.0, "SMS", LOW, "SMS could not be screened", "timeout", "+12025550199")
        assertTrue(p.stories.isEmpty())
        assertTrue(p.alerts.isEmpty())
        assertNull(p.add(6.0, "PARENTAL", LOW, "Content blocked", "example.com (adult)").story)
    }

    @Test fun aSavedContactsNormalMessageNeverJoinsAStoryAboutTheirNumber() {
        val p = Phone()
        p.flaggedCall(0.0, SCAMMER)
        p.normalSms(5.0, SCAMMER, contact = true)
        p.normalSms(6.0, SCAMMER)
        assertEquals(1, p.only().signals.size)
        assertEquals(StoryState.FORMING, p.only().state)
    }

    @Test fun vigilsOwnVpnAfterATowerAlertIsNotAnAttack() {
        val p = Phone()
        p.fakeTower(0.0)
        p.add(3.0, "SECURITY", MEDIUM, "VPN turned on", "", "app.vigil.security", listOf("drift", "drift:vpn", "drift:added", "package:app.vigil.security"))
        assertEquals(1, p.only().signals.size)
        assertTrue(p.alerts.isEmpty())
    }

    // ── R2 N4: the same text flagged by two detectors is one occurrence ──────────────────────────────────────────

    @Test fun oneTextFlaggedByMessageScreeningAndByTrustedPayeesIsOneOccurrence_notAnAttackInProgress() {
        val p = Phone()
        // The reviewer's case: a single message. Trusted payees opens a High-risk case and message screening flags the
        // same text 40 milliseconds later. Both are strong findings, and together they complete the impersonation chain.
        p.payee(0.0, "impersonation", SCAMMER)
        p.scamSms(0.0007, SCAMMER, "Hi mom this is my new number send 300", "payment")
        val s = p.only()
        assertEquals("both findings are in one story", 2, s.signals.size)
        assertEquals(StoryPatterns.IMPERSONATION.id, s.pattern)
        assertTrue(StoryRules.singleObservation(s.signals))
        assertEquals("one text is one occurrence, however many checks read it", StoryState.FORMING, s.state)
        assertTrue(p.alerts.isEmpty())
        assertTrue(p.active.isEmpty())
        // The same holds ten seconds apart (the AI check answering later, or the chat app's notification of the same text).
        p.checkSms(0.17, SCAMMER, "Hi mom this is my new number send 300", "payment")
        assertEquals(StoryState.FORMING, p.only().state)
        assertTrue(p.alerts.isEmpty())

        // A second, separate occurrence makes it an attack in progress: the same sender writes again five minutes later.
        p.scamSms(5.0, SCAMMER, "Mom please hurry, send it to this account today", "payment", "urgency")
        assertEquals(StoryState.ACTIVE, p.only().state)
        assertEquals(1, p.alerts.size)
        assertFalse(StoryRules.singleObservation(p.only().signals))
    }

    @Test fun oneTextSeenTwiceThenAChangeOnThePhoneIsTwoOccurrences() {
        val p = Phone()
        p.scamSms(0.0, SCAMMER, "This is your bank. Install AnyDesk so we can secure your account", "remote")
        p.payee(0.1, "impersonation", SCAMMER)
        assertTrue(p.alerts.isEmpty())
        // Something different then happens on the phone: that is a second occurrence.
        p.drift(6.0, "apps", pkg = ANYDESK, severity = MEDIUM)
        assertEquals(StoryState.ACTIVE, p.only().state)
        assertEquals(1, p.alerts.size)
    }

    // ── R2 M3: doing what Vigil advises is never a step in an attack ─────────────────────────────────────────────

    @Test fun turningOnTheKillSwitchVigilRecommendsAfterACellGuardAlertIsNotAnAttack() {
        val p = Phone()
        // Cell Guard raises a fake-tower alert. The person opens Vigil's VPN screen and follows its tip: Always-on VPN with
        // "Block connections without VPN". Change Watch could not tell whose VPN the switch belongs to and logged it.
        p.fakeTower(0.0)
        val r = p.add(10.0, "SECURITY", MEDIUM, "\"Block connections without VPN\" was turned on", "An always-on VPN is now set to block all traffic that does not go through it.",
            "vpn", listOf("drift", "drift:vpn", "drift:changed"))
        assertNull("the kill switch on its own is not a sign of anything", r.story)
        assertEquals(1, p.only().signals.size)
        assertEquals(StoryState.FORMING, p.only().state)
        assertNull(p.only().pattern)
        assertTrue(p.alerts.isEmpty())
        // The same at LOW, and when it is switched off again.
        assertNull(p.add(11.0, "SECURITY", LOW, "\"Block connections without VPN\" was turned off", "", "vpn", listOf("drift", "drift:vpn", "drift:changed")).story)
        assertTrue(p.alerts.isEmpty())
    }

    @Test fun aVpnChangeThatNamesAnotherAppStillCompletesTheInterceptionChain() {
        // The rule above is narrow: an always-on VPN handed to some other app after a fake tower is still what it was.
        val p = Phone()
        p.fakeTower(0.0)
        p.drift(10.0, "vpn", "changed", pkg = "com.unknown.vpn", severity = MEDIUM, title = "Always-on VPN changed to Fast VPN")
        assertEquals(StoryPatterns.INTERCEPTION.id, p.only().pattern)
        assertEquals(1, p.alerts.size)
        // And so is the switch itself when the person locked the list or said it was not them (HIGH).
        val q = Phone()
        q.fakeTower(0.0)
        q.add(10.0, "SECURITY", HIGH, "\"Block connections without VPN\" was turned on (you said this was not you)", "", "vpn", listOf("drift", "drift:vpn", "drift:changed"))
        assertEquals(2, q.only().signals.size)
    }

    @Test fun switchingASettingBackNeverJoinsTheAttackItRepairs() {
        val p = Phone()
        p.flaggedCall(0.0, SCAMMER)
        p.drift(5.0, "accessibility", pkg = "com.evil.helper", title = "New accessibility service turned on: Evil")
        p.drift(6.0, "default_sms", "changed", pkg = "com.evil.sms", title = "Default texting app changed to Evil SMS")
        val before = p.only()
        assertEquals(StoryState.ACTIVE, before.state)
        val alerts = p.alerts.size
        // The person follows the advice. Change Watch records the way back as a note; should that note ever reach the
        // log (the person tapped "This was not me" on it), it carries the "reverted" tag and is not a sign.
        assertNull(p.drift(12.0, "accessibility", "removed", pkg = "com.evil.helper", severity = LOW, title = "Accessibility service turned off: Evil").story)
        assertNull(p.add(13.0, "SECURITY", HIGH, "Default texting app is back to Textra", "", "com.textra",
            listOf("drift", "drift:default_sms", "drift:changed", "drift:reverted", "package:com.textra")).story)
        val after = p.only()
        assertEquals("the repair is not listed as another sign", before.signals.size, after.signals.size)
        assertEquals("and it does not restart the story's clock", before.lastTs, after.lastTs)
        assertEquals(before.score, after.score)
        assertEquals(alerts, p.alerts.size)
    }

    // ── R2 m2: an all-clear given on another screen reaches the story ────────────────────────────────────────────

    @Test fun clearingOneSignTakesItOutAndTheStoryIsJudgedAgain() {
        val p = Phone()
        p.flaggedCall(0.0, SCAMMER)
        val change = p.drift(5.0, "accessibility", pkg = "com.lastpass.lpandroid", title = "New accessibility service: LastPass")
        assertEquals(StoryState.ACTIVE, p.only().state)
        assertEquals(1, p.alerts.size)
        val eventId = p.log.last().id
        assertEquals(change.story!!.id, p.engine.storyOfEvent(eventId)!!.id)

        // In Change Watch the person says "This was me" about the accessibility service.
        val s = p.engine.retract(eventId, p.at(7.0))!!
        assertEquals("what is left is one call: not an attack in progress", StoryState.FORMING, s.state)
        assertEquals(1, s.signals.size)
        assertEquals(0, s.band)
        assertNull(s.pattern)
        assertTrue(p.active.isEmpty())
        assertEquals("clearing a sign never alerts", 1, p.alerts.size)
        assertTrue(s.notes.last().text.startsWith("a sign was removed"))

        // The cleared event is never read back in, live or from history.
        assertFalse(p.feed(p.log.last()).changed)
        assertEquals(0, p.engine.replay(listOf(p.signals(p.log.last()))))
        assertEquals(1, p.only().signals.size)

        // A later, different change after the call is a new reason, and alerts again.
        p.drift(9.0, "apps", pkg = ANYDESK, severity = MEDIUM)
        assertEquals(StoryState.ACTIVE, p.only().state)
        assertEquals(2, p.alerts.size)
    }

    @Test fun aStoryThatStillAddsUpWithoutTheClearedSignStaysAnAttackInProgress_withoutASecondAlert() {
        val p = Phone()
        p.flaggedCall(0.0, SCAMMER)
        p.drift(5.0, "apps", pkg = ANYDESK, severity = MEDIUM)
        p.drift(6.0, "accessibility", pkg = ANYDESK)
        p.checkSms(7.0, SCAMMER, "read me the code we sent", "credential")
        assertEquals(StoryState.ACTIVE, p.only().state)
        val alerts = p.alerts.size
        val sms = p.log.last().id
        val s = p.engine.retract(sms, p.at(8.0))!!
        assertEquals(StoryState.ACTIVE, s.state)
        assertEquals(3, s.signals.size)
        assertTrue(s.band >= 1)
        assertEquals(alerts, p.alerts.size)
        assertEquals("no second 'attack in progress' note for the same story", 1, s.notes.count { it.text.startsWith("attack in progress") })
    }

    @Test fun aStoryLeftWithNothingIsClosed() {
        val p = Phone()
        p.payee(0.0, "impersonation", SCAMMER)
        p.scamSms(0.001, SCAMMER, "Hi mom this is my new number send 300", "payment")
        val (payee, sms) = p.log[0].id to p.log[1].id
        // "They confirmed it" in Trusted payees, then "Not a scam" on the message.
        val first = p.engine.retract(payee, p.at(3.0))!!
        assertEquals(StoryState.FORMING, first.state); assertEquals(1, first.signals.size)
        val second = p.engine.retract(sms, p.at(4.0))!!
        assertEquals(StoryState.CLOSED, second.state)
        assertEquals(CloseReason.CLEARED, second.closeReason)
        assertTrue(second.signals.isEmpty())
        assertEquals(0, second.score)
        assertEquals(listOf(payee, sms), second.clearedEventIds)
        assertTrue(p.alerts.isEmpty())
        // Nothing comes back, and the sender's next message starts a story of its own.
        assertFalse(p.feed(p.log[0]).changed)
        p.scamSms(30.0, SCAMMER, "Still there? Send it now", "payment")
        assertEquals(2, p.stories.size)
        assertEquals(1, p.stories.count { it.open })
    }

    @Test fun clearingAnEventThatIsInNoStoryDoesNothing() {
        val p = Phone()
        p.flaggedCall(0.0, SCAMMER)
        assertNull(p.engine.retract(987_654L, p.at(1.0)))
        assertEquals(1, p.only().signals.size)
        // A record opened by hand is the person's own list of events and is left alone.
        val manual = p.engine.createManual("My notes", listOf(1L, 2L), emptyList(), HIGH, "kept by hand", p.at(2.0))
        assertNull(p.engine.retract(2L, p.at(3.0)))
        assertEquals(listOf(1L, 2L), p.engine.get(manual.id)!!.extraEventIds)
    }

    @Test fun clearedSignsSurviveARestart() {
        val p = Phone()
        p.flaggedCall(0.0, SCAMMER)
        p.drift(5.0, "accessibility", pkg = "com.lastpass.lpandroid")
        val cleared = p.log.last().id
        p.engine.retract(cleared, p.at(6.0))
        val json = Json { ignoreUnknownKeys = true }
        val restarted = StoryEngine(json.decodeFromString<StoryBook>(json.encodeToString(p.engine.snapshot())))
        assertEquals(p.engine.snapshot(), restarted.snapshot())
        assertFalse("the cleared event is still known after a restart", restarted.ingest(p.signals(p.log.last())).changed)
        assertEquals(1, restarted.all().single().signals.size)
        // A store written before this field existed opens with nothing cleared.
        val older = json.encodeToString(p.engine.snapshot()).replace(Regex(""","clearedEventIds":\[[^\]]*]"""), "")
        assertFalse(older.contains("clearedEventIds"))
        assertTrue(json.decodeFromString<StoryBook>(older).stories.all { it.clearedEventIds.isEmpty() })
    }

    // ── Time: windows, stale events, decay, expiry ─────────────────────────────────────────────────────────────

    @Test fun theLinkWindowSlidesWithTheLastSignAndThenCloses() {
        val p = Phone()
        p.scamSms(0.0, SCAMMER, "one", "urgency")
        p.scamSms(25.0, SCAMMER, "two", "urgency")
        p.scamSms(50.0, SCAMMER, "three", "urgency")
        assertEquals("Each within 30 minutes of the last", 1, p.stories.size)
        p.scamSms(81.0, SCAMMER, "four", "urgency")
        assertEquals("31 minutes after the last sign is a new story", 2, p.stories.size)
    }

    @Test fun staleEventsNeverJoin() {
        val p = Phone()
        p.flaggedCall(100.0, SCAMMER)
        p.scamSms(102.0, SCAMMER, "IRS final notice", "authority")
        assertEquals(1, p.stories.size)
        p.scamSms(2.0, SCAMMER, "an old text read late", "authority")           // 98 minutes before the story began
        assertEquals(2, p.stories.size)
        assertEquals(2, p.stories.first { it.firstTs == p.at(100.0) }.signals.size)
    }

    @Test fun anEventSlightlyOutOfOrderStillJoins() {
        val p = Phone()
        p.dangerousLink(0.3, "usps-redelivery.example")                          // the on-screen link scan logged first
        p.scamSms(0.0, "+12025550133", "Pay the fee: https://usps-redelivery.example/pay", "delivery", "url:usps-redelivery.example")
        assertEquals(1, p.stories.size)
        assertEquals(p.at(0.0), p.only().firstTs)
    }

    @Test fun olderSignsCountForLess_butNeverLessThanHalf() {
        val call = Signal(1, 0, SignalType.FLAGGED_CALL, Strength.PROOF)
        assertEquals(28.0, StoryRules.value(call, 0), 0.001)
        assertEquals(14.0, StoryRules.value(call, StoryRules.DECAY_HALF_LIFE), 0.001)
        assertEquals("The floor", 14.0, StoryRules.value(call, 10 * StoryRules.DAY), 0.001)
        assertEquals("A hint is worth half", 14.0, StoryRules.value(call.copy(strength = Strength.HINT), 0), 0.001)
        val admin = Signal(1, 0, SignalType.NEW_DEVICE_ADMIN, Strength.PROOF, listOf("pkg:a.b.c"))
        val spy = Signal(2, 0, SignalType.SUSPICIOUS_APP, Strength.HINT, listOf("pkg:a.b.c"))
        val fresh = StoryRules.score(listOf(admin, spy), true)
        val aged = StoryRules.score(listOf(admin, spy.copy(ts = 3 * StoryRules.DAY)), true)
        assertEquals(35 + 15 + 8 + 20, fresh)
        assertEquals(18 + 15 + 8 + 20, aged)   // 17.5 rounds with the rest to 61
    }

    @Test fun aQuietStoryIsClosedWhenNoFollowUpCanStillCome() {
        val p = Phone()
        p.flaggedCall(0.0, SCAMMER)
        assertFalse(p.engine.sweep(p.at(29.0)))
        assertTrue(p.only().open)
        assertTrue(p.engine.sweep(p.at(31.0)))
        assertEquals(CloseReason.EXPIRED, p.only().closeReason)
        // A device change 40 minutes after the call starts its own story: the first one is closed.
        p.drift(40.0, "accessibility", pkg = ANYDESK)
        assertEquals(2, p.stories.size)
        assertTrue(p.alerts.isEmpty())
    }

    @Test fun anAttackInProgressStaysOpenForADayAfterItsLastSign() {
        val p = Phone()
        p.flaggedCall(0.0, SCAMMER); p.drift(5.0, "accessibility", pkg = ANYDESK)
        assertFalse(p.engine.sweep(p.at(23 * 60.0)))
        assertEquals(StoryState.ACTIVE, p.only().state)
        assertTrue(p.engine.sweep(p.at(24 * 60.0 + 6)))
        assertEquals(StoryState.CLOSED, p.only().state)
        assertEquals(CloseReason.EXPIRED, p.only().closeReason)
    }

    @Test fun aBreachIsWatchedForTwoWeeks_andAStalkerwareSignForAWeek() {
        val p = Phone()
        p.breach(0.0, "Adobe")
        assertFalse(p.engine.sweep(p.at(13 * 24 * 60.0)))
        assertTrue(p.engine.sweep(p.at(14 * 24 * 60.0 + 1)))
        val q = Phone()
        q.drift(0.0, "device_admin", pkg = "com.system.service.update")
        assertFalse(q.engine.sweep(q.at(6 * 24 * 60.0)))
        assertTrue(q.engine.sweep(q.at(7 * 24 * 60.0 + 1)))
    }

    // ── Alerts: once per level, never from history, never when not allowed ─────────────────────────────────────

    @Test fun eachAlertLevelIsRaisedOnce() {
        val p = Phone()
        p.flaggedCall(0.0, SCAMMER, severity = MEDIUM, reason = "Reported by other ShieldLark users as possibly spam")
        p.drift(5.0, "install_sources", pkg = "com.android.chrome", severity = HIGH, title = "Chrome may now install apps")
        assertEquals(listOf(1), p.alerts.map { it.band })
        p.flaggedCall(6.0, SCAMMER, severity = MEDIUM, reason = "3 calls in the last hour")   // more of the same: no new alert
        assertEquals(1, p.alerts.size)
        assertTrue(p.only().score < StoryRules.CRITICAL_MIN)
        p.drift(8.0, "apps", pkg = ANYDESK, severity = MEDIUM)
        assertEquals("Rising to critical alerts once more", listOf(1, 2), p.alerts.map { it.band })
        p.drift(9.0, "accessibility", pkg = ANYDESK)
        p.add(10.0, "OVERLAY", CRITICAL, "Overlay detected over Chase", "AnyDesk drew a window over 90% of Chase", ANYDESK, listOf(ANYDESK))
        assertEquals(2, p.alerts.size)
        assertEquals(1, p.stories.size)
        assertEquals(100, p.only().score)
    }

    @Test fun historyBuildsStateButNeverAlerts_andALaterLiveEventCan() {
        // First run after an upgrade: the log already holds a flagged call from 10 minutes ago and an older finished attack.
        val old = Phone()
        val past = listOf(
            old.flaggedCall(-600.0, "+12025550188"), old.drift(-595.0, "accessibility", pkg = "com.teamviewer.quicksupport.market"),
            old.flaggedCall(-10.0, SCAMMER),
        )
        assertEquals(1, old.alerts.size)                                           // what a phone that was watching live would have done
        val fresh = Phone()
        assertEquals(3, fresh.engine.replay(old.log.map { fresh.signals(it) }))
        assertEquals(2, fresh.stories.size)
        assertEquals("The finished attack is in the list", 1, fresh.active.size)
        assertEquals("Its level is marked as already raised", 2, fresh.active.single().band)
        assertTrue("…but reading history raised nothing", fresh.alerts.isEmpty())
        assertEquals(past.size, fresh.stories.sumOf { it.signals.size })

        // Now a live event completes the chain the old call started: that alerts.
        val live = Phone.Logged(99, old.at(4.0), "SECURITY", HIGH, "New accessibility service: AnyDesk", "", ANYDESK, listOf("drift", "drift:accessibility", "drift:added", "package:$ANYDESK"))
        val r = fresh.feed(live)
        assertNotNull(r.alert)
        assertEquals(2, fresh.active.size)
        // And one more sign on the old finished attack does not re-raise the level history already marked.
        fresh.feed(Phone.Logged(100, old.at(-590.0), "SECURITY", MEDIUM, "Payment instruction from unknown sender", "", "+12025550188", listOf("payment", "payment_instruction")))
        assertEquals(1, fresh.alerts.size)
    }

    @Test fun replayAfterARestartChangesNothingAndAlertsNothing() {
        val p = Phone()
        p.flaggedCall(0.0, SCAMMER); p.drift(6.0, "apps", pkg = ANYDESK, severity = MEDIUM)
        p.scamSms(30.0, "+12025550177", "You won", "reward")
        p.normalSms(31.0, "+12025550111")
        assertEquals(1, p.alerts.size)
        val json = Json { ignoreUnknownKeys = true; encodeDefaults = true }
        val saved = json.encodeToString(p.engine.snapshot())

        // The process restarts: state is read back and the whole log is offered again.
        val restarted = Phone(StoryEngine(json.decodeFromString<StoryBook>(saved)))
        assertEquals(0, restarted.engine.replay(p.log.map { restarted.signals(it) }))
        assertEquals(saved, json.encodeToString(restarted.engine.snapshot()))
        // Even fed one by one as if live, a known event changes nothing and cannot alert twice.
        p.log.forEach { e -> val r = restarted.feed(e); assertFalse(r.changed); assertNull(r.alert) }
        assertTrue(restarted.alerts.isEmpty())
        assertEquals(saved, json.encodeToString(restarted.engine.snapshot()))
    }

    @Test fun anEventMissedBeforeARestartIsPickedUpQuietly() {
        val p = Phone()
        p.flaggedCall(0.0, SCAMMER)
        val saved = p.engine.snapshot()
        val missed = Phone.Logged(50, p.at(5.0), "SECURITY", HIGH, "New accessibility service", "", ANYDESK, listOf("drift", "drift:accessibility", "drift:added", "package:$ANYDESK"))
        val restarted = Phone(StoryEngine(saved))
        assertEquals(1, restarted.engine.replay((p.log + missed).map { restarted.signals(it) }))
        assertEquals(StoryState.ACTIVE, restarted.only().state)
        assertTrue(restarted.alerts.isEmpty())
    }

    @Test fun whenThePlanDoesNotIncludeStoriesTheyAreBuiltQuietly() {
        val p = Phone()
        p.quiet = true
        p.flaggedCall(0.0, SCAMMER)
        val r = p.drift(6.0, "apps", pkg = ANYDESK, severity = MEDIUM)
        assertEquals(StoryState.ACTIVE, r.story!!.state)
        assertNull(r.alert)
        assertTrue(r.story!!.wasActive)
        // Turning the plan on later does not announce what already happened.
        p.quiet = false
        p.checkSms(7.0, SCAMMER, "read me the code", "credential")
        assertTrue(p.alerts.isEmpty())
    }

    // ── "This was me" and "Resolved" ───────────────────────────────────────────────────────────────────────────

    @Test fun thisWasMe_closesAndMutesTheSameChainAboutTheSameAppFor30Days() {
        val p = Phone()
        p.flaggedCall(0.0, SCAMMER); p.drift(5.0, "accessibility", pkg = "com.lastpass.lpandroid", title = "New accessibility service: LastPass")
        val first = p.only()
        assertEquals(StoryState.ACTIVE, first.state)
        val closed = p.engine.close(first.id, CloseReason.THIS_WAS_ME, p.at(8.0))!!
        assertEquals(StoryState.CLOSED, closed.state); assertEquals(CloseReason.THIS_WAS_ME, closed.closeReason)
        assertEquals(1, p.engine.suppressions(p.at(9.0)).size)

        // Ten days later: another spam call, and LastPass is switched on again. Muted.
        val day10 = 10 * 24 * 60.0
        p.flaggedCall(day10, "+12025550166"); p.drift(day10 + 4, "accessibility", pkg = "com.lastpass.lpandroid")
        val again = p.stories.first { it.id != first.id }
        assertEquals(StoryState.FORMING, again.state)
        assertTrue(again.muted)
        assertEquals(1, p.alerts.size)

        // The same day, a different app after a call is NOT muted.
        p.flaggedCall(day10 + 120, "+12025550155"); p.drift(day10 + 125, "apps", pkg = ANYDESK, severity = MEDIUM)
        assertEquals(2, p.alerts.size)

        // After 30 days the mute has run out.
        val day31 = 31 * 24 * 60.0
        p.engine.sweep(p.at(day31))
        assertTrue(p.engine.suppressions(p.at(day31)).isEmpty())
        p.flaggedCall(day31, "+12025550166"); p.drift(day31 + 4, "accessibility", pkg = "com.lastpass.lpandroid")
        assertEquals(3, p.alerts.size)
    }

    @Test fun thisWasMe_onAStoryStillFormingAlsoCoversTheChainItHadStarted() {
        val p = Phone()
        p.flaggedCall(0.0, SCAMMER, severity = MEDIUM, reason = "Caller ID withheld (doctors, hospitals and offices often do this)")
        p.drift(5.0, "accessibility", pkg = "com.lastpass.lpandroid", severity = MEDIUM, title = "New accessibility service: LastPass")
        val watched = p.only()
        assertEquals(StoryState.FORMING, watched.state)
        assertEquals(StoryPatterns.REMOTE_ACCESS.id, watched.forming)
        p.engine.close(watched.id, CloseReason.THIS_WAS_ME, p.at(6.0))
        // The next day the same app's service is switched on again after a call, this time rated high by the baseline engine.
        val day = 24 * 60.0
        p.flaggedCall(day, "+12025550166"); p.drift(day + 3, "accessibility", pkg = "com.lastpass.lpandroid", severity = HIGH)
        val again = p.stories.first { it.id != watched.id }
        assertEquals(StoryPatterns.REMOTE_ACCESS.id, again.pattern)
        assertTrue(again.muted)
        assertEquals(StoryState.FORMING, again.state)
        assertTrue(p.alerts.isEmpty())
    }

    @Test fun thisWasMe_doesNotMuteADifferentChainAboutTheSameNumber() {
        val p = Phone()
        p.flaggedCall(0.0, SCAMMER); p.drift(5.0, "accessibility", pkg = "com.lastpass.lpandroid")
        p.engine.close(p.only().id, CloseReason.THIS_WAS_ME, p.at(6.0))
        p.scamSms(60.0, SCAMMER, "IRS: pay now with gift cards", "authority", "payment"); p.flaggedCall(70.0, SCAMMER)
        assertEquals("The same number calling and texting is a different story", 2, p.alerts.size)
    }

    @Test fun resolved_closesWithoutMuting_andNewSignsStartANewStory() {
        val p = Phone()
        p.flaggedCall(0.0, SCAMMER); p.drift(5.0, "accessibility", pkg = ANYDESK)
        val first = p.only()
        p.engine.close(first.id, CloseReason.RESOLVED, p.at(6.0))
        assertEquals(CloseReason.RESOLVED, p.engine.get(first.id)!!.closeReason)
        assertTrue(p.engine.suppressions(p.at(7.0)).isEmpty())
        p.flaggedCall(20.0, SCAMMER); p.drift(24.0, "accessibility", pkg = ANYDESK)
        assertEquals(2, p.stories.size)
        assertEquals(2, p.alerts.size)
        assertEquals(2, p.engine.get(first.id)!!.signals.size)
    }

    @Test fun aReopenedStoryDoesNotAlertAgain() {
        val p = Phone()
        p.flaggedCall(0.0, SCAMMER); p.drift(5.0, "accessibility", pkg = ANYDESK)
        val id = p.only().id
        p.engine.close(id, CloseReason.THIS_WAS_ME, p.at(6.0))
        val reopened = p.engine.reopen(id, p.at(7.0))!!
        assertEquals(StoryState.ACTIVE, reopened.state)
        assertTrue("Reopening takes back the mute", p.engine.suppressions(p.at(8.0)).isEmpty())
        p.checkSms(9.0, SCAMMER, "send me the code", "credential")
        assertEquals(1, p.alerts.size)
        assertFalse("It stays open for a day after being reopened", p.engine.sweep(p.at(20 * 60.0)))
    }

    // ── The hard rules, on thousands of random sequences ───────────────────────────────────────────────────────

    @Test fun whateverArrives_anAlertAlwaysRestsOnTwoDifferentKindsOfEvidenceWithProof() {
        val random = java.util.Random(20261222)
        val types = SignalType.entries
        val pools = listOf("phone:2025550101", "phone:2025550102", "host:evil.example", "host:other.example", "pkg:com.a.b", "pkg:com.c.d", "sender:mom")
        val gaps = longArrayOf(1_000, 20_000, 90_000, 5 * 60_000, 25 * 60_000, 45 * 60_000, 3 * 3_600_000, 30 * 3_600_000)
        var alerts = 0
        repeat(400) { run ->
            val engine = StoryEngine()
            val raised = HashSet<String>()
            var ts = 1_800_000_000_000L
            repeat(60) { i ->
                ts += gaps[random.nextInt(gaps.size)]
                val type = types[random.nextInt(types.size)]
                val keys = (0 until random.nextInt(3)).map { pools[random.nextInt(pools.size)] }.distinct()
                val facets = listOf(Facet.LINK, Facet.CODE_ASK, Facet.PAYMENT_ASK, Facet.REMOTE_ASK).filter { random.nextInt(3) == 0 }
                // Every fourth run sends bursts of the very same signal, the case that must never add up.
                val copies = if (run % 4 == 0 && random.nextInt(5) == 0) 6 else 1
                repeat(copies) { c ->
                    val id = (run * 10_000L) + i * 10 + c
                    val s = Signal(id, ts + c, type, if (random.nextBoolean()) Strength.PROOF else Strength.HINT, keys, "line", "", facets, "SMS", 3)
                    val alert = engine.ingest(listOf(s)).alert ?: return@repeat
                    alerts++
                    val story = alert.story
                    val main = story.signals.filter { !it.type.marker }
                    assertEquals(StoryState.ACTIVE, story.state)
                    assertTrue("one event never alerts", main.map { it.eventId }.distinct().size >= 2)
                    assertTrue("copies of one kind never alert", main.map { it.type }.distinct().size >= 2)
                    assertTrue("hints alone never alert", main.any { it.proof })
                    assertTrue("score ${story.score}", story.score >= StoryRules.ACTIVE_MIN)
                    assertTrue(alert.band == 1 || alert.band == 2)
                    assertEquals(alert.band == 2, story.score >= StoryRules.CRITICAL_MIN)
                    assertTrue("a level is raised once per story", raised.add(story.id + "/" + alert.band))
                    assertFalse("one message read by several detectors never alerts", StoryRules.singleObservation(story.signals))
                    assertFalse(story.muted)
                }
            }
            assertTrue(engine.all().size <= StoryRules.MAX_STORIES)
            assertTrue(engine.all().all { it.score in 0..100 && it.signals.size <= StoryRules.MAX_SIGNALS })
        }
        assertTrue("the random runs did reach alerts ($alerts)", alerts > 100)
    }

    // ── Limits ─────────────────────────────────────────────────────────────────────────────────────────────────

    @Test fun onlyTheNewest300AreKept_andAnAttackInProgressOutlivesOldNoise() {
        val p = Phone()
        p.flaggedCall(0.0, SCAMMER); p.drift(5.0, "accessibility", pkg = ANYDESK)
        val attack = p.only().id
        repeat(400) { i -> p.scamSms(60.0 + i * 40, "+1202556%04d".format(i), "noise $i", "urgency") }
        assertEquals(StoryRules.MAX_STORIES, p.stories.size)
        assertNotNull("The active story is older than every kept one, and still there", p.engine.get(attack))
        assertNull("The oldest noise is gone", p.engine.storyOfEvent(3))
        assertNotNull(p.engine.storyOfEvent(402))
    }

    @Test fun aLongStoryKeepsOneOfEachKindWithinItsSignalLimit() {
        val p = Phone()
        p.flaggedCall(0.0, SCAMMER)
        repeat(100) { i -> p.scamSms(1.0 + i * 0.5, SCAMMER, "again $i", "urgency") }
        val s = p.only()
        assertEquals(StoryRules.MAX_SIGNALS, s.signals.size)
        assertTrue(s.signals.any { it.type == SignalType.FLAGGED_CALL })
        assertTrue(s.notes.size <= StoryRules.MAX_NOTES && s.why.size <= StoryRules.MAX_WHY)
    }

    @Test fun storyIdsAreStableForTheSameEvents() {
        val a = Phone(); val b = Phone()
        listOf(a, b).forEach { it.flaggedCall(0.0, SCAMMER); it.drift(5.0, "accessibility", pkg = ANYDESK) }
        assertEquals(a.only().id, b.only().id)
        assertEquals("inc-1", a.only().id)
        assertNotEquals(a.only().id, a.scamSms(500.0, "+12025550177", "x", "urgency").story!!.id)
    }

    @Test fun aManualRecordIsListedButNeverScoredOrJoined() {
        val p = Phone()
        val m = p.engine.createManual("Looked into by hand", listOf(41L, 42L), listOf("phone:2025550101"), HIGH, "Two events reviewed together", p.at(0.0))
        assertTrue(m.manual); assertEquals(listOf(41L, 42L), m.eventIds); assertEquals(HIGH, m.severity)
        p.flaggedCall(1.0, SCAMMER)
        assertEquals(2, p.stories.size)
        assertEquals(m.id, p.engine.storyOfEvent(41)!!.id)
    }
}
