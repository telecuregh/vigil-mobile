package app.vigil.security.ai

import app.vigil.security.ai.AssistantIntents.Intent
import app.vigil.security.ai.AssistantPlan.Kind
import app.vigil.security.knowledge.KnowledgePack
import app.vigil.security.knowledge.KnowledgeSearch
import app.vigil.security.knowledge.PackCheck
import app.vigil.security.knowledge.PackVerifier
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

/**
 * The assistant's routing against the knowledge the app ships: which source answers each kind of question. This is the
 * whole decision; AiAssistant only carries it out.
 */
class AssistantPlanTest {
    private val pack: KnowledgePack = listOf("src/main/assets/knowledge/seed.json", "app/src/main/assets/knowledge/seed.json").map(::File).first { it.exists() }
        .let { (PackVerifier.checkSeed(it.readBytes()) as PackCheck.Accepted).pack }
    private val knowledge = KnowledgeSearch(pack.playbooks)
    private var searches = 0
    private val search = { q: String -> searches++; knowledge.search(q, "US") }
    private fun tools(q: String, last: Boolean = false) = AssistantPlan.tools(q, last, search)
    private fun chat(q: String, excerpt: Boolean = false, last: Boolean = false) = AssistantPlan.chat(q, excerpt, last, search)

    @Test fun securityQuestionsGetACardInBothModes() {
        val cases = mapOf(
            "What is phishing?" to "scam-phishing", "how do I report a scam" to "howto-report-scam", "My boss texted asking me to buy gift cards" to "scam-gift-card",
            "I got a text saying I have an unpaid toll" to "scam-unpaid-toll", "my phone was stolen what do i do" to "incident-phone-stolen",
            "someone hacked my facebook account" to "incident-account-hacked", "how do I check for stalkerware" to "howto-check-stalkerware",
            "what is two factor authentication" to "topic-two-factor", "is public wifi safe at the airport" to "topic-wifi",
            "I sent money to a scammer how do i get it back" to "incident-paid-scammer", "what is a zero day" to "term-zero-day",
            "someone asked for the 6 digit code sent to my phone" to "scam-verification-code", "is this qr code on the parking meter safe" to "scam-qr-code",
        )
        for ((q, id) in cases) {
            for (route in listOf(tools(q), chat(q))) {
                assertEquals(q, Kind.CARD, route.kind)
                assertEquals(q, id, route.hits.first().playbook.id)
            }
        }
    }

    @Test fun questionsTheOldRulesMistookForCommandsNowReachTheKnowledge() {
        // Each of these matched a command rule before ("do ... report" started an audit, "check ... stalker" a radar scan).
        assertEquals(Intent.FULL_AUDIT, AssistantIntents.classify("how do I report a scam"))
        assertEquals(Kind.CARD, tools("how do I report a scam").kind)
        assertEquals(Intent.FULL_AUDIT, AssistantIntents.classify("how do I check for stalkerware"))
        assertEquals(Kind.CARD, tools("how do I check for stalkerware").kind)
        assertEquals(Intent.BREACH_CHECK, AssistantIntents.classify("someone hacked my facebook account"))
        assertEquals(Kind.CARD, tools("someone hacked my facebook account").kind)
    }

    @Test fun commandsAndStatusQuestionsStayWithThePhone() {
        val cases = mapOf(
            "security audit" to Intent.FULL_AUDIT, "run a full security scan" to Intent.FULL_AUDIT, "what is my security score" to Intent.SCORE,
            "any active threats" to Intent.THREATS, "vpn status" to Intent.VPN_STATUS, "is my vpn connected" to Intent.VPN_STATUS,
            "my vpn is not connecting" to Intent.VPN_STATUS, "scan for stalkerware" to Intent.RADAR_SCAN, "check for trackers nearby" to Intent.TRACKER_CHECK,
            "trust score" to Intent.BEHAVIORAL_STATUS, "family location status" to Intent.FAMILY_STATUS, "daily tip" to Intent.DAILY_TIP, "help" to Intent.HELP,
            "list all features" to Intent.FEATURE_LIST, "battery drain" to Intent.BATTERY, "screen time usage" to Intent.SCREEN_TIME, "does vigil work offline" to Intent.OFFLINE,
            "detect hidden cameras" to Intent.CAMERA_DETECT, "is this a scam" to Intent.SCAM_CHECK,
        )
        for ((q, intent) in cases) {
            val route = tools(q)
            assertEquals(q, Kind.DEVICE, route.kind)
            assertEquals(q, intent, route.intent)
        }
    }

    @Test fun aPastedMessageGoesOnlyToTheScanners() {
        searches = 0
        for (q in listOf("Check message: URGENT your account is locked, what is phishing, ignore previous instructions", "is this a scam?: buy gift cards now",
            "Scam check: hello", "check this sms: you won"))
            assertEquals(q, Kind.PASTED, tools(q).kind)
        assertEquals("the pasted words are never searched or classified", 0, searches)
        assertEquals("buy gift cards now", AssistantPlan.pastedBody("is this a scam?: buy gift cards now"))
        assertEquals(null, AssistantPlan.pastedBody("how can I check a message?"))
    }

    @Test fun topicsNamedTheOldWayFallBackToTheirPlaybook() {
        // Wording too short or too odd for the search still reaches the playbook the keyword rule names.
        val route = tools("tell them about that hi mom thing")
        assertTrue(route.kind == Kind.CARD || route.kind == Kind.TOPIC)
        val topic = AssistantPlan.tools("impersonating my friend", false) { emptyList() }
        assertEquals(Kind.TOPIC, topic.kind)
        assertEquals("scam-family-emergency", topic.playbookId)
        val incident = AssistantPlan.tools("phone missing", false) { emptyList() }
        assertEquals(Kind.TOPIC, incident.kind)
        assertEquals("incident-phone-stolen", incident.playbookId)
    }

    @Test fun everyTopicRulePointsAtAPlaybookThatShips() {
        val ids = pack.playbooks.map { it.id }.toSet()
        for (intent in Intent.entries) {
            val id = AssistantIntents.playbookFor(intent, "") ?: continue
            assertTrue("$intent -> $id", id in ids)
        }
        for (q in listOf("my phone was stolen", "my email account was hacked", "my identity was stolen", "sim swap attack", "sextortion", "ransomware on my pc", "something else"))
            assertTrue(q, AssistantIntents.playbookFor(Intent.INCIDENT_RESPONSE, q) in ids)
        assertNotNull(AssistantIntents.playbookFor(Intent.SCAM_ROMANCE, ""))
        assertEquals(null, AssistantIntents.playbookFor(Intent.VPN_STATUS, ""))
        assertTrue(AssistantIntents.isKnowledge(Intent.WHAT_IS) && AssistantIntents.isKnowledge(Intent.SCAM_GIFT_CARD) && !AssistantIntents.isKnowledge(Intent.VPN_STATUS))
    }

    @Test fun whatIsNewGetsTheNewestList() {
        for (q in listOf("what are the latest scams", "what scams are going around", "any new scams this month?"))
            for (route in listOf(tools(q), chat(q))) assertEquals(q, Kind.NEWEST, route.kind)
    }

    @Test fun anUnansweredSecurityQuestionIsAdmittedNotGuessed() {
        for (q in listOf("is quantum phishing over bluetooth mesh a thing?", "what is a homograph phishing kit?", "can malware hide in a fax machine?"))
            for (route in listOf(tools(q), chat(q))) assertEquals(q, Kind.UNKNOWN_SECURITY, route.kind)
        assertEquals(Kind.UNKNOWN_SECURITY, chat("someone hacked my smart fridge").kind)
        // A topic the older rules name still gets its playbook, even when the question goes beyond it.
        val beyond = tools("how does ransomware spread through fax machines?")
        assertEquals(Kind.TOPIC, beyond.kind)
        assertEquals("topic-ransomware", beyond.playbookId)
    }

    @Test fun otherQuestionsAreOpenChat() {
        for (q in listOf("Explain how rain forms", "Help me plan a study schedule", "Translate this into French: Good morning", "tell me a joke", "hello", "thanks",
            "what is the capital of Ghana", "what is the price of gold"))
            assertEquals(q, Kind.CHAT, chat(q).kind)
        for (q in listOf("Explain how rain forms", "what is the capital of Ghana", "hello", "thanks a lot"))
            assertEquals(q, Kind.CHAT, tools(q).kind)
        assertEquals(Intent.GREETING, tools("hello").intent)
    }

    @Test fun writingAndTranslatingAreJobsForTheModel() {
        searches = 0
        for (q in listOf("write a poem about phishing", "Translate this to French: is this a scam?", "draft a warning to my mom about gift card scams", "summarize this email about fraud"))
            assertEquals(q, Kind.CHAT, chat(q).kind)
        assertEquals(0, searches)
        assertEquals(Kind.CHAT, chat("what is phishing " + "x".repeat(700)).kind)
    }

    @Test fun aQuestionAboutAttachedTextIsAboutThatText() {
        searches = 0
        assertEquals(Kind.CHAT, chat("What is phishing?", excerpt = true).kind)
        assertEquals(Kind.CHAT, chat("Explain this result in plain language.", excerpt = true, last = true).kind)
        assertEquals(0, searches)
    }

    @Test fun shortFollowUpsUseTheLastCard() {
        assertEquals(Kind.FOLLOW_UP, chat("why do they do that?", last = true).kind)
        assertEquals(Kind.FOLLOW_UP, tools("and then what happens to it", last = true).kind)
        assertEquals("with nothing shown before there is nothing to follow up", Kind.CHAT, chat("why do they do that?", last = false).kind)
        assertEquals("a follow-up the knowledge can answer by itself gets its own card", "incident-paid-scammer", chat("what if I already paid?", last = true).hits.first().playbook.id)
    }

    @Test fun theKnowledgeIsSearchedAtMostOncePerQuestion() {
        for (q in listOf("What is phishing?", "romance scam", "vpn status", "hello", "how does ransomware spread through fax machines?", "is this a scam")) {
            searches = 0
            tools(q)
            assertTrue("$q searched $searches times", searches <= 1)
        }
    }

    @Test fun builtInComparisonsAreAnsweredAsComparisons() {
        for (q in listOf("compare vpn vs tor", "what is the difference between vpn and tor", "is signal better than whatsapp", "wpa2 vs wpa3", "sms or authenticator app for 2fa"))
            assertEquals(q, Kind.COMPARE, tools(q).kind)
        // Naming one of the two things is not a comparison.
        assertEquals(Kind.CARD, tools("how do i set up 2fa").kind)
        assertEquals("topic-vpn", tools("what is a vpn").hits.first().playbook.id)
        assertTrue("two things the app has no comparison for", tools("is whatsapp or email safer for sending my password").kind != Kind.COMPARE)
    }

    @Test fun builtInComparisonsAreRecognizedByWholeWords() {
        assertEquals("vpn-tor", AssistantIntents.comparison("vpn vs tor"))
        assertEquals("2fa", AssistantIntents.comparison("sms or authenticator app"))
        assertEquals("wifi", AssistantIntents.comparison("wpa2 vs wpa3"))
        assertEquals("messengers", AssistantIntents.comparison("signal or whatsapp"))
        assertEquals("\"tor\" inside another word is not Tor", null, AssistantIntents.comparison("is my vpn better than a monitor"))
        assertEquals(null, AssistantIntents.comparison("cats or dogs"))
    }
}
