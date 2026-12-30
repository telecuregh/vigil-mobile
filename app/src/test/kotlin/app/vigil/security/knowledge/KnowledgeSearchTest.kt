package app.vigil.security.knowledge

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class KnowledgeSearchTest {
    private val seed = KnowledgeSearch(PackFixtures.seedPack().playbooks)

    /** A question, the playbooks that are a right answer to it (any one of them first is a pass), and the phone's country. */
    private class Case(val question: String, val accept: String, val country: String = "")

    /**
     * Realistic questions against the pack the app ships: plain questions, things that just happened, wording from
     * outside the US ("mum", "parcel", "cheque", "flat", "nicked"), and typing mistakes.
     */
    private val questions = listOf(
        Case("What is phishing?", "scam-phishing"),
        Case("how do i spot a phishing email", "howto-spot-phishing,scam-phishing"),
        Case("My boss texted asking me to buy gift cards for a client", "scam-gift-card"),
        Case("someone wants me to pay with itunes cards", "scam-gift-card"),
        Case("I got a text saying I have an unpaid toll", "scam-unpaid-toll"),
        Case("got an ezpass text about a toll balance is it real", "scam-unpaid-toll"),
        Case("A stranger texted the wrong number and now wants to teach me crypto trading", "scam-wrong-number,scam-crypto"),
        Case("my online boyfriend keeps asking for money for a plane ticket", "scam-romance"),
        Case("is it a romance scam if he never video calls", "scam-romance"),
        Case("I was offered a job on telegram liking videos for commission", "scam-task-job"),
        Case("they want me to deposit money to unlock more tasks", "scam-task-job"),
        Case("Hi mum this is my new number text", "scam-family-emergency"),
        Case("someone called sounding like my grandson saying he is in jail and needs bail money", "scam-family-emergency"),
        Case("my phone was stolen what do i do", "incident-phone-stolen"),
        Case("i lost my phone on the bus", "incident-phone-stolen"),
        Case("my instagram got hacked", "incident-account-hacked"),
        Case("someone logged into my gmail", "incident-account-hacked"),
        Case("I think someone stole my identity and opened a loan in my name", "incident-identity-stolen"),
        Case("my sim was swapped and i have no service", "incident-sim-swapped"),
        Case("what is sim swapping", "topic-sim-swap,incident-sim-swapped"),
        Case("i sent money to a scammer how do i get it back", "incident-paid-scammer"),
        Case("I got scammed, can I get a refund?", "incident-paid-scammer"),
        Case("A company says they can recover the money I lost to a scam for a fee", "scam-recovery"),
        Case("how do I report a scam", "howto-report-scam"),
        Case("where do I report fraud in the UK", "howto-report-scam", "GB"),
        Case("who do i report a fraudster to in ghana", "howto-report-scam", "GH"),
        Case("is public wifi safe at the airport", "topic-wifi"),
        Case("how do I secure my home router", "howto-secure-wifi,topic-wifi"),
        Case("what is two factor authentication", "topic-two-factor,howto-setup-2fa"),
        Case("how do i set up 2fa", "howto-setup-2fa"),
        Case("how to create a strong password", "howto-strong-password"),
        Case("are password managers safe", "topic-passwords"),
        Case("what is ransomware", "topic-ransomware,incident-ransomware"),
        Case("my files are encrypted and they want bitcoin to unlock them", "incident-ransomware"),
        Case("is someone spying on my phone", "howto-check-stalkerware"),
        Case("my husband is tracking my phone how do i check for spyware", "howto-check-stalkerware"),
        Case("I received a parcel delivery text asking for a customs fee", "scam-package-delivery"),
        Case("Royal Mail text says pay 1.99 to reschedule delivery", "scam-package-delivery"),
        Case("microsoft pop-up says my computer has a virus call this number", "scam-tech-support"),
        Case("someone asked me to install anydesk to fix my account", "scam-tech-support,incident-gave-info"),
        Case("got an email that my norton subscription renewed for \$399", "scam-fake-invoice"),
        Case("the bank's fraud department called and told me to move my money to a safe account", "scam-fake-fraud-alert"),
        Case("someone asked for the 6 digit code sent to my phone", "scam-verification-code"),
        Case("my whatsapp was taken over after I shared a code", "scam-verification-code"),
        Case("they threatened to share my nudes unless I pay", "scam-sextortion"),
        Case("email says they recorded me through my webcam and want bitcoin", "scam-sextortion"),
        Case("a buyer sent me a cheque for more than the price and wants the difference back", "scam-fake-check"),
        Case("someone sent me a fake momo payment screenshot", "topic-receipt-fraud,howto-verify-receipt"),
        Case("how can I verify an mpesa payment message is real", "howto-verify-receipt,topic-receipt-fraud"),
        Case("I won a lottery I never entered and must pay a processing fee", "scam-lottery"),
        Case("a barrister says I am next of kin to a dead client with 4 million dollars", "scam-inheritance,scam-advance-fee"),
        Case("flat for rent but landlord is abroad and wants a deposit first", "scam-rental"),
        Case("they promise to double my money on cash app", "scam-cash-flip"),
        Case("someone wants to use my bank account to receive money and forward it", "scam-money-mule"),
        Case("is this qr code on the parking meter safe", "scam-qr-code"),
        Case("caller says he is from the IRS and I will be arrested", "scam-impersonation"),
        Case("police officer called demanding payment or arrest warrant", "scam-impersonation"),
        Case("guaranteed returns investment group on whatsapp", "scam-investment"),
        Case("what is a deepfake", "topic-deepfake"),
        Case("can scammers clone my daughter's voice", "topic-deepfake,scam-family-emergency"),
        Case("what is the dark web", "topic-dark-web"),
        Case("how do I freeze my credit", "howto-freeze-credit", "US"),
        Case("what is a zero day", "term-zero-day"),
        Case("whats a keylogger", "term-keylogger"),
        Case("explain man in the middle attack", "term-man-in-the-middle"),
        Case("what is juice jacking", "term-juice-jacking"),
        Case("how do i protect my elderly mother from scam calls", "topic-elderly"),
        Case("how to keep my kids safe online", "topic-child-safety"),
        Case("what is phising", "scam-phishing"),
        Case("ransomwear attack what to do", "incident-ransomware,topic-ransomware"),
        Case("how to spot a pishing emial", "howto-spot-phishing,scam-phishing"),
        Case("gift crad scam", "scam-gift-card"),
        Case("sextorsion help", "scam-sextortion"),
        Case("I clicked a link and entered my password", "incident-gave-info"),
        Case("bank agent called to link my ghana card and asked for my otp", "scam-bank-card-linking-gh", "GH"),
        Case("venmo request from a friend looks odd", "scam-payment-app"),
        Case("charity asking for donations after the earthquake", "scam-charity"),
        Case("selling gold dust below market price", "scam-gold"),
        Case("got a job offer but must pay for training equipment", "scam-job"),
        Case("instagram dm offering a blue check verification badge", "scam-social-media"),
        Case("what is a vpn", "topic-vpn"),
        Case("how do i use the vpn", "howto-use-vpn"),
        Case("is bluetooth safe to leave on", "topic-bluetooth"),
        Case("what should i back up", "topic-backups"),
        Case("do i need to update my phone", "topic-updates"),
        Case("what is social engineering", "topic-social-engineering"),
        Case("smart tv security", "topic-iot-security"),
        Case("what is encryption", "topic-encryption"),
        Case("I got scammed", "incident-paid-scammer"),
        Case("i was conned what do i do", "incident-paid-scammer"),
        Case("I've been defrauded", "incident-paid-scammer"),
        Case("landlord wants deposit before viewing the flat", "scam-rental"),
        Case("someone on tinder asked me for money", "scam-romance"),
        Case("tax refund text from hmrc", "scam-impersonation,scam-phishing"),
        Case("my mum got a call from someone claiming to be the police", "scam-impersonation,topic-elderly"),
        Case("someone hacked my facebook account", "incident-account-hacked"),
        Case("how do i know if an email is fake", "howto-spot-phishing,scam-phishing"),
        Case("what is smishing", "term-smishing"),
        Case("is my data on the dark web", "topic-dark-web"),
        Case("airtag following me", "topic-bluetooth"),
        Case("i gave my otp to someone on the phone", "incident-gave-info,scam-verification-code,scam-fake-fraud-alert"),
        Case("i entered my card details on a fake site", "incident-gave-info,scam-phishing"),
        Case("my mobile was nicked", "incident-phone-stolen"),
        Case("i think my acount was hackd", "incident-account-hacked"),
        Case("someone is blackmailing me with photos", "scam-sextortion"),
        Case("fake alert from a buyer for goods", "topic-receipt-fraud,howto-verify-receipt"),
        Case("someone called pretending to be from my bank asking for my pin", "scam-fake-fraud-alert,scam-impersonation"),
    )

    /** Questions that have nothing to do with security, or name nothing specific. None may produce a card. */
    private val unrelated = listOf(
        "Explain how rain forms", "Help me plan a study schedule", "Translate this into French: Good morning",
        "What is the capital of Ghana?", "write a poem about the ocean", "how do I make jollof rice",
        "who won the world cup in 2018", "what's the weather tomorrow", "how do i buy a house",
        "how much money does a teacher make", "python list comprehension example", "tell me a joke",
        "what time is it in london", "best way to learn guitar", "how to lose weight fast",
        "my car won't start", "summarize the plot of hamlet", "what is photosynthesis",
        "how do I call a function in javascript", "recommend a good movie", "is it going to rain",
        "how to bank a shot in pool", "my phone battery drains fast", "what is a check engine light",
        "write a text message to my mom saying happy birthday", "how do i send money to my daughter at college", "what is my security score",
        "any active threats", "is this a scam", "help",
        "what is a scam", "is it safe", "what is love",
        "what is the price of gold", "how do I pay my taxes", "what is a bank",
        "how do i find a job", "how do I post on instagram", "nobel prize winners",
        "write an email to my landlord about the broken heater", "how do i invest in stocks", "what should i cook for my kids",
        "why are clouds white", "how do onions grow", "what is microsoft word",
        "update me on the news", "how to create a gmail account", "who is the president of nigeria",
        "flights to kenya",
    )

    @Test fun findsTheRightPlaybookForRealisticQuestions() {
        assertTrue("at least 40 questions", questions.size >= 40)
        val wrong = questions.mapNotNull { c ->
            val got = seed.search(c.question, c.country).firstOrNull()?.playbook?.id
            if (got != null && got in c.accept.split(",")) null else "${c.question} -> ${got ?: "nothing"} (wanted ${c.accept})"
        }
        assertTrue(wrong.joinToString("\n", "${wrong.size} of ${questions.size} questions went wrong:\n"), wrong.isEmpty())
    }

    @Test fun returnsNothingForUnrelatedQuestions() {
        assertTrue(unrelated.size >= 30)
        val answered = unrelated.mapNotNull { q -> seed.search(q).firstOrNull()?.let { "$q -> ${it.playbook.id}" } }
        assertTrue(answered.joinToString("\n", "These should have had no answer:\n"), answered.isEmpty())
    }

    @Test fun misspellingsStillFindThePlaybook() {
        val cases = mapOf("what is phising" to "scam-phishing", "gift crad scam" to "scam-gift-card", "sextorsion help" to "scam-sextortion",
            "ransomwear attack what to do" to "topic-ransomware", "is this a romanse scam" to "scam-romance", "how do I setup two factor authentcation" to "howto-setup-2fa",
            "my acount was hackd" to "incident-account-hacked", "what is a keyloger" to "term-keylogger", "what is encrytion" to "topic-encryption")
        for ((q, id) in cases) assertEquals(q, id, seed.search(q).firstOrNull()?.playbook?.id)
    }

    @Test fun differentFormsOfAWordMeet() {
        fun t(s: String) = KnowledgeSearch.terms(s)
        assertEquals(t("scam"), t("scammed"))
        assertEquals(t("scam"), t("scamming"))
        assertEquals(t("scam"), t("scams"))
        assertEquals(t("scam"), t("fraudsters"))
        assertEquals(t("package"), t("parcels"))
        assertEquals(t("check"), t("cheque"))
        assertEquals(t("phone stolen"), t("mobile nicked"))
        assertEquals(t("recognize"), t("recognised"))
        assertEquals(t("phishing"), t("PHISHING!!"))
        assertEquals(t("verify receipt"), t("verifying receipts"))
        assertEquals(t("mobile money"), t("MoMo"))
        assertEquals(t("one-time password"), t("OTP"))
        assertEquals(t("wi-fi"), t("WiFi"))
        assertEquals(t("mum"), t("mom"))
        assertEquals(listOf("2fa"), t("two-factor"))
        assertTrue("filler words carry no topic", t("what is the and how do I please").isEmpty())
        assertTrue(t("").isEmpty())
        assertTrue(t("   \u200B  ").isEmpty())
    }

    @Test fun editDistanceCountsASwapAsOneMistake() {
        assertEquals(0, KnowledgeSearch.editDistance("phish", "phish", 2))
        assertEquals(1, KnowledgeSearch.editDistance("phis", "phish", 2))
        assertEquals(1, KnowledgeSearch.editDistance("crad", "card", 2))
        assertEquals(1, KnowledgeSearch.editDistance("emial", "email", 2))
        assertEquals(2, KnowledgeSearch.editDistance("ransomwear", "ransomware", 2))
        assertTrue(KnowledgeSearch.editDistance("password", "bluetooth", 2) > 2)
    }

    @Test fun aCountryNamedInTheQuestionIsWhereNotWhat() {
        assertEquals("GB", KnowledgeSearch.countryIn("where do I report fraud in the UK"))
        assertEquals("GB", KnowledgeSearch.countryIn("report a scam in the United Kingdom"))
        assertEquals("GH", KnowledgeSearch.countryIn("who do i report to in Ghana?"))
        assertEquals("ZA", KnowledgeSearch.countryIn("report fraud south africa"))
        assertEquals("US", KnowledgeSearch.countryIn("report a scam in the United States"))
        assertNull(KnowledgeSearch.countryIn("tell us about phishing"))
        assertNull(KnowledgeSearch.countryIn("how do I report a scam"))
        // The country is not a search word: with or without it the same playbook answers.
        assertEquals("howto-report-scam", seed.search("how do I report a scam in Kenya").first().playbook.id)
        assertTrue(seed.search("what is the capital of Kenya").isEmpty())
    }

    private fun book(id: String, title: String, regions: List<String>, keywords: List<String>, summary: String = "", category: String = "scam") =
        Playbook(id = id, title = title, category = category, regions = regions, summary = summary, keywords = keywords)

    @Test fun thePhonesCountryComesFirstThenWorldwide() {
        val search = KnowledgeSearch(listOf(
            book("toll-world", "Unpaid toll text scam", listOf("*"), listOf("toll", "unpaid toll")),
            book("toll-gh", "Unpaid toll text scam in Ghana", listOf("GH"), listOf("toll", "unpaid toll")),
            book("toll-ke", "Unpaid toll text scam in Kenya", listOf("KE", "TZ"), listOf("toll", "unpaid toll")),
            book("other", "Gift card scam", listOf("*"), listOf("gift card")),
        ))
        val inGhana = search.search("I got an unpaid toll text", "GH", limit = 5)
        assertEquals("another country's version is not shown when this country has its own", listOf("toll-gh", "toll-world"), inGhana.map { it.playbook.id })
        assertTrue(inGhana.none { it.otherRegion })
        assertEquals("lower case works too", "toll-gh", search.search("I got an unpaid toll text", "gh").first().playbook.id)
        val inUs = search.search("I got an unpaid toll text", "US", limit = 5)
        assertEquals(listOf("toll-world"), inUs.map { it.playbook.id })
        val unknown = search.search("I got an unpaid toll text", "", limit = 5)
        assertEquals("toll-world", unknown.first().playbook.id)
        assertEquals("a country in the question wins over the phone's", "toll-ke", search.search("unpaid toll text in Kenya", "US").first().playbook.id)
    }

    @Test fun aPlaybookForAnotherCountryNeedsAStrongMatch() {
        val search = KnowledgeSearch(listOf(
            book("gh-only", "Fake bank call about linking your Ghana Card", listOf("GH"), listOf("ghana card", "bank agent call", "otp"),
                summary = "A caller asks for card numbers and one-time codes."),
        ))
        assertEquals("gh-only", search.search("bank agent call asking for my otp", "GH").first().playbook.id)
        val abroad = search.search("bank agent call asking for my otp", "US")
        assertEquals(listOf(true), abroad.map { it.otherRegion })
        assertTrue("a loose match is not shown abroad", search.search("someone asked for my otp and my address and my birthday", "US").isEmpty())
    }

    @Test fun confidenceFloorOnASmallPack() {
        val search = KnowledgeSearch(listOf(
            book("gold", "Gold scam", listOf("*"), listOf("gold dust", "gold bars", "below market price"), summary = "Offers of cheap gold from unknown sellers."),
            book("bank", "Fake fraud alert from your bank", listOf("*"), listOf("fraud alert", "safe account"), summary = "A text about a purchase."),
            book("pw", "Passwords", listOf("*"), listOf("password", "passphrase"), summary = "Use long passwords.", category = "topic"),
        ))
        assertEquals("gold", search.search("someone is selling gold dust below market price").first().playbook.id)
        assertEquals("gold", search.search("is this gold seller a scam").first().playbook.id)
        assertTrue("a title word alone is not a security question", search.search("what is the price of gold").isEmpty())
        assertTrue(search.search("what is a bank").isEmpty())
        assertEquals("bank", search.search("I got a fraud alert text from my bank").first().playbook.id)
        assertEquals("a plain title is named outright", "pw", search.search("passwords").first().playbook.id)
        assertTrue("words that say nothing specific", search.search("is this a scam").isEmpty())
        assertTrue(search.search("is it safe").isEmpty())
        assertTrue(search.search("help").isEmpty())
        assertTrue(search.search("").isEmpty())
        assertTrue(search.search("?!...").isEmpty())
        assertTrue(KnowledgeSearch(emptyList()).search("what is phishing").isEmpty())
    }

    @Test fun somethingThatAlreadyHappenedFindsTheRecoveryPlaybook() {
        for (q in listOf("I got scammed", "i was conned what do i do", "I've been defrauded", "I got scammed, can I get a refund?"))
            assertEquals(q, "incident-paid-scammer", seed.search(q).firstOrNull()?.playbook?.id)
        assertTrue("asking in general is not the same as it having happened", seed.search("what is a scam").isEmpty())
    }

    @Test fun theWayAQuestionIsAskedPicksTheKindOfAnswer() {
        assertEquals("topic-vpn", seed.search("what is a vpn").first().playbook.id)
        assertEquals("howto-use-vpn", seed.search("how do i use the vpn").first().playbook.id)
        assertEquals("topic-ransomware", seed.search("what is ransomware").first().playbook.id)
        assertEquals("incident-ransomware", seed.search("my files are encrypted and they want bitcoin to unlock them").first().playbook.id)
        assertEquals("topic-sim-swap", seed.search("what is sim swapping").first().playbook.id)
        assertEquals("incident-sim-swapped", seed.search("my sim was swapped and i have no service").first().playbook.id)
    }

    @Test fun everySeedPlaybookIsFoundByItsOwnTitle() {
        val lost = PackFixtures.seedPack().playbooks.filter { p -> seed.search(p.title, limit = 3).none { it.playbook.id == p.id } }
        assertTrue("not found by title: " + lost.joinToString { it.id + " (" + it.title + ")" }, lost.isEmpty())
    }

    @Test fun resultsAreRankedLimitedAndRepeatable() {
        val first = seed.search("what is sim swapping", limit = 3)
        assertTrue(first.size in 1..3)
        assertEquals(first.map { it.score }.sortedDescending(), first.map { it.score })
        assertTrue(first.all { it.confidence in 0.0..1.0 && it.score > 0 })
        assertEquals(first, seed.search("what is sim swapping", limit = 3))
        assertEquals(1, seed.search("what is sim swapping", limit = 1).size)
        assertEquals(1, seed.search("what is sim swapping", limit = 0).size)
        assertNotNull(seed.byId("scam-phishing"))
        assertNull(seed.byId("no-such-playbook"))
        assertEquals(PackFixtures.seedPack().playbooks.size, seed.size)
    }

    @Test fun longAndOddInputIsHandled() {
        assertFalse(seed.search("phishing ".repeat(5000)).isEmpty())
        assertTrue(seed.search("\uD83D\uDE00\uD83D\uDE00 \u0000 \uFFFF").isEmpty())
        assertTrue(seed.search("a".repeat(100_000)).isEmpty())
        val start = System.nanoTime()
        repeat(200) { seed.search("someone called pretending to be from my bank asking for my pin and a code") }
        val perQueryMicros = (System.nanoTime() - start) / 1000 / 200
        assertTrue("a search took $perQueryMicros µs", perQueryMicros < 20_000)
    }
}
