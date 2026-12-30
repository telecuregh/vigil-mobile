package app.vigil.security.knowledge

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/** The knowledge that ships inside the app must load, stay within the limits and be complete enough to answer from. */
class SeedPackTest {
    private val bytes = PackFixtures.seedFile().readBytes()
    private val pack = PackFixtures.seedPack()

    @Test fun seedParsesAndPassesEveryRule() {
        val check = PackVerifier.checkSeed(bytes)
        assertTrue(check.toString(), check is PackCheck.Accepted)
        assertEquals(1, pack.format)
        assertEquals("the seed is version 0 so any published pack replaces it", 0, pack.version)
        assertTrue(pack.issuedAt > 1_700_000_000_000)
        assertEquals(null, PackRules.problem(pack))
    }

    @Test fun seedRespectsPackLimits() {
        assertTrue(bytes.size.toLong() <= PackLimits.MAX_BYTES)
        assertTrue("small enough to parse at app start: ${bytes.size} bytes", bytes.size < 1_000_000)
        assertTrue(pack.playbooks.size in 50..PackLimits.MAX_PLAYBOOKS)
        assertTrue(pack.patterns.size <= PackLimits.MAX_PATTERNS)
        assertTrue(pack.indicators.size <= PackLimits.MAX_INDICATORS)
        for (p in pack.patterns) {
            assertTrue(p.id, p.all.size in 1..PackLimits.MAX_GROUPS)
            assertTrue(p.id, p.all.all { g -> g.size in 1..PackLimits.MAX_PHRASES_PER_GROUP && g.all { it.length <= PackLimits.MAX_PHRASE_CHARS } })
        }
        assertEquals("every seed pattern compiles", 0, PackPatterns.compile(pack.patterns).skipped)
    }

    @Test fun idsAreUnique() {
        assertEquals(pack.playbooks.size, pack.playbooks.map { it.id }.toSet().size)
        assertEquals(pack.patterns.size, pack.patterns.map { it.id }.toSet().size)
        assertEquals("titles are unique too, so two cards never look the same", pack.playbooks.size, pack.playbooks.map { it.title.lowercase() }.toSet().size)
    }

    @Test fun everyPlaybookCanBeShownAndFound() {
        val categories = setOf("scam", "incident", "howto", "topic", "term", "reporting")
        for (p in pack.playbooks) {
            assertTrue(p.id + ": title", p.title.isNotBlank())
            assertTrue(p.id + ": summary", p.summary.length >= 20)
            assertTrue(p.id + ": category " + p.category, p.category in categories)
            assertTrue(p.id + ": keywords", p.keywords.isNotEmpty())
            assertTrue(p.id + ": says where the facts came from", p.sources.isNotEmpty())
            assertTrue(p.id + ": date", p.updated > 1_700_000_000_000)
            assertTrue(p.id + ": regions", p.regions.isNotEmpty())
            if (p.category == "scam") assertTrue(p.id + ": a scam playbook says what to do and who to tell", p.steps.isNotEmpty() && p.signs.isNotEmpty() && p.report.isNotEmpty())
            if (p.category == "incident" || p.category == "howto") assertTrue(p.id + ": steps", p.steps.isNotEmpty())
        }
    }

    @Test fun noPlaceholdersOrLeftoverCode() {
        val text = String(bytes)
        for (bad in listOf("\${", "{BROKERS}", "XXX-XXXX", "TODO", "lorem", "example.com", "\\n\\n")) assertTrue("found $bad", bad !in text)
    }

    @Test fun linksAreHttpsAndCountryLabelsAreWellFormed() {
        val prefix = Regex("^([A-Z]{2}) · .+")
        for (p in pack.playbooks) for (link in p.report + p.sources) {
            assertTrue("${p.id}: ${link.url}", link.url.isEmpty() || link.url.startsWith("https://"))
            if (" · " in link.label.take(6)) assertTrue("${p.id}: ${link.label}", prefix.matches(link.label))
        }
        val countries = pack.playbooks.flatMap { it.report }.mapNotNull { prefix.find(it.label)?.groupValues?.get(1) }.toSet()
        assertTrue("reporting contacts for the countries the app is used in: $countries", countries.containsAll(setOf("US", "GB", "GH", "KE", "NG", "ZA", "CA", "AU")))
    }

    @Test fun theSeedAddsNoDetectionsOfItsOwn() {
        // Wording patterns and indicators come from the server after review. The seed is knowledge only.
        assertTrue(pack.patterns.isEmpty())
        assertTrue(pack.indicators.isEmpty())
    }

    @Test fun coversTheKnowledgeTheAssistantUsedToCarryInCode() {
        val ids = pack.playbooks.map { it.id }.toSet()
        val expected = listOf(
            // the assistant's scam notes and Scam Intelligence's sixteen categories
            "scam-gift-card", "scam-crypto", "scam-romance", "scam-inheritance", "scam-gold", "scam-tech-support", "scam-lottery", "scam-job",
            "scam-rental", "scam-investment", "scam-impersonation", "scam-charity", "scam-advance-fee", "scam-phishing", "scam-social-media",
            "scam-money-mule", "scam-family-emergency", "scam-sextortion", "scam-fake-invoice", "scam-cash-flip", "scam-package-delivery",
            // emergencies
            "incident-phone-stolen", "incident-account-hacked", "incident-identity-stolen", "incident-sim-swapped", "incident-ransomware", "incident-general",
            // how-to guides
            "howto-strong-password", "howto-spot-phishing", "howto-secure-wifi", "howto-check-stalkerware", "howto-setup-2fa", "howto-freeze-credit",
            "howto-report-scam", "howto-use-vpn", "howto-verify-receipt",
            // topics
            "topic-passwords", "topic-two-factor", "topic-vpn", "topic-encryption", "topic-social-engineering", "topic-deepfake", "topic-ransomware",
            "topic-wifi", "topic-bluetooth", "topic-physical-security", "topic-backups", "topic-updates", "topic-behavioral-auth", "topic-dark-web",
            "topic-osint", "topic-cloud-security", "topic-threat-modeling", "topic-elderly", "topic-child-safety", "topic-receipt-fraud",
            "topic-sim-swap", "topic-identity-theft", "topic-malware", "topic-iot-security",
            // glossary
            "term-zero-day", "term-firewall", "term-ssl", "term-tls", "term-dns", "term-hash", "term-brute-force", "term-ddos", "term-man-in-the-middle",
            "term-keylogger", "term-rootkit", "term-botnet", "term-spear-phishing", "term-whaling", "term-pharming", "term-smishing", "term-vishing",
            "term-credential-stuffing", "term-shoulder-surfing", "term-juice-jacking", "term-sandbox", "term-apt",
        )
        val missing = expected.filter { it !in ids }
        assertTrue("missing: $missing", missing.isEmpty())
    }
}
