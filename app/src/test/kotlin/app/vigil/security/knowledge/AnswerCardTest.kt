package app.vigil.security.knowledge

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.time.ZoneId

class AnswerCardTest {
    private val pack = PackFixtures.seedPack()
    private val search = KnowledgeSearch(pack.playbooks)
    private fun card(question: String, country: String = "US", version: Int = 0, date: Long = pack.issuedAt): AnswerCard {
        val hits = search.search(question, country)
        return AnswerCards.build(hits.first(), hits.drop(1), KnowledgeSearch.countryIn(question) ?: country, version, date)
    }

    @Test fun aCardIsThePlaybookAsWritten() {
        val c = card("my boss texted asking me to buy gift cards")
        val p = pack.playbooks.first { it.id == "scam-gift-card" }
        assertEquals(p.id, c.playbookId)
        assertEquals(p.title, c.title)
        assertEquals(p.summary, c.summary)
        assertEquals(p.signs, c.signs)
        assertEquals(p.steps, c.steps)
        assertEquals(p.sources, c.sources)
        assertEquals("Warning signs", c.signsTitle)
        assertEquals("What to do now", c.stepsTitle)
        assertEquals(null, c.aiNote)
    }

    @Test fun plainTextHasEverySectionInOrder() {
        val text = card("my boss texted asking me to buy gift cards").text()
        val order = listOf("Gift Card Scam", "Warning signs", "• Someone asks you to buy gift cards", "What to do now", "1. STOP immediately", "Who to report to", "Source:", "Built-in knowledge.")
        var at = 0
        for (part in order) { val next = text.indexOf(part, at); assertTrue("missing or out of order: $part", next >= 0); at = next }
        assertFalse("no trailing blank lines", text.endsWith("\n"))
    }

    @Test fun reportContactsFollowThePhonesCountry() {
        fun labels(country: String) = card("what is a romance scam", country).report.map { it.label }
        val us = labels("US")
        assertTrue(us.any { it.startsWith("Federal Trade Commission") })
        assertTrue("country codes are not shown", us.none { it.contains(" · ") })
        assertTrue("no contacts for other countries", us.none { it.contains("Ghana") || it.contains("Kenya") || it.contains("Report Fraud") })
        assertTrue("worldwide contacts stay", us.contains("Your local police"))
        val gh = labels("GH")
        assertTrue(gh.any { it.startsWith("Cyber Security Authority") && it.contains("292") })
        assertTrue(gh.none { it.startsWith("Federal Trade Commission") })
        assertTrue(labels("gb").any { it.startsWith("Report Fraud") })
        // A country the pack has no contact for, or an unknown one, sees every contact with its country spelled out.
        val fr = labels("FR")
        assertTrue(fr.any { it.startsWith("United States: Federal Trade Commission") })
        assertTrue(fr.any { it.startsWith("Ghana: Cyber Security Authority") })
        assertTrue(fr.contains("Your local police"))
        assertEquals(fr, labels(""))
    }

    @Test fun aCountryNamedInTheQuestionPicksItsContacts() {
        val c = card("where do I report fraud in the UK", country = "US")
        assertEquals("howto-report-scam", c.playbookId)
        assertTrue(c.report.any { it.label.startsWith("Report Fraud") && it.url == "https://www.reportfraud.police.uk" })
        assertTrue(c.report.none { it.label.contains("Federal Trade Commission") })
    }

    @Test fun headingsFitTheKindOfPlaybook() {
        assertEquals("Key points" to "What to do", AnswerCards.headings("topic"))
        assertEquals("Good to know" to "Steps", AnswerCards.headings("howto"))
        assertEquals("Warning signs" to "What to do now", AnswerCards.headings("scam"))
        assertEquals("a category from a future pack reads like a scam card", "Warning signs" to "What to do now", AnswerCards.headings("delivery-fraud"))
        assertEquals("Steps", card("how do i set up 2fa").stepsTitle)
    }

    @Test fun footerSaysWhereItCameFromAndHowOldItIs() {
        val builtIn = card("what is phishing").footer()
        assertTrue(builtIn, builtIn.startsWith("Source: ShieldLark's built-in security guide; FTC: How To Recognize and Avoid Phishing Scams. Updated "))
        assertTrue(builtIn.endsWith("Built-in knowledge."))
        assertTrue(card("what is phishing", version = 12).footer().endsWith("Knowledge version 12."))
        assertEquals("December 22, 2026", AnswerCards.date(1_797_897_600_000, ZoneId.of("UTC")))
        assertEquals("", AnswerCards.date(0))
        assertEquals("", AnswerCards.date(-5))
    }

    @Test fun recencyIsStatedInPlainWords() {
        val seed = AnswerCards.recencyLine(0, pack.issuedAt)
        assertTrue(seed, seed.contains("built into this version of ShieldLark") && seed.contains("No newer update has been downloaded yet"))
        val updated = AnswerCards.recencyLine(7, pack.issuedAt)
        assertTrue(updated, updated.contains("last updated on") && updated.contains("version 7") && updated.contains("don't know about anything newer"))
        assertTrue(AnswerCards.recencyLine(0, 0).contains("stored on this phone"))
        val hits = search.search("what is phishing")
        val c = AnswerCards.build(hits.first(), emptyList(), "US", 0, pack.issuedAt, recency = seed)
        assertTrue("the recency line leads the answer", c.text().startsWith(seed))
    }

    @Test fun anotherCountrysPlaybookIsMarked() {
        val p = pack.playbooks.first { it.id == "scam-bank-card-linking-gh" }
        val abroad = AnswerCards.build(SearchHit(p, 1.0, 1.0, otherRegion = true), emptyList(), "US", 0, pack.issuedAt)
        assertEquals("Ghana", abroad.writtenFor)
        assertTrue(abroad.text().contains("This guidance was written for Ghana."))
        assertEquals("", AnswerCards.build(SearchHit(p, 1.0, 1.0), emptyList(), "GH", 0, pack.issuedAt).writtenFor)
    }

    @Test fun relatedPlaybooksAreOfferedByTitleOnly() {
        val hits = search.search("I clicked a link and entered my password")
        val c = AnswerCards.build(hits.first(), hits.drop(1), "US", 0, pack.issuedAt)
        assertTrue(c.related.isNotEmpty())
        assertTrue(c.related.none { it == c.title })
        assertTrue(c.text().contains("Related: " + c.related.first()))
    }

    @Test fun theModelsNoteIsLabeledAndTheCardStaysComplete() {
        val c = card("what is phishing").copy(aiNote = "Do not click the link.")
        val text = c.text()
        assertTrue(text.startsWith("In short (on-device AI, check it against the steps below): Do not click the link."))
        assertTrue(text.contains("What to do now"))
        assertFalse(card("what is phishing").copy(aiNote = "  ").text().contains("In short"))
    }

    @Test fun referenceForTheModelIsTrimmedToItsBudget() {
        val books = listOf(pack.playbooks.first { it.id == "scam-gift-card" }, pack.playbooks.first { it.id == "scam-impersonation" }, pack.playbooks.first { it.id == "scam-romance" })
        for ((chars, count) in listOf(1800 to 2, 1100 to 1, 600 to 1, 200 to 1)) {
            val ref = AnswerCards.reference(books, chars, count)
            assertTrue("$chars: ${ref.length}", ref.length in 60..chars)
            assertTrue(ref.startsWith("Gift Card Scam"))
            assertEquals("only the allowed number of playbooks", count == 2, ref.contains("Government, bank or boss impersonation scam"))
            assertFalse(ref.contains("Romance Scam"))
            assertTrue("list items are whole or left out", ref.lines().filter { it.startsWith("- ") }.all { line -> books.any { b -> (b.signs + b.steps).contains(line.removePrefix("- ")) } })
        }
        val full = AnswerCards.reference(books.take(1), 6000, 1)
        assertTrue(full.contains("Signs:") && full.contains("What to do:"))
        assertTrue("report links and sources are not given to the model", !full.contains("https://") && !full.contains("Federal Trade Commission (FTC)"))
        assertEquals("", AnswerCards.reference(emptyList(), 1000))
        assertEquals("", AnswerCards.reference(books, 10))
    }

    @Test fun everySeedPlaybookMakesAReadableCard() {
        for (p in pack.playbooks) {
            val c = AnswerCards.build(SearchHit(p, 1.0, 1.0), emptyList(), "US", 0, pack.issuedAt)
            val text = c.text()
            assertTrue(p.id, text.startsWith(p.title))
            assertTrue(p.id, text.contains("Built-in knowledge."))
            assertTrue(p.id + ": shows a date", Regex("Updated [A-Z][a-z]+ \\d{1,2}, \\d{4}").containsMatchIn(text))
            assertTrue(p.id + ": no empty section", !text.contains("Warning signs\n\n") && !text.contains("What to do now\n\n") && !text.contains("Who to report to\n\n"))
            if (p.report.isNotEmpty()) assertTrue(p.id + ": a US phone always has someone to report to", c.report.isNotEmpty())
        }
    }
}
