package app.vigil.security.knowledge

import org.junit.Assert.*
import org.junit.Test

class GuideCandidatesTest {
    private val search = KnowledgeSearch(PackFixtures.seedPack().playbooks)

    @Test fun aSituationInEverydayWordsFindsAGuide() {
        assertTrue(search.search("Someone stole my phone").isNotEmpty())
        assertTrue(search.candidates("A stranger is asking me to pay with gift cards, what should I do?").isNotEmpty())
    }

    @Test fun generalQuestionsGetNoGuides() {
        assertTrue(search.candidates("Explain how rain forms").isEmpty())
        assertTrue(search.candidates("Who won the nobel prize in literature?").isEmpty())
    }
}
