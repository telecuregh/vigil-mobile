package app.vigil.security.enterprise

import org.junit.Assert.*
import org.junit.Test

class FleetIndicatorsTest {
    @Test fun emptyAndLoadingHistoriesAreDifferent() {
        val sent = setOf("host:abc", "sender:def")
        assertTrue(FleetIndicators.withdrawals(sent, null).isEmpty())
        assertEquals(sent, FleetIndicators.withdrawals(sent, emptySet()))
        assertEquals(setOf("host:abc"), FleetIndicators.withdrawals(sent, setOf("sender:def", "host:other")))
        assertTrue(FleetIndicators.withdrawals(emptySet(), sent).isEmpty())
    }
    @Test fun mailUsesOnlyTheRiskDestination() {
        assertNull(FleetIndicators.mailDestination(listOf("Example <manager@example.org>", "Review payment")))
        assertNull(FleetIndicators.destination("manager@example.org"))
        assertEquals("review.example", FleetIndicators.mailDestination(listOf("url:www.Review.example", "url:other.example")))
        assertEquals("review.example", FleetIndicators.destination("https://www.Review.example/private?token=1"))
    }
    @Test fun preservesInternationalPrefixAndDoesNotGuessCountry() {
        val strip = { s: String -> s.replace(" ", "") }
        val first = FleetIndicators.sender("+1 2025550101", strip)
        val second = FleetIndicators.sender("+44 2025550101", strip)
        assertNotEquals(first, second)
        assertTrue(FleetIndicators.international(first))
        assertFalse(FleetIndicators.international(FleetIndicators.sender("2025550101", strip)))
        assertFalse(FleetIndicators.international(FleetIndicators.sender("Desk 2025550101", strip)))
    }
}
