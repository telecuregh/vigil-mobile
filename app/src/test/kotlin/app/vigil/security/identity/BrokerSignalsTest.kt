package app.vigil.security.identity

import app.vigil.security.core.*
import java.io.File
import org.junit.Assert.*
import org.junit.Test

class BrokerSignalsTest {
    private val registry = BrokerRegistry(File("src/main/assets/brokers-2026.json").readText())
    private val now = 1800000000000L
    private fun event(kind: EventKind, source: String, ago: Long = 0L) =
        SecurityEvent(1,now-ago,kind,Severity.LOW,"whitepages.com","spokeo.com",source)

    @Test fun exactPublishedDomainsOnlyAndNoBodyOrIdentity() {
        val matches = BrokerSignals.find(listOf(
            event(EventKind.LINK,"https://www.whitepages.com/private?token=hidden",500),
            event(EventKind.EMAIL,"Private Name <test@WHITEPAGES.COM>",200),
            event(EventKind.LINK,"spokeo.com",100),
            event(EventKind.LINK,"whitepages.com",900)
        ),registry,now)
        assertEquals(listOf("spokeo.com","whitepages.com"),matches.map { it.domain })
        assertEquals("Spokeo",matches.first().directory?.name)
        assertEquals(now-200,matches.last().lastSeen)
        assertEquals(setOf(EventKind.LINK,EventKind.EMAIL),matches.last().channels)
        assertTrue(matches.last().registrations.any { it.id == "1170" })
        for (secret in listOf("test@","Private Name","hidden","?token")) assertFalse(matches.toString().contains(secret))
    }
    @Test fun ignoresDeceptiveDomainsUnrelatedChannelsAndExpiredChecks() {
        val events = listOf(
            event(EventKind.LINK,"https://spokeo.com@example.com/"), event(EventKind.EMAIL,"a@whitepages.com.example.org"),
            event(EventKind.LINK,"https://example.com/?url=spokeo.com"),event(EventKind.LINK,"https://fake.whitepages.com"),
            event(EventKind.SMS,"spokeo.com"),event(EventKind.MESSAGE,"a@spokeo.com"),
            event(EventKind.EMAIL,"a@spokeo.com",90L*86400000+1),event(EventKind.LINK,"spokeo.com",-1))
        assertTrue(BrokerSignals.find(events,registry,now).isEmpty())
    }
    @Test fun preservesEveryRegistrationOnSharedHosts() {
        val shared = registry.records.flatMap { it.hosts }.first { registry.lookup(it).size > 1 }
        val match = BrokerSignals.find(listOf(event(EventKind.LINK,shared)),registry,now).single()
        assertEquals(registry.lookup(shared), match.registrations)
    }
}
