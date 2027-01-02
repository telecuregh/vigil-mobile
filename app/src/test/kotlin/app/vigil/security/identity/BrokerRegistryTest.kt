package app.vigil.security.identity

import java.io.File
import org.junit.Assert.*
import org.junit.Test

class BrokerRegistryTest {
    private val registry = BrokerRegistry(File("src/main/assets/brokers-2026.json").readText())
    @Test fun onlyPublishedDomainsMatch() {
        val registered = registry.lookup("www.WHITEPAGES.com")
        assertTrue(registered.any { it.id == "1170" && it.name == "Whitepages, Inc" })
        assertTrue(registry.lookup("whitepages.com.example.org").isEmpty())
        assertTrue(registry.lookup("fake.whitepages.com").isEmpty())
        assertTrue(registry.search("1170").containsAll(registered.filter { it.id=="1170" }))
        assertTrue(registry.search("Whitepages").any { it.id == "1170" })
        assertTrue(registry.search("").isEmpty())
    }
    @Test fun everyPublishedMatchIsShown() {
        assertEquals(631,registry.records.size)
        assertEquals(631,registry.records.map { it.id }.distinct().size)
        assertEquals(815,registry.records.flatMap { it.hosts }.distinct().size)
        registry.records.forEach { record ->
            assertTrue(record.hosts.isNotEmpty())
            record.hosts.forEach { assertTrue(registry.lookup(it).contains(record)) }
        }
    }
}
