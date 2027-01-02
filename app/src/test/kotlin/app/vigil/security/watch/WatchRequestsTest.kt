package app.vigil.security.watch

import org.junit.Assert.*
import org.junit.Test

class WatchRequestsTest {
    private val id = "67bed54a-4640-43af-b0f8-dfa9eb24f38c"

    @Test fun malformedDoesNotBecomeLegacy() {
        assertEquals("", WatchRequests.parse(byteArrayOf()))
        assertEquals(id, WatchRequests.parse(id.toByteArray()))
        listOf("bad", "x".repeat(36), id + "x", id.uppercase()).forEach {
            assertNull(WatchRequests.parse(it.toByteArray()))
        }
    }

    @Test fun oneRequestPerOriginAndRetryWindow() {
        val requests = mutableSetOf<String>()
        assertTrue(requests.add(WatchRequests.key("watch-A", id)))
        assertFalse(requests.add(WatchRequests.key("watch-A", id)))
        assertTrue(requests.add(WatchRequests.key("watch-B", id)))
        assertFalse(WatchRequests.expired(10L, WatchRequests.KEEP + 10L))
        assertTrue(WatchRequests.expired(10L, WatchRequests.KEEP + 11L))
    }
}
