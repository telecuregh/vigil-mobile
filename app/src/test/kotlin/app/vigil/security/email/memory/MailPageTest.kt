package app.vigil.security.email.memory

import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonObject
import org.junit.Assert.*
import org.junit.Test

class MailPageTest {
    private class Store : MailMemory {
        var deleted = emptyList<String>()
        var saved = MailMemory.Place("before", false)
        override fun times(box: String, ids: List<String>) = emptyMap<String,Long>()
        override fun idsAfter(box: String, at: Long) = listOf("kept")
        override fun delete(ids: List<String>) { deleted = ids }
        override fun place(box: String) = saved
        override fun setPlace(account: String, box: String, p: MailMemory.Place) { saved = p }
        override fun put(box: String, items: List<MailItem>) = error("Unexpected insert")
        override fun mark(id: String, unread: Boolean) = error("Unexpected update")
    }

    private class Archive(val read: () -> String) : MailBox {
        override val account = "box@example.test"
        override val box = "archive"
        override fun refs(cursor: String?) = outlookPage(box) { Json.parseToJsonElement(read()).jsonObject }.map { Ref("id") }
        override fun fetch(refs: List<Ref>) = error("Unexpected fetch")
        override fun after(page: List<Ref>, oldestAt: Long) = error("Unexpected page")
        override fun close() {}
    }

    @Test fun onlyConfirmedEmptyArchiveCanClearExistingRowsOrFinishPaging() {
        val store = Store()
        val failures = listOf(Archive { throw MailHttpFailure(404) }, Archive { throw MailHttpFailure(429) },
            Archive { throw java.net.SocketTimeoutException() }, Archive { "{}" }, Archive { """{"value":[{}]}""" })
        for (box in failures) {
            assertTrue(runCatching { MailSync.newest(store, box) }.isFailure)
            assertTrue(runCatching { MailSync.older(store, box) }.isFailure)
            assertTrue(store.deleted.isEmpty())
            assertEquals(MailMemory.Place("before",false),store.saved)
        }
        assertTrue(runCatching { failures.first().refs(null) }.exceptionOrNull() is MissingArchive)
        MailSync.newest(store, Archive { """{"value":[]}""" })
        assertEquals(listOf("kept"),store.deleted)
        assertTrue(store.saved.done)
    }
}
