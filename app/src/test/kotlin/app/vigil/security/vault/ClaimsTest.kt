package app.vigil.security.vault

import app.vigil.security.vault.docs.DocItems
import java.time.LocalDate
import org.junit.Assert.*
import org.junit.Test

class ClaimsTest {
    @Test fun storesOnlyExactOrderedDates() {
        val data = mutableMapOf("purchased" to "2026-11-18","expiry" to "2026-11-01")
        assertNotNull(Claims.normalize(data))
        data["expiry"] = "02/03/2027"
        assertNotNull(Claims.normalize(data))
        data["expiry"] = "2027-02-30"
        assertNotNull(Claims.normalize(data))
        data["expiry"] = "2027-02-28"
        assertNull(Claims.normalize(data))
        val item = Claims.create().copy(fields = Claims.create().fields + data,attachments=listOf("receipt"))
        assertTrue(Claims.record(item))
        assertFalse(Claims.record(item.copy(type = ItemType.NOTE)))
        assertEquals("2027-02-28",DocItems.entries(listOf(item), ByteArray(32)).single().due.toString())
        assertTrue(Claims.summary(item.fields,LocalDate.of(2027,2,27)).contains("tomorrow"))
        assertTrue(Claims.summary(item.fields,LocalDate.of(2027,3,1)).contains("passed"))
    }
}
