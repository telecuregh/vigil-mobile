package app.vigil.security.core

import org.junit.Assert.*
import org.junit.Test

class ReportTargetTest {
    @Test fun linkDropsPrivatePartsAndRefusesAmbiguity() {
        val t = ReportTarget.of(EventKind.LINK,"https://WWW.Example.com:443/my/account?session=private#id")!!
        assertEquals("example.com", t.value)
        assertEquals(setOf("type","value"), t.payload().keys)
        assertEquals("website", t.type)
        assertFalse(t.toString().contains("example.com"))
        for (s in listOf("file:///tmp/private","https://me@example.com","https://localhost","127.0.0.1","https://[::1]/",
            "a.local","bad link", "example.com\r\nsecret","//example.com", "https://www.com", "a.internal", "http://a..com"))
            assertNull(s, ReportTarget.of(EventKind.LINK,s))
    }
    @Test fun onlyOneSenderAndNeverAChatLabel() {
        val t = ReportTarget.of(EventKind.EMAIL,"Display name <Sender+tag@Example.com>")!!
        assertEquals("sender+tag@example.com", t.value)
        assertEquals("email", t.type)
        for (s in listOf("Mom","First <a@example.com>, b@example.com","a@b.com\nb@b.com","a..b@example.com","a@b.","user@localhost","@x.com"))
            assertNull(s,ReportTarget.of(EventKind.EMAIL,s))
        assertNull(ReportTarget.of(EventKind.MESSAGE, "+12025550143"))
        assertNull(ReportTarget.of(EventKind.SYSTEM,"example.com"))
    }
    @Test fun phoneUsesRegionAndRejectsArbitraryDigits() {
        assertEquals("+12025550143", ReportTarget.of(EventKind.CALL,"(202) 555-0143","US")?.value)
        assertEquals("+12025550143", ReportTarget.of(EventKind.SMS,"+1 202-555-0143")?.value)
        for (s in listOf("2025550143","Name +12025550143","1202","911","+12025550143 ext 1"))
            assertNull(s, ReportTarget.of(EventKind.SMS,s))
    }
}
