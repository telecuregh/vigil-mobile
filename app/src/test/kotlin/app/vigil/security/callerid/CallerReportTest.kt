package app.vigil.security.callerid

import org.junit.Assert.*
import org.junit.Test

class CallerReportTest {
    @Test fun countsStaySeparateAndDoNotClaimDistinctPeople() {
        val info = CallerInfo("+12025550144",null,null,false,"Directory category","spam",4,null,1)
        assertEquals("1 historical FCC unwanted-call complaint · 4 spam reports",info.reportSummary())
        assertEquals("Directory category · 1 historical FCC unwanted-call complaint · 4 spam reports",info.detail())
        assertFalse(info.autoRejectEligible)
        assertEquals("1 spam report",info.copy(spamReports=1,fccComplaints=0).reportSummary())
        assertEquals("",info.copy(spamReports=0,fccComplaints=0).reportSummary())
    }
}
