package app.vigil.security.vault.docs

import app.vigil.security.vault.docs.DocDates.Read
import org.junit.Assert.*
import org.junit.Test
import java.time.LocalDate

class DocDatesTest {
    private fun d(s: String) = LocalDate.parse(s)
    private fun on(text: String, iso: String) = assertEquals(text, d(iso), (DocDates.read(text) as Read.On).date)
    private fun asks(text: String, vararg iso: String) = assertEquals(text, iso.map(::d), (DocDates.read(text) as Read.Unclear).options)
    private fun none(text: String) = assertEquals(text, Read.None, DocDates.read(text))

    @Test fun whatPeopleType() {
        on("2031-03-15", "2031-03-15"); on("2031/3/5", "2031-03-05"); on("2031.12.01", "2031-12-01")
        on("03/15/2031", "2031-03-15"); on("3/15/31", "2031-03-15"); on("3-15-2031", "2031-03-15"); on(" 12 / 25 / 2030 ", "2030-12-25")
        on("15/03/2031", "2031-03-15"); on("31.12.2030", "2030-12-31"); on("05/05/2030", "2030-05-05")
        on("Mar 15, 2031", "2031-03-15"); on("March 15 2031", "2031-03-15"); on("15 March 2031", "2031-03-15"); on("15-MAR-2031", "2031-03-15"); on("Sept. 1st, 2030", "2030-09-01")
        on("15 de marzo de 2031", "2031-03-15"); on("1 septiembre 2030", "2030-09-01"); on("15 ENE 2031", "2031-01-15")
        on("15 MAR/MARS 31", "2031-03-15"); on("expires 03/15/2031", "2031-03-15"); on("20310315", "2031-03-15"); on("03152031", "2031-03-15")
        on("02/29/2028", "2028-02-29")
    }
    @Test fun aMonthLastsToItsEnd() {
        on("03/27", "2027-03-31"); on("2/28", "2028-02-29"); on("02/2027", "2027-02-28"); on("2027-02", "2027-02-28"); on("March 2031", "2031-03-31"); on("12-30", "2030-12-31")
        assertTrue((DocDates.read("03/27") as Read.On).wholeMonth)
        assertEquals(d("2027-03-31"), (DocDates.readCard("0327") as Read.On).date); assertEquals(d("2027-03-31"), (DocDates.readCard("3/2027") as Read.On).date)
    }
    @Test fun twoWaysAreAsked() {
        asks("03/04/2027", "2027-03-04", "2027-04-03"); asks("3-4-27", "2027-03-04", "2027-04-03"); asks("01.02.2030", "2030-01-02", "2030-02-01"); asks("03042027", "2027-03-04", "2027-04-03")
        asks("issued 2020-01-01 expires 2030-01-01", "2020-01-01", "2030-01-01")
    }
    @Test fun notADate() { for (t in listOf("", "  ", "never", "13/27", "00/27", "02/30/2027", "31/31/2030", "12345", "1/2", "123/04/2027", "03/04/20271", "x".repeat(300), "99999999")) none(t) }

    @Test fun savedForm() {
        assertEquals("2031-03-15", DocDates.saved("3/15/2031", null)); assertEquals("2031-03-31", DocDates.saved("03/31", ""))
        assertEquals("not touched, not changed", "3/15/2031", DocDates.saved("3/15/2031", "3/15/2031"))
        assertEquals("unclear stays as typed", "03/04/2027", DocDates.saved(" 03/04/2027 ", null)); assertEquals("", DocDates.saved("", "3/15/2031"))
        for (i in 0..4000 step 37) { val day = d("2024-01-01").plusDays(i.toLong()); assertEquals(Read.On(day), DocDates.read(DocDates.store(day))); assertEquals(Read.On(day), DocDates.read(DocDates.show(day))) }
    }
    @Test fun datesInRunningText() {
        assertEquals(listOf(d("2020-05-01"), d("2030-05-01")), DocDates.find("ISS 05/01/2020 EXP 05/01/2030", dayFirst = false).map { (it.read as Read.On).date })
        assertEquals(d("2030-01-05"), (DocDates.find("05/01/2030", dayFirst = true).single().read as Read.On).date)
        assertTrue("a fraction is not a month", DocDates.find("page 1/12").isEmpty())
    }
}
