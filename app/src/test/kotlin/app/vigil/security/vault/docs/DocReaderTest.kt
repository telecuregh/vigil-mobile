package app.vigil.security.vault.docs

import org.junit.Assert.*
import org.junit.Test
import java.time.LocalDate

class DocReaderTest {
    private val today = LocalDate.of(2026, 12, 29)
    private fun page(vararg l: String) = l.mapIndexed { i, t -> PrintLine(t, 0.1f, i * 0.05f, 0.9f, i * 0.05f + 0.03f) }
    private fun read(vararg l: String) = DocReader.read(listOf(page(*l)), emptyList(), today)
    private fun DocReader.Reading.of(f: String) = suggestions.filter { it.field == f }.map { it.value }

    @Test fun passportPage() {
        val r = read("PASSPORT", "15 MAR 2031", "P<UTOERIKSSON<<ANNA<MARIA<<<<<<<<<<<<<<<<<<<", "L898902C36UTO7408122F1204159ZE184226B<<<<<10")
        assertEquals(DocKind.PASSPORT, r.kind); assertEquals(listOf("2012-04-15"), r.of("expiry")); assertEquals(listOf("L898902C3"), r.of("id_number")); assertEquals(listOf("Anna Maria Eriksson"), r.of("full_name")); assertTrue(r.expired)
        assertEquals(DocReader.Source.CHECKED, r.suggestions.first { it.field == "expiry" }.source); assertEquals("a name has no check digit", DocReader.Source.CODE, r.suggestions.first { it.field == "full_name" }.source)
    }
    @Test fun usLicenseFront() {
        val r = read("MASSACHUSETTS", "DRIVER'S LICENSE", "4a ISS 02/03/2025", "4b EXP 08/31/2030", "4d NUMBER S12345678", "DL S1234 5678")
        assertEquals(DocKind.LICENSE, r.kind); assertEquals(listOf("2030-08-31"), r.of("expiry")); assertEquals(listOf("S1234 5678"), r.of("id_number"))
    }
    @Test fun oneSureDateOnThePageDecidesItsOrder() {
        assertEquals(listOf("2030-03-04"), read("DOB 05/22/1980", "EXP 03/04/2030").of("expiry")); assertEquals(listOf("2030-04-03"), read("DOB 22/05/1980", "EXP 03/04/2030").of("expiry"))
        val open = read("Expires 03/04/2030"); assertEquals(listOf("2030-03-04", "2030-04-03"), open.of("expiry")); assertTrue(open.suggestions.all { it.asks }); assertFalse(open.expired)
        assertEquals("two sure dates that disagree decide nothing", 2, read("DOB 05/22/1980", "ISS 23/06/2020", "EXP 03/04/2030").of("expiry").size)
    }
    @Test fun labelAboveItsDate() = assertEquals(listOf("2031-03-15"), read("Date of expiry / Fecha de caducidad", "15 MAR 2031").of("expiry"))
    @Test fun insuranceCard() {
        val r = read("Blue Example Health Insurance", "Member name: ANA DIAZ", "Member ID: XYZ 123456789", "Group 0042", "RxBIN 012345")
        assertEquals(DocKind.INSURANCE, r.kind); assertEquals(listOf("XYZ 123456789"), r.of("id_number")); assertEquals(listOf("ANA DIAZ"), r.of("full_name")); assertTrue(r.of("expiry").isEmpty())
    }
    @Test fun nothingIsMadeUp() { val r = read("Dear customer,", "thank you for your visit on 05/22/2026.", "Experience matters."); assertTrue(r.suggestions.isEmpty()); assertNull(r.kind); assertTrue(DocReader.read(emptyList(), emptyList(), today).suggestions.isEmpty()) }
    @Test fun piecesOfOneLineAreJoined() {
        val l = listOf(PrintLine("08/31/2030", 0.6f, 0.101f, 0.8f, 0.131f), PrintLine("EXP", 0.4f, 0.1f, 0.5f, 0.13f), PrintLine("next", 0.4f, 0.2f, 0.5f, 0.23f))
        assertEquals(listOf("EXP 08/31/2030", "next"), DocReader.rows(l))
    }

    // ---- The barcode on the back of a license ----------------------------------------------------------------------------------

    private val us = "@\n\u001e\rANSI 636002080002DL00410278ZM03190008DLDAQS12345678\nDCSDIAZ-LOPEZ\nDDEN\nDACANA\nDADMARIA\nDBA08312030\nDBB05221980\nDAG12 OAK ST\nDAISPRINGFIELD\nDAJMA\nDAK011090000  \nDCGUSA\rZMZMA\r"
    @Test fun usBarcode() {
        val r = LicenseCode.read(us)!!
        assertEquals("S12345678", r.number); assertEquals("Ana Maria Diaz-Lopez", r.name); assertEquals(LocalDate.of(2030, 8, 31), r.expiry); assertEquals(LocalDate.of(1980, 5, 22), r.birth); assertEquals("12 Oak St, Springfield, MA 01109", r.address); assertFalse(r.isIdCard)
        val all = DocReader.read(listOf(page("nothing here")), listOf(us), today); assertEquals(DocKind.LICENSE, all.kind); assertEquals(listOf("2030-08-31"), all.of("expiry"))
    }
    @Test fun canadianBarcodeWritesTheYearFirst() {
        val r = LicenseCode.read(us.replace("DCGUSA", "DCGCAN").replace("DBA08312030", "DBA20300405"))!!; assertEquals(LocalDate.of(2030, 4, 5), r.expiry); assertNull("not a date in that order", r.birth)
    }
    @Test fun otherBarcodes() { assertNull(LicenseCode.read("https://example.com")); assertNull(LicenseCode.read("@ANSI 636002")); assertNull(LicenseCode.read("")) }
}
