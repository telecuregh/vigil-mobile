package app.vigil.security.safeshare

import app.vigil.security.safeshare.PrivateKind.*
import org.junit.Assert.*
import org.junit.Test

/** Every number here is made up or a published test number. */
class SafeRulesTest {
    companion object {
        /** Words where a reader would put them: letters 10 wide and 20 high, rows 30 apart. Three spaces or more start another block. */
        fun page(vararg rows: String): List<SafeWord> {
            var line = 0
            return rows.flatMapIndexed { r, row -> Regex("\\S+(?: {1,2}\\S+)*").findAll(row).flatMap { block -> val l = line++
                Regex("\\S+").findAll(block.value).map { w -> val x = (block.range.first + w.range.first) * 10f; SafeWord(w.value, Area(x, r * 30f, x + w.value.length * 10f, r * 30f + 20), l) } }.toList() }
        }
    }
    private fun find(vararg rows: String) = SafeRules.find(page(*rows))
    private fun on(kind: PrivateKind, vararg rows: String) = find(*rows).filter { it.kind == kind && it.on }.map { it.text }
    private fun yes(kind: PrivateKind, vararg rows: String) = assertTrue("$kind not found in ${rows.toList()}: ${find(*rows)}", on(kind, *rows).isNotEmpty())
    private fun sure(kind: PrivateKind, vararg rows: String) = assertTrue("$kind not sure in ${rows.toList()}: ${find(*rows)}", find(*rows).any { it.kind == kind && it.sure && it.on })
    /** Nothing is covered unless the person turns it on. */
    private fun nothing(vararg rows: String) = assertEquals(rows.toList().toString(), emptyList<Finding>(), find(*rows).filter { it.on })

    @Test fun cardNumbers() {
        for (c in listOf("4111 1111 1111 1111", "4111-1111-1111-1111", "4111111111111111", "5555 5555 5555 4444", "3782 822463 10005", "378282246310005", "6011 1111 1111 1117",
            "3056 930902 5904", "3530 1113 3330 0000", "2223 0031 2200 3222", "Card:4111111111111111")) sure(CARD, c)
        assertEquals(1, find("4111 1111 1111 1111").single().areas.size)
    }
    @Test fun cardNumbersInPieces() {
        sure(CARD, "4111 1111", "1111 1111")
        sure(CARD, "4111", "1111", "1111", "1111")
        assertEquals(4, find("4111", "1111", "1111", "1111").single { it.kind == CARD }.areas.size)
        sure(CARD, "5555   5555   5555   4444")
        assertTrue(find("4111 1111 1111 1111 123").any { it.kind == CARD && it.text == "4111 1111 1111 1111" })
    }
    @Test fun cardNumbersMisread() {
        sure(CARD, "4lll 1111 11I1 1111"); sure(CARD, "4111 1111 1111 111l"); sure(CARD, "6O11 1111 1111 1117"); sure(CARD, "SS55 5555 5555 4444")
        // One digit read wrong: the check digit no longer fits, and it is still covered.
        yes(CARD, "4111 1111 1111 1171"); assertFalse(find("4111 1111 1111 1171").single().sure)
    }
    @Test fun cardDateAndCode() {
        val f = find("4111 1111 1111 1111", "VALID THRU 09/27", "CVV 123")
        assertEquals(setOf("09/27", "123"), f.filter { it.kind == CARD_DETAIL }.map { it.text }.toSet())
        nothing("Lesson 09/27 starts at noon")
    }
    @Test fun otherLongNumbersAreNotCards() {
        nothing("Tracking 9400 1000 0000 0000 0000 00"); nothing("Order 4111111111111112"); nothing("Total 1234567890123"); nothing("Population 331 449 281 people")
        assertFalse(find("Tracking number 4111111111111111").any { it.kind == CARD && it.on })
    }

    @Test fun taxNumbers() {
        sure(TAX, "123-45-6789"); sure(TAX, "SSN: 123456789"); sure(TAX, "Social Security Number 123 45 6789"); sure(TAX, "SSN:123-45-6789"); sure(TAX, "ITIN 912-72-1234")
        sure(TAX, "SSN I23-4S-67B9"); sure(TAX, "123 - 45 - 6789"); sure(TAX, "EIN 12-3456789"); sure(TAX, "Your social security number", "123-45-6789"); sure(TAX, "SSN", "123456789")
        sure(TAX, "Social security no.        Name", "123 45 6789                Jane")
    }
    @Test fun notTaxNumbers() { nothing("000-12-3456"); nothing("666-12-3456"); nothing("123-00-4567"); nothing("123-45-0000"); nothing("Part 123456789"); nothing("2024-12-2900") }

    @Test fun bankNumbers() {
        sure(BANK, "Routing number: 021000021"); sure(BANK, "ABA 011401533"); sure(BANK, "Account No. 000123456789"); sure(BANK, "Acct # 1234-567-890")
        sure(BANK, "PAY TO THE ORDER OF Jane", "|:021000021|: 000123456789"); sure(BANK, "Account number   Routing number", "0001234567       021000021")
        assertEquals(2, on(BANK, "Account number   Routing number", "0001234567       021000021").size)
        nothing("021000022 and 000123456789"); nothing("My account is fine"); nothing("Account manager 12")
    }
    @Test fun ibans() { sure(BANK, "GB82 WEST 1234 5698 7654 32"); sure(BANK, "DE89370400440532013000"); sure(BANK, "IBAN DE89 3704 0044 0532 0130 00 Berlin"); sure(BANK, "IBAN: FR14 2004 1010 0505 0001 3M02 606"); nothing("DE88370400440532013000") }

    @Test fun passportsAndLicenses() {
        sure(PASSPORT, "Passport No. 512345678"); sure(PASSPORT, "Passport number", "A12345678"); sure(PASSPORT, "Passport No   Nationality", "C01234567     USA")
        nothing("Bring your passport on day 3"); nothing("My passport expires in 2030")
        sure(LICENSE, "DL S12345678"); sure(LICENSE, "Driver's License Number: F255-921-94-120-0"); sure(LICENSE, "4d DLN 123 456 789"); sure(LICENSE, "LIC. NO. D1234567")
        yes(LICENSE, "MASSACHUSETTS", "DRIVER'S LICENSE", "S12345678"); nothing("A driver's license is needed at 16"); nothing("Licensed in 2012")
    }
    @Test fun codeLinesOfPassports() {
        val f = find("P<USADOE<<JANE<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<", "5123456784USA9001014F3001012<<<<<<<<<<<<<<04")
        assertEquals(2, f.count { it.kind == ID_LINES && it.sure })
        sure(ID_LINES, "P<USADOE«JANE < < < < < < < < < < < <"); sure(ID_LINES, "I<UTOD231458907<<<<<<<<<<<<<<<", "7408122F1204159UTO<<<<<<<<<<<6", "ERIKSSON<<ANNA<MARIA<<<<<<<<<<")
        nothing("THIS IS A LONG TITLE IN CAPITALS")
    }
    @Test fun otherIds() {
        sure(ID, "GHA-123456789-0"); sure(ID, "Member ID: XGH4T12K9"); sure(ID, "Policy number 88-1234-567"); sure(ID, "SIN 046 454 286"); sure(ID, "1EG4-TE5-MK73"); sure(ID, "NI number QQ 12 34 56 C")
        yes(ID, "AB 12 34 56 C"); sure(VEHICLE, "1M8GDM9AXKP042788"); nothing("1M8GDM9A1KP042788"); nothing("ID card needed"); nothing("GB 12 34 56 C")
    }

    @Test fun emails() {
        sure(EMAIL, "jane.doe@gmail.com"); sure(EMAIL, "Email: jane @ gmail.com"); sure(EMAIL, "jane@mail. example.org"); nothing("support@bank.com"); nothing("Meet @ noon"); nothing("no-reply@shop.com")
    }
    @Test fun phones() {
        for (p in listOf("(413) 555-0199", "413-555-0199", "413.555.0199", "+1 413 555 0199", "+233 24 412 3456", "+44 7700 900123", "Tel: 024 412 3456", "Phone: 4135550199", "Call 413 555 0199")) sure(PHONE, p)
        yes(PHONE, "413 555 0199"); nothing("Call 1-800-555-0199"); nothing("4135550199"); nothing("Call 911"); nothing("10.0.0.138"); nothing("2024-10-1512"); nothing("Score 113-120")
    }
    @Test fun addresses() {
        sure(ADDRESS, "Jane Doe", "123 Main St Apt 4B", "Springfield, MA 01109"); sure(ADDRESS, "P.O. Box 123"); sure(ADDRESS, "Springfield, MA 01109-1234"); yes(ADDRESS, "45 N. Oak Avenue"); yes(ADDRESS, "1600 PENNSYLVANIA AVE NW")
        yes(ADDRESS, "5 Elm Ct, Unit 3"); yes(ADDRESS, "123 5th Ave"); yes(ADDRESS, "Address: House 12, Ring Road East"); yes(ADDRESS, "Calle Mayor 12"); sure(ADDRESS, "ZIP code 01109"); yes(ADDRESS, "10 Downing Street", "London SW1A 2AA")
        assertEquals(2, on(ADDRESS, "Ship to:          Bill to:", "12 Main St        99 Oak Ave").size)
        nothing("24 Hours Drive Thru"); nothing("5 days on the way"); nothing("Chapter 3 The Road"); nothing("I saw 2 dogs"); nothing("Error 40410 in module")
    }
    @Test fun birthDates() {
        for (d in listOf("DOB 01/02/1990", "DOB:01/02/1990", "3 DOB 01-02-1990", "Date of birth: January 2, 1990", "Born 2 Jan 1990", "Birthday 1990-01-02", "Fecha de nacimiento 02/01/1990")) sure(BIRTH, d)
        sure(BIRTH, "Date of birth", "01/02/1990"); nothing("Invoice date 01/02/2024"); nothing("Due January 2, 2024")
    }
    @Test fun codesAndPasswords() {
        assertEquals(listOf("482913"), on(SECRET, "Your verification code is 482913")); assertEquals(listOf("482913"), on(SECRET, "482913 is your Google code"))
        assertEquals(listOf("G-482913"), on(SECRET, "G-482913 is your verification code")); assertEquals(listOf("hunter2!"), on(SECRET, "Password: hunter2!")); assertEquals(listOf("Blue42Sky"), on(SECRET, "Wi-Fi password is Blue42Sky"))
        sure(SECRET, "OTP 4821"); sure(SECRET, "PIN: 4821"); sure(SECRET, "Your code is: 123 456"); yes(SECRET, "Password", "x9$" + "kQ2v")
        nothing("Password is required"); nothing("It passes through the gate"); nothing("The password is saved on this phone"); sure(SECRET, "My password is sunshine"); nothing("Zip code is 7 letters"); nothing("The password must have 8 letters"); nothing("Promo code is 20252025"); nothing("Error code: 50012")
    }
    @Test fun keys() {
        // Put together here so that no scanner takes this file for a leak.
        sure(KEY, "sk" + "-proj1234567890abcdefghij"); sure(KEY, "AKIA" + "IOSFODNN7EXAMPLE"); sure(KEY, "ghp" + "_1234567890abcdefghijABCDEFGHIJ123456"); sure(KEY, "api_key = 9f8e7d6c5b4a39281706")
        val pem = find("-----BEGIN PRIVATE KEY-----", "MIIEvQIBADANBgkqhkiG9w0BAQEFAASC", "BKcwggSjAgEAAoIBAQC7VJTUt9Us8cKj", "-----END PRIVATE KEY-----", "Thank you")
        assertEquals(4, pem.single { it.kind == KEY }.areas.size)
        val long = find("AIza" + "SyA1234567890abcdefghijklmnopqrstu", "vwx1234567890abc", "Thank you"); assertEquals(2, long.single { it.kind == KEY }.areas.size)
        nothing("The key to success"); nothing("Access key at the desk")
    }
    @Test fun recoveryPhrases() {
        sure(KEY, "Recovery phrase", "ocean table river candle monkey velvet", "puzzle garden silver rocket winter lemon")
        assertEquals(12, on(KEY, "Your seed phrase", "1. ocean   2. table   3. river", "4. candle   5. monkey   6. velvet", "7. puzzle   8. garden   9. silver", "10. rocket   11. winter   12. lemon").size)
        yes(KEY, "1 ocean", "2 table", "3 river", "4 candle", "5 monkey", "6 velvet", "7 puzzle", "8 garden", "9 silver", "10 rocket", "11 winter", "12 lemon")
        nothing("we went down the long road and then came back home again with the dog")
    }
    @Test fun namesAndBookings() {
        assertEquals(listOf("Jane Doe"), on(NAME, "Name: Jane Doe")); yes(NAME, "Patient Name: Jane Doe"); yes(NAME, "Ship to:", "Jane Doe"); assertFalse(find("Name: Jane Doe").single().sure)
        yes(BOOKING, "Confirmation code: QX7T9P"); nothing("What is your name?"); nothing("The name of the dog")
        sure(PLACE, "42.10148, -72.58981"); nothing("Version 1.2.3, build 42.1")
    }
    @Test fun placesAsMapAppsShowThem() {
        for (p in listOf("42°06'05.3\"N 72°35'23.3\"W", "42° 6′ 5″ N, 72° 35′ 23″ W", "42º06'05.3''N 72º35'23.3''O", "42.1015° N, 72.5898° W", "Lat: 42.101, Lng: -72.589", "42*06'05.3\"N 72*35'23.3\"W")) sure(PLACE, p)
        sure(PLACE, "42°06'05.3\"N", "72°35'23.3\"W"); yes(PLACE, "87JF+2R Springfield")
        nothing("Turn 90° N of here"); nothing("It was 42° today, 72° tomorrow"); nothing("She is 5'10\" and he is 6'2\""); nothing("2345+67 = 2412"); nothing("C++ and A4+"); nothing("Lat pulldown 42.5")
    }
    @Test fun alienNumbers() {
        for (p in listOf("A# 123-456-789", "A# 123456789", "A#: A123-456-789", "A-Number 123-456-789", "USCIS# 123-456-789", "Alien Registration Number 123456789", "Número de extranjero: A123-456-789", "A123-456-789")) sure(ID, p)
        yes(ID, "A123456789"); nothing("Unit A #12"); nothing("Plan A # 3"); nothing("A 100 200 people")
    }
    @Test fun labelsAfterTheValue() {
        for (p in listOf("123456789 is my SSN", "123 45 6789 is my social", "123456789 (SSN)", "Hi, 123456789 is my social security number.", "123456789 es mi número de seguro social", "123456789 es mi seguro social")) sure(TAX, p)
        sure(BANK, "000123456789 is my account number"); sure(BANK, "021000021 is the routing number"); sure(BANK, "000123456789 es mi número de cuenta"); sure(PASSPORT, "C01234567 is my passport number"); sure(LICENSE, "S12345678 is my driver's license number")
        sure(PHONE, "4135550199 is my cell"); sure(PHONE, "4135550199 es mi celular"); sure(BIRTH, "January 2, 1990 is my birthday"); sure(SECRET, "4821 is my PIN"); sure(SECRET, "482913 es su código de verificación"); sure(SECRET, "Blue42Sky is our wifi password")
        nothing("20000 is the account minimum"); nothing("123456789 people have an SSN"); nothing("1990 is the passport year"); nothing("Sunshine is my password hint"); nothing("250000 is the social budget"); nothing("What is my SSN")
        assertEquals(listOf("000123456789"), on(BANK, "Account 000123456789   Routing pending"))
    }
    @Test fun spanishLabels() {
        sure(BANK, "Número de cuenta: 000123456789"); sure(BANK, "Número de ruta: 021000021"); sure(ID, "Cédula 12345678"); sure(ID, "Póliza número 88-1234-567"); sure(ID, "Número de miembro 48213377"); sure(PASSPORT, "Pasaporte número A12345678")
        sure(BIRTH, "Fecha de nacimiento: 2 de enero de 1990"); sure(BIRTH, "Nació el 02/01/1990"); sure(TAX, "Seguro social número 123456789"); nothing("La ruta 66 es larga"); nothing("La reunión es el 2 de enero de 2027")
    }
    @Test fun lastDigitsAreOnlySuggested() { val f = find("Visa ending in 1234").single(); assertEquals(LAST_DIGITS, f.kind); assertFalse(f.on); assertEquals(LAST_DIGITS, find("**** **** **** 1234").single().kind) }

    @Test fun ordinaryPagesStayClear() {
        nothing("Quarterly report 2024", "Revenue grew 12.5% to $4,200,000", "Page 3 of 12", "See chapter 4 for details.", "Meeting on 12/03/2024 at 10:30 AM")
        nothing("Milk 2.49", "Bread 3.99", "TOTAL 6.48", "Thank you for shopping"); nothing("Add 2 cups of flour and bake 45 min at 350")
        assertEquals(emptyList<Finding>(), SafeRules.find(emptyList()))
    }
    /** Read by a real text reader from tilted, blurred pictures of made-up documents: glued labels, $ for S, letters for <. */
    @Test fun asReadersReallyReadThem() {
        val license = arrayOf("DRIVER'S LICENSE", "4d NUMBER", "$12345678", "3DOB   01/02/1990", "1 DOE", "2 JANE MARIE", "8 123 MAIN ST APT 4B", "SPRINGFIELD, MA 01109")
        assertEquals(listOf("$12345678"), on(LICENSE, *license)); assertEquals(listOf("01/02/1990"), on(BIRTH, *license)); assertEquals(2, on(NAME, *license).size); assertEquals(2, on(ADDRESS, *license).size)
        sure(ID_LINES, "P<USADOE<<JANE<<<<<<<cccceccccecccccccecccc<")
        assertEquals(listOf("JANE DOE"), on(NAME, "EXAMPLE BANK", "4111 1111 1111 1111", "VALID THRU 09/29", "JANE DOE")); assertEquals(listOf("Jane Doe"), on(NAME, "First Example Bank", "Jane Doe", "45 Oak Avenue"))
    }
    /** Three degrees askew, a value on the right is as high as the label one row up on the left. */
    @Test fun aTiltedPage() {
        val g = SafeRules.find(page("Total for this month is           $5", "Account number          000123456789", "Routing number          021000021").map { w -> val d = -.055f * w.area.midX; w.copy(area = w.area.copy(top = w.area.top + d, bottom = w.area.bottom + d)) })
        assertEquals(setOf("000123456789", "021000021"), g.filter { it.kind == BANK && it.on }.map { it.text }.toSet())
    }
    /** A page read sideways has its lines as columns; the reader's own order still finds things. */
    @Test fun sidewaysText() {
        val w = listOf("SSN:", "123-45-6789").mapIndexed { i, t -> SafeWord(t, Area(100f, 100f + i * 60, 120f, 150f + i * 60), 0) }
        assertTrue(SafeRules.find(w).any { it.kind == TAX && it.on })
        val card = listOf("4111", "1111", "1111", "1111").mapIndexed { i, t -> SafeWord(t, Area(100f, 400f - i * 60, 120f, 450f - i * 60), 0) }
        assertTrue(SafeRules.find(card).any { it.kind == CARD && it.on })
    }

    @Test fun checkDigits() {
        assertTrue(SafeRules.luhn("4111111111111111")); assertFalse(SafeRules.luhn("4111111111111112")); assertFalse(SafeRules.luhn("0000000000000000"))
        assertTrue(SafeRules.routing("021000021")); assertFalse(SafeRules.routing("021000022")); assertFalse(SafeRules.routing("990000000"))
        assertEquals("1015820", SafeRules.digits("lOIS B2-0"))
    }

    @Test fun codesByWhatTheyHold() {
        fun f(t: String, product: Boolean = false) = SafeRules.find(emptyList(), listOf(CodeSpot(t, product, Area(0f, 0f, 9f, 9f)))).single()
        assertFalse(f("https://example.com/menu").on); assertTrue(f("https://example.com/ticket?id=93882").on); assertTrue(f("WIFI:T:WPA;S:Home;P:secret;;").on); assertTrue(f("M1DOE/JANE EABC123 BOSJFKAA").on); assertFalse(f("036000291452", true).on)
    }
}
