package app.vigil.security.vault.docs

import org.junit.Assert.*
import org.junit.Test
import java.time.LocalDate

/** The samples are the ones printed in ICAO Doc 9303, parts 4 (passport), 5 (card), 6 (small booklet) and 7 (visa). */
class MrzTest {
    private val today = LocalDate.of(2026, 12, 29)
    private val p1 = "P<UTOERIKSSON<<ANNA<MARIA<<<<<<<<<<<<<<<<<<<"
    private val p2 = "L898902C36UTO7408122F1204159ZE184226B<<<<<10"
    private val c = listOf("I<UTOD231458907<<<<<<<<<<<<<<<", "7408122F1204159UTO<<<<<<<<<<<6", "ERIKSSON<<ANNA<MARIA<<<<<<<<<<")
    private fun read(vararg l: String) = Mrz.read(l.toList(), today)

    private fun anna(r: Mrz.Result?, number: String) {
        r!!
        assertEquals(number, r.number); assertEquals(LocalDate.of(1974, 8, 12), r.birth); assertEquals(LocalDate.of(2012, 4, 15), r.expiry)
        assertEquals("Eriksson", r.surname); assertEquals("Anna Maria", r.given); assertEquals("UTO", r.issuer); assertEquals("UTO", r.nationality)
    }

    @Test fun checkDigits() { assertEquals(3, Mrz.check("520727")); assertEquals(6, Mrz.check("L898902C3")); assertEquals(7, Mrz.check("D23145890")) }

    @Test fun passport() { val r = read("PASSPORT", p1, p2)!!; anna(r, "L898902C3"); assertTrue(r.whole); assertTrue(r.isPassport); assertEquals(Mrz.Format.TD3, r.format) }
    @Test fun card() { val r = read(*c.toTypedArray())!!; anna(r, "D23145890"); assertTrue(r.whole); assertEquals(Mrz.Format.TD1, r.format); assertFalse(r.isPassport) }
    @Test fun smallBooklet() { val r = read("I<UTOERIKSSON<<ANNA<MARIA<<<<<<<<<<<", "D231458907UTO7408122F1204159<<<<<<<6")!!; anna(r, "D23145890"); assertTrue(r.whole); assertEquals(Mrz.Format.TD2, r.format) }
    @Test fun numberLongerThanItsField() {
        val r = read("I<UTOD23145890<7349<<<<<<<<<<<", "3407127M9507122UTO<<<<<<<<<<<2", "STEVENSON<<PETER<JOHN<<<<<<<<<")!!
        assertEquals("D23145890734", r.number); assertEquals("Peter John", r.given)
        assertEquals(LocalDate.of(1934, 7, 12), r.birth); assertTrue(r.whole)
    }
    @Test fun visas() {
        val a = read("V<UTOERIKSSON<<ANNA<MARIA<<<<<<<<<<<<<<<<<<<", "L8988901C4XXX4009078F96121096ZE184226B<<<<<<")!!
        assertEquals(Mrz.Format.VISA_A, a.format); assertEquals("L8988901C", a.number); assertFalse(a.whole)
        assertEquals(LocalDate.of(1940, 9, 7), a.birth)
        val b = read("V<UTOERIKSSON<<ANNA<MARIA<<<<<<<<<<<", "L8988901C4XXX4009078F9612109<<<<<<<<")!!
        assertEquals(Mrz.Format.VISA_B, b.format); assertEquals("L8988901C", b.number)
    }

    @Test fun aWrongCheckDigitGivesNothingForThatField() {
        val r = read(p1, p2.replaceRange(27, 28, "8"))!!   // the expiry date's digit
        assertNull(r.expiry); assertEquals("L898902C3", r.number); assertFalse(r.whole)
        val n = read(p1, p2.replaceRange(9, 10, "7"))!!
        assertNull(n.number); assertNotNull(n.expiry)
        assertNull("two of three wrong is not a machine-readable line", read(p1, p2.replaceRange(9, 10, "7").replaceRange(19, 20, "5")))
    }
    @Test fun aChangedDigitIsNoticedEverywhere() {
        for (i in (0..8) + (13..18) + (21..26)) for (d in '0'..'9') if (p2[i].isDigit() && d != p2[i]) {
            val r = read(p1, p2.replaceRange(i, i + 1, d.toString()))!!
            when (i) { in 0..8 -> assertNotEquals("L89890${d}C3", "L898902C3", r.number); in 13..18 -> assertNull(r.birth); else -> assertNull(r.expiry) }
        }
    }

    @Test fun lookAlikesAreSetRight() {
        anna(read(p1, "L8989O2C36UTO74O8I22F12O4I59ZE184226B<<<<<10"), "L898902C3")
        anna(read("P<UT0ER1K5SON<<ANNA<MAR1A<<<<<<<<<<<<<<<<<<<", p2), "L898902C3")
        anna(read("I<UTOD2314589O7".padEnd(30, '<'), c[1], c[2]), "D23145890")
    }
    @Test fun twoPossibleNumbersAreNotGuessed() {
        // 0 and O, S and 5 swapped so that several repairs satisfy the digit: whatever comes out must satisfy it, or be nothing.
        val r = read(p1, "0S0S0S0S0" + "3" + p2.substring(10))
        r?.number?.let { assertEquals(3, Mrz.check(it.padEnd(9, '<'))) }
    }
    @Test fun fillersLostOrAddedByTheReader() {
        anna(read("P<UTOERIKSSON<<ANNA<MARIA<<<<<<<<<<<<<", "L898902C36UTO7408122F1204159ZE184226B<<<10"), "L898902C3")
        anna(read(p1 + "<<", "L898902C36UTO7408122F1204159ZE184226B<<<<<<<10"), "L898902C3")
        anna(read("I<UTOD231458907<<<<<<<<<<<", "7408122F1204159UTO<<<<<<<<<6", "ERIKSSON<<ANNA<MARIA<<<<"), "D23145890")
        anna(read("P < UTO ERIKSSON « ANNA < MARIA <<<<<<<<<<<<<<<<<<<", p2.chunked(6).joinToString(" ")), "L898902C3")
        anna(read("P<UTOERIKSSON<<ANNA<MARIA<<<<<<<<KKKKKKK", p2), "L898902C3")
    }
    @Test fun onlyTheDataLineIsReadable() { val r = read(p2)!!; assertEquals("L898902C3", r.number); assertEquals("", r.surname) }
    @Test fun yearsTurnAtTheRightPoint() {
        fun line(birth: String, expiry: String) = "L898902C36UTO$birth${Mrz.check(birth)}F$expiry${Mrz.check(expiry)}<<<<<<<<<<<<<<00"
        val r = read(line("260101", "360101"))!!; assertEquals(LocalDate.of(2026, 1, 1), r.birth); assertEquals(LocalDate.of(2036, 1, 1), r.expiry)
        val old = read(line("270101", "991231"))!!; assertEquals(LocalDate.of(1927, 1, 1), old.birth); assertEquals(LocalDate.of(1999, 12, 31), old.expiry)
        assertNull(read(line("261301", "360101"))!!.birth)
    }
    @Test fun ordinaryPrintIsNotMistaken() {
        assertNull(read("THIS AGREEMENT IS MADE ON 01/02/2026 BETWEEN THE PARTIES", "Phone 4135550199 4135550188 01109", "<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<"))
        assertNull(Mrz.read(emptyList(), today))
    }
}
