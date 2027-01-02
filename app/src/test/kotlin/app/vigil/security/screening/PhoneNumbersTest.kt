package app.vigil.security.screening

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class PhoneNumbersTest {
    @Test fun blockUsesOriginalNumberAndSkipsOptionalChecks() {
        listOf("DEAL24", "Bank 1234567", "72727", "555+12345", "911").forEach {
            assertEquals(false, PhoneNumbers.canBlock(it))
        }
        assertTrue(PhoneNumbers.canBlock("+1 (212) 555-0147"))
        assertEquals(LocalCall.Blocked, localCall(true) { error("Should not query contacts") })
    }

    private val none: (String) -> Boolean = { false }

    @Test fun `a national number is completed with the phone's country, not as a US one`() {
        assertEquals("+919876543210", PhoneNumbers.normalize("98765 43210", listOf("IN")))
        assertEquals("+233244123456", PhoneNumbers.normalize("024 412 3456", listOf("GH")))
        assertEquals("+12125550147", PhoneNumbers.normalize("(212) 555-0147", listOf("US")))
        assertEquals("+12125550147", PhoneNumbers.normalize("1 212 555 0147", listOf("US")))
    }

    @Test fun `without a country the digits stay as they are`() {
        assertEquals("9876543210", PhoneNumbers.normalize("9876543210", emptyList()))
    }

    @Test fun `the network's country is used when the SIM's does not fit`() {
        assertEquals("+447700900123", PhoneNumbers.normalize("07700 900123", listOf("US", "GB")))
    }

    @Test fun `international numbers and short codes are left alone`() {
        assertEquals("+18765550123", PhoneNumbers.normalize("+1 876 555 0123", listOf("IN")))
        assertEquals("233244123456".let { "+$it" }, PhoneNumbers.normalize("233244123456", listOf("US")))
        for (code in listOf("911", "72727", "262966")) assertEquals(code, PhoneNumbers.normalize(code, listOf("US", "DE")))
        assertEquals("", PhoneNumbers.normalize(null, listOf("US")))
    }

    @Test fun `block list entries written by older versions are still found`() {
        assertEquals("+19876543210", PhoneNumbers.usForm("98765 43210"))
    }

    @Test fun `a listed prefix alone adds no risk`() {
        for ((number, prefix) in listOf("+18765550123" to "+1876", "+231770123456" to "+231", "+381601234567" to "+381", "+448700123456" to "+44870")) {
            val note = PhoneNumbers.prefixNote(number, prefix, "wangiri", listOf("US"), none)
            assertNotNull(number, note)
            assertEquals(number, 0f, PhoneNumbers.prefixRisk(note, oneRingMissed = false), 0f)
        }
    }

    @Test fun `a one-ring missed call plus the prefix reaches the alert level, and a one-ring call alone does not count here`() {
        val note = PhoneNumbers.prefixNote("+18765550123", "+1876", "wangiri", listOf("US"), none)
        assertTrue(PhoneNumbers.prefixRisk(note, oneRingMissed = true) >= 0.3f)
        assertEquals(0f, PhoneNumbers.prefixRisk(null, oneRingMissed = true), 0f)
    }

    @Test fun `no note for places the person lives in or has contacts in`() {
        assertNull(PhoneNumbers.prefixNote("+18765550123", "+1876", "wangiri", listOf("JM"), none))
        assertNull(PhoneNumbers.prefixNote("+18765550123", "+1876", "wangiri", listOf("US")) { it == "+1876" })
        assertNotNull(PhoneNumbers.prefixNote("+18765550123", "+1876", "wangiri", listOf("US")) { it == "+1809" })
        // Premium numbers cost money at home too.
        assertNotNull(PhoneNumbers.prefixNote("+449012345678", "+4490", "premium", listOf("GB"), none))
    }

    @Test fun `the note names the country in plain words`() {
        assertTrue(PhoneNumbers.prefixNote("+18765550123", "+1876", "wangiri", listOf("US"), none)!!.text.startsWith("This number is from Jamaica."))
        assertTrue("+881" in PhoneNumbers.prefixNote("+881612345678", "+881", "satellite", listOf("US"), none)!!.text)
    }
}
