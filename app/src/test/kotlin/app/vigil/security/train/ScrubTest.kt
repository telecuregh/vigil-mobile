package app.vigil.security.train

import app.vigil.security.core.FeedbackEntry
import org.junit.Assert.*
import org.junit.Test

class ScrubTest {
    private fun gone(text: String, vararg words: String, people: List<String> = emptyList()): String { val s = Scrub.text(text, people); for (w in words) assertFalse("$w stays in: $s", w.lowercase() in s.lowercase()); return s }

    @Test fun thePersonGoes() {
        gone("Hi Samuel, call me on (413) 555-0123 or write sam.d@example.com. I live at 45 Maple Street, Apt 3", "Samuel", "555", "sam.d", "Maple", "Apt 3")
        gone("Dear Akosua Mensah, your order AB-938271 of \$1,240.50 ships 12/24/2026", "Akosua", "Mensah", "938271", "1,240", "12/24")
        gone("this is Pastor Kwame Boateng. Send GHS 500 to 0244123456", "Kwame", "Boateng", "0244", "500")
        gone("Your code is 482913 and account 12345678", "482913", "12345678")
        gone("Pay to IBAN DE89370400440532013000 or bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq", "DE8937", "bc1qar")
    }
    @Test fun aNameFromTheContactsGoesAnywhere() { gone("Ask Abena about the keys", "Abena", people = listOf("Abena Osei")) }
    @Test fun aTokenInALinkGoesTheSiteStays() {
        val s = gone("Pay your toll: https://ezpass-help.example/pay?token=samuel99&ref=AB12", "samuel99", "token", "AB12"); assertTrue(s, "https://ezpass-help.example/[PATH]" in s)
        gone("see bit.example/x7Kq2", "x7Kq2"); gone("https://samuel:pw@site.example/a", "samuel", "pw@")
    }
    @Test fun whatMakesItAScamStays() {
        val s = Scrub.text("Dear Customer, your account is locked. Send the code to unlock it or pay \$300 in gift cards today.")
        for (w in listOf("Dear Customer", "account is locked", "Send the code", "gift cards today", "[AMOUNT]")) assertTrue("$w not in $s", w in s)
    }
    @Test fun exportHasNoSenderNoRepeatsAndTheLastMark() {
        fun e(l: Int, t: String, s: String = "+14135550199") = FeedbackEntry(1, l, "SMS", s, t, 0f)
        val out = Scrub.export(listOf(e(1, "Pay \$20 now for your parcel"), e(1, "Pay \$35 now for your parcel"), e(1, "Choir practice at 6 on Thursday"), e(0, "Choir practice at 6 on Thursday")))
        assertEquals("1\tPay [AMOUNT] now for your parcel\n0\tChoir practice at 6 on Thursday", out); assertFalse("555" in out)
    }
}
