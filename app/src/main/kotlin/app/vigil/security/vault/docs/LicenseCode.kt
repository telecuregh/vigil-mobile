package app.vigil.security.vault.docs

import java.time.DateTimeException
import java.time.LocalDate

/** The wide barcode on the back of a US or Canadian driver's license or ID card (AAMVA DL/ID Card Design Standard, PDF417). */
object LicenseCode {
    data class Result(val number: String?, val name: String?, val birth: LocalDate?, val expiry: LocalDate?, val address: String?, val state: String?, val isIdCard: Boolean)

    private val ELEMENT = Regex("(?:^|(?<=[\\n\\r\\u001d\\u001e])|(?<=[\\n\\r\\u001e]DL)|(?<=[\\n\\r\\u001e]ID)|(?<=\\d\\d\\d\\dDL)|(?<=\\d\\d\\d\\dID))(D[A-Z]{2})([^\\n\\r\\u001e]*)")
    private val HEAD = Regex("^@[\\s\\S]{0,4}(?:ANSI|AAMVA) ?\\d")

    fun read(text: String): Result? {
        if (!HEAD.containsMatchIn(text)) return null
        val e = HashMap<String, String>()
        for (m in ELEMENT.findAll(text)) m.groupValues[2].trim().takeIf { it.isNotEmpty() && it != "NONE" && it != "unavl" }?.let { e.putIfAbsent(m.groupValues[1], it) }
        if (e["DAQ"] == null && e["DBA"] == null) return null
        fun title(s: String) = s.lowercase().split(' ').filter { it.isNotEmpty() }.joinToString(" ") { w -> w.split('-').joinToString("-") { it.replaceFirstChar(Char::uppercase) } }
        val name = (listOfNotNull(e["DAC"] ?: e["DCT"]?.replace(',', ' '), e["DAD"], e["DCS"] ?: e["DAB"]).joinToString(" ")).takeIf { it.isNotBlank() }?.let(::title)
        val street = e["DAG"]?.let(::title); val zip = e["DAK"]?.filter(Char::isLetterOrDigit)?.let { if (it.length == 9 && it.all(Char::isDigit)) if (it.endsWith("0000")) it.take(5) else it.take(5) + "-" + it.drop(5) else it }
        val address = if (street == null) null else listOfNotNull(street, e["DAI"]?.let(::title), listOfNotNull(e["DAJ"], zip).joinToString(" ").ifBlank { null }).joinToString(", ")
        val canada = e["DCG"] == "CAN"
        return Result(e["DAQ"], name, date(e["DBB"], canada), date(e["DBA"], canada), address, e["DAJ"], Regex("^@[\\s\\S]{0,40}\\dID\\d").containsMatchIn(text))
    }

    /** MMDDYYYY in the US, YYYYMMDD in Canada. The country says which, so there is nothing to guess. */
    private fun date(s: String?, canada: Boolean): LocalDate? {
        val d = s?.filter(Char::isDigit)?.takeIf { it.length == 8 } ?: return null
        return try { if (canada) LocalDate.of(d.take(4).toInt(), d.substring(4, 6).toInt(), d.drop(6).toInt()) else LocalDate.of(d.drop(4).toInt(), d.take(2).toInt(), d.substring(2, 4).toInt()) }
            catch (_: DateTimeException) { null }
    }
}
