package app.vigil.security.screening

import com.google.i18n.phonenumbers.PhoneNumberUtil
import java.util.Locale

/**
 * Phone numbers in international form, read with the country of the SIM or network (never a guessed one), and what a
 * country prefix may and may not say about a caller. No Android here, so all of it is unit tested.
 */
object PhoneNumbers {
    /** Validate the original entry before normalization can turn a sender label into a number. */
    fun canBlock(raw: String): Boolean {
        val input = raw.trim()
        return input.count { it in '0'..'9' } in 7..15 &&
            input.removePrefix("+").all { it in "0123456789 ().-" }
    }

    /**
     * [raw] as "+" and digits. [regions] are ISO country codes, best guess first (SIM, then network). A number without a
     * country code is only completed when one of them fits; otherwise its digits are kept as they are, because a wrong
     * country would turn it into someone else's number. Short codes stay short.
     */
    fun normalize(raw: String?, regions: List<String>): String {
        if (raw.isNullOrBlank()) return ""
        val digits = raw.filter { it.isDigit() || it == '+' }
        if (digits.startsWith("+") || digits.length <= 6) return digits
        val util = PhoneNumberUtil.getInstance()
        val parsed = regions.mapNotNull { r -> runCatching { util.parse(digits, r) }.getOrNull() }
        val n = parsed.firstOrNull { util.isValidNumber(it) }
            // Some networks deliver a foreign caller's full number without the "+".
            ?: digits.takeIf { it.length > 10 }?.let { d -> runCatching { util.parse("+$d", "ZZ") }.getOrNull() }?.takeIf { util.isValidNumber(it) }
            ?: parsed.firstOrNull { util.isPossibleNumberWithReason(it) == PhoneNumberUtil.ValidationResult.IS_POSSIBLE }
            ?: return digits
        return util.format(n, PhoneNumberUtil.PhoneNumberFormat.E164)
    }

    /** How versions up to 2.3.0 wrote a number: as a US one. Only used to still recognize block list entries saved then. */
    fun usForm(raw: String?): String {
        val digits = raw.orEmpty().filter { it.isDigit() || it == '+' }
        return when {
            digits.startsWith("+") -> digits
            digits.length == 10 -> "+1$digits"
            digits.length > 10 -> "+$digits"
            else -> digits
        }
    }

    /** The country a number belongs to, or null for satellite and other numbers that belong to none. */
    fun countryOf(e164: String): String? = runCatching {
        val util = PhoneNumberUtil.getInstance()
        util.getRegionCodeForNumber(util.parse(e164, "ZZ")).takeIf { it != PhoneNumberUtil.REGION_CODE_FOR_NON_GEO_ENTITY }
    }.getOrNull()

    /** A prefix from the call-back fraud list that fits a caller. */
    data class PrefixNote(val prefix: String, val text: String)

    /**
     * The note for a number whose [prefix] is on the call-back fraud list, or null when it says nothing about this
     * caller: the phone is from that country itself, or the person has contacts there ([hasContactsIn]). Premium-rate
     * numbers cost money from anywhere, so living there does not clear those.
     */
    fun prefixNote(e164: String, prefix: String, category: String, regions: List<String>, hasContactsIn: (String) -> Boolean): PrefixNote? {
        val country = countryOf(e164)
        if (category != "premium" && country != null && regions.any { it.equals(country, ignoreCase = true) }) return null
        if (hasContactsIn(prefix)) return null
        val place = country?.let { Locale("", it).getDisplayCountry(Locale.US) }?.takeIf { it.isNotBlank() }
        val text = when {
            category == "premium" -> "This looks like a premium-rate number ($prefix). Calling it back can cost a lot."
            place != null -> "This number is from $place. Some one-ring scams use numbers from there, so don't call back a missed call you weren't expecting."
            else -> "This is a satellite or special international number ($prefix). Calling it back can cost a lot."
        }
        return PrefixNote(prefix, text)
    }

    /**
     * What a listed prefix adds to a caller's risk. Alone it adds nothing: most people calling from any country are not
     * scammers. Only together with the bait itself, a missed call that rang very briefly, is it worth an alert.
     */
    fun prefixRisk(note: PrefixNote?, oneRingMissed: Boolean): Float = if (note != null && oneRingMissed) 0.5f else 0f
}
