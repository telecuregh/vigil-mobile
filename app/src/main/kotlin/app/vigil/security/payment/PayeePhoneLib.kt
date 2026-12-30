package app.vigil.security.payment

import com.google.i18n.phonenumbers.PhoneNumberUtil
import java.util.Locale

/**
 * Phone numbers through the libphonenumber library the app already ships (Caller ID uses it too). A number that is
 * valid for [region], or written with its country code, becomes its full international form, so "(212) 555-0147"
 * and "+1 212 555 0147" are one number and a look-alike from another country is not.
 *
 * Anything the library does not accept as a valid number (a local number from another country, a test number) falls
 * back to [PayeePhone.basicKey], which keeps the national digits and compares those.
 */
class LibPhoneNormalizer(region: String) : PhoneNormalizer {
    private val region = region.trim().uppercase(Locale.ROOT)

    override fun key(raw: String): PhoneKey? {
        if (!PayeePhone.looksLikePhone(raw)) return null
        val parsed = runCatching {
            val util = PhoneNumberUtil.getInstance()
            val n = util.parse(raw, region.ifEmpty { "ZZ" })
            if (util.isValidNumber(n)) PhoneKey(util.format(n, PhoneNumberUtil.PhoneNumberFormat.E164), util.getNationalSignificantNumber(n)) else null
        }.getOrNull()
        return parsed ?: PayeePhone.basicKey(raw)
    }

    override fun validE164(raw: String): String? {
        if (!PayeePhone.looksLikePhone(raw)) return null
        return runCatching {
            val util = PhoneNumberUtil.getInstance()
            val n = util.parse(raw, region.ifEmpty { "ZZ" })
            if (util.isValidNumber(n)) util.format(n, PhoneNumberUtil.PhoneNumberFormat.E164) else null
        }.getOrNull()
    }
}
