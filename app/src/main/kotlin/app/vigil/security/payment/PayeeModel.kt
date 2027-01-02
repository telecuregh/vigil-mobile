package app.vigil.security.payment

import kotlinx.serialization.Serializable

/**
 * Trusted payees: the people and businesses this person really pays, the phone numbers they already had for them,
 * and the accounts they have paid before. Everything here stays on the phone.
 *
 * This file is plain Kotlin (no Android) so the rules can be unit-tested on a desktop JVM.
 */

/** Extra checks stay on this long after someone's saved numbers or accounts are edited by hand. */
const val COOLING_OFF_MS = 24 * 60 * 60 * 1000L

/** An open check that nobody acted on is closed after this long, so the list never fills with stale warnings. */
const val CASE_EXPIRES_MS = 7 * 24 * 60 * 60 * 1000L

/** Closed checks are kept this long as a short history, then removed. */
const val CASE_KEEP_MS = 30 * 24 * 60 * 60 * 1000L

enum class Relationship(val label: String) {
    CHILD("My child"), PARENT("My parent"), GRANDCHILD("My grandchild"), GRANDPARENT("My grandparent"),
    SPOUSE("My partner"), SIBLING("My brother or sister"), FAMILY("Other family"), FRIEND("Friend"),
    BOSS("My boss"), LANDLORD("My landlord"), BUSINESS("A business I pay"), OTHER("Someone else");

    companion object { fun of(name: String): Relationship = entries.firstOrNull { it.name == name } ?: OTHER }
}

/** The kinds of place money can be sent to. [what] is how the kind is named in a sentence. */
enum class DestType(val what: String, val inputLabel: String) {
    PHONE_WALLET("phone number for Zelle or mobile money", "Phone number (Zelle, MoMo, M-Pesa)"),
    CASHTAG("Cash App name", "Cash App \$cashtag"),
    HANDLE("Venmo or PayPal name", "Venmo or PayPal username"),
    PAY_EMAIL("payment email", "Email used for PayPal or Zelle"),
    BANK_ACCOUNT("bank account", "Bank account number"),
    IBAN("IBAN", "IBAN"),
    MERCHANT_CODE("till or paybill number", "Till, paybill or merchant number"),
    CRYPTO("crypto wallet", "Crypto wallet address"),
    PAYMENT_LINK("payment link", "Payment link"),
    GIFT_CARD("gift cards", "Gift cards");

    companion object { fun of(name: String): DestType? = entries.firstOrNull { it.name == name } }
}

/**
 * A destination found in a message or typed by the person. [normalized] is the canonical form that gets fingerprinted;
 * it is never stored. [national] is set for phone numbers only (the number without its country code).
 */
data class Destination(
    val type: DestType,
    val shown: String,
    val normalized: String,
    val national: String = "",
    val international: Boolean = false,
    val service: String = "",
) {
    /** The last 4 characters, the only readable part that is ever kept. */
    val last4: String get() = when (type) {
        DestType.GIFT_CARD -> ""
        DestType.PHONE_WALLET -> (national.ifEmpty { normalized }).filter(Char::isDigit).takeLast(4)
        else -> normalized.filter { it.isLetterOrDigit() }.takeLast(4)
    }

    /** "a phone number for Zelle or mobile money ending 4567" */
    fun describe(): String = if (type == DestType.GIFT_CARD) "gift cards" else {
        val article = if (type.what.first().lowercaseChar() in "aeiou") "an" else "a"
        "$article ${type.what} ending $last4"
    }
}

/**
 * A destination on file. Only a keyed fingerprint (HMAC-SHA256), its type and the last 4 characters are kept: the full
 * account, number or address is never written anywhere, so a copy of this store cannot be used to pay or to impersonate.
 */
@Serializable
data class KnownDestination(
    val id: String,
    val type: String,
    /** HMAC of the full normalized destination. For a phone number saved in international form, of the E.164 number. */
    val fp: String,
    /** Phone numbers only: HMAC of the number without its country code, so "+1 555..." and "555..." are the same wallet. */
    val fpNational: String = "",
    /** Phone numbers only: [fp] was made from a full international number. */
    val intl: Boolean = false,
    val last4: String,
    val label: String = "",
    val addedAt: Long,
    /** Set when the destination was added after the person called the saved number and it was confirmed. */
    val verifiedAt: Long = 0,
) {
    fun describe(): String {
        val t = DestType.of(type) ?: DestType.BANK_ACCOUNT
        val base = "${t.what.replaceFirstChar { it.uppercase() }} ending $last4"
        return if (label.isBlank()) base else "$base ($label)"
    }
}

/**
 * One trusted payee. The first block of fields is unchanged from the first version of this store so old files still
 * load; the second block was added with call-back verification and has defaults.
 */
@Serializable
data class TrustedPayee(
    val id: String,
    val name: String,
    /** Old version only: the last 4 digits of an account, typed by hand. Shown, but never treated as proof. */
    val accountHint: String = "",
    val bankLabel: String = "",
    /** Call-back numbers the person already had: full international form when known, otherwise digits as typed. */
    val phones: List<String> = emptyList(),
    val createdAt: Long = 0,
    val notes: String = "",

    val relationship: String = "",
    val destinations: List<KnownDestination> = emptyList(),
    /** When each number that was added by a later edit went in. Numbers not listed here were there from the start. */
    val phoneAddedAt: Map<String, Long> = emptyMap(),
    val updatedAt: Long = 0,
    /** Last time the numbers or accounts were edited by hand. Extra checks run for [COOLING_OFF_MS] after it. */
    val lastChangeAt: Long = 0,
) {
    fun coolingOff(now: Long): Boolean = lastChangeAt > 0 && now - lastChangeAt in 0 until COOLING_OFF_MS
    fun coolingOffLeftMs(now: Long): Long = if (coolingOff(now)) COOLING_OFF_MS - (now - lastChangeAt) else 0

    /**
     * Numbers that are safe to offer for a call-back: everything except numbers added by an edit in the last 24 hours.
     * A scammer who talks someone into "updating" a number must not get the verification call.
     */
    fun callbackPhones(now: Long): List<String> = phones.filter { p -> phoneAddedAt[p]?.let { now - it >= COOLING_OFF_MS } ?: true }
}

/** Old version: a call-back number saved without a payee. Still honored by [PayeeBook.isTrustedPhone]. */
@Serializable
data class TrustedPhone(
    val number: String,
    val label: String,
    val payeeId: String? = null,
    val createdAt: Long = 0,
)

/** What a verification case keeps about a destination from the message: enough to recognize it later, never the full value. */
@Serializable
data class CaseDestination(
    val type: String,
    val fp: String,
    val fpNational: String = "",
    val intl: Boolean = false,
    val last4: String,
    val service: String = "",
) {
    fun describe(): String {
        val t = DestType.of(type) ?: return "an account"
        if (t == DestType.GIFT_CARD) return "gift cards"
        val article = if (t.what.first().lowercaseChar() in "aeiou") "an" else "a"
        return "$article ${t.what} ending $last4"
    }
}

enum class CaseStatus { OPEN, VERIFIED, SCAM, EXPIRED }

/**
 * A verification case: one sender asked for something that should be confirmed by calling the number already saved.
 * It holds the reasons and the quoted words that triggered it, not the whole message.
 */
@Serializable
data class VerificationCase(
    val id: String,
    val openedAt: Long,
    val updatedAt: Long,
    /** [PayeeRules.Type] name. */
    val type: String,
    /** True when the case was serious enough to notify (High risk); false when it is only listed to check. */
    val alert: Boolean,
    val channel: String,
    val sender: String,
    val senderKey: String,
    val senderIsPhone: Boolean = false,
    val senderKnown: Boolean = false,
    val payeeId: String? = null,
    val candidatePayeeIds: List<String> = emptyList(),
    /** Who the sender says they are, in plain words: "your child", "Kofi", "your landlord". */
    val who: String = "",
    val title: String,
    val action: String = "",
    val reasons: List<String> = emptyList(),
    val quotes: List<String> = emptyList(),
    val destinations: List<CaseDestination> = emptyList(),
    val numberChange: Boolean = false,
    val status: String = CaseStatus.OPEN.name,
    val closedAt: Long = 0,
    val asks: Int = 1,
    val notified: Boolean = false,
    /** Keyed hashes of the messages already counted, so the same text seen twice (SMS and its notification) is one ask. */
    val seen: List<String> = emptyList(),
    /**
     * Ids of the activity-log entries written for this case. When the person confirms the request was real, those
     * entries are what an attack story has to let go of.
     */
    val eventIds: List<Long> = emptyList(),
    val channels: List<String> = emptyList(),
    val manual: Boolean = false,
    val callbacks: List<CallbackReceipt> = emptyList(),
) {
    val open: Boolean get() = status == CaseStatus.OPEN.name
}

/**
 * What one sender said recently, remembered for 48 hours: that they asked for money (to notice repeated asks), and,
 * for a sender this phone does not know, who they said they were. A scam often arrives in two texts: "Hi mom, it's
 * me" first and "can you send $300" later. The message itself is not kept, only keyed fingerprints and the few
 * words of the claim.
 */
@Serializable
data class PayAsk(
    val at: Long,
    val senderKey: String,
    /** Fingerprints of destinations in the ask that were not on file. */
    val newFps: List<String> = emptyList(),
    /** True when the ask named somewhere to pay that is not on file (or gift cards / crypto). */
    val risky: Boolean = false,
    val msg: String = "",
    /** [PayeeRules.Role] name the sender claimed, or empty. Only recorded for senders this phone does not know. */
    val claimRole: String = "",
    val claimName: String = "",
    val claimWords: String = "",
    val claimOnBehalf: Boolean = false,
    /** The sender said their number or phone changed. */
    val numberChange: Boolean = false,
)

/** The family safe word is never stored: only a salted, slow hash of it. */
@Serializable
data class SafeWord(val salt: String, val hash: String, val rounds: Int)

/** The whole encrypted store. A file from the first version has only [payees] and [phones]. */
@Serializable
internal data class PayeeStore(
    val version: Int = 1,
    val payees: List<TrustedPayee> = emptyList(),
    val phones: List<TrustedPhone> = emptyList(),
    val hmacKey: String = "",
    val cases: List<VerificationCase> = emptyList(),
    val asks: List<PayAsk> = emptyList(),
    val safeWord: SafeWord? = null,
)

// ---------------------------------------------------------------------------------------------------------------------
// Phone numbers
// ---------------------------------------------------------------------------------------------------------------------

/**
 * A phone number in the two forms used for matching. [e164] is "+" and digits when the country is known, else empty.
 * [national] is the number without country code or leading trunk zero.
 */
data class PhoneKey(val e164: String, val national: String) {
    val international: Boolean get() = e164.isNotEmpty()
    /** Digits for an event tag: the full international digits when known. */
    val digits: String get() = if (e164.isNotEmpty()) e164.drop(1) else national
}

fun interface PhoneNormalizer {
    fun key(raw: String): PhoneKey?

    /**
     * [raw] in full international form ("+" and digits), only when a numbering-plan check says it is a real number.
     * Unlike [key] this never falls back to a guess. The library-free normalizer cannot check a numbering plan, so it
     * answers null.
     */
    fun validE164(raw: String): String? = null
}

object PayeePhone {
    private val SHAPE = Regex("""\+?[\d\s().\-/]{7,24}""")

    /** Country calling codes with 2 digits. Codes starting with 1 or 7 have 1 digit; every other code has 3. */
    private val TWO_DIGIT = setOf(20, 27, 30, 31, 32, 33, 34, 36, 39, 40, 41, 43, 44, 45, 46, 47, 48, 49, 51, 52, 53, 54, 55,
        56, 57, 58, 60, 61, 62, 63, 64, 65, 66, 81, 82, 84, 86, 90, 91, 92, 93, 94, 95, 98)

    fun looksLikePhone(s: String): Boolean {
        val t = s.trim()
        return SHAPE.matches(t) && t.count(Char::isDigit) in 7..15
    }

    /** Length of the country calling code at the start of international digits (ITU numbering plan). */
    internal fun callingCodeLength(digits: String): Int = when {
        digits.startsWith("1") || digits.startsWith("7") -> 1
        digits.length >= 2 && digits.take(2).toInt() in TWO_DIGIT -> 2
        else -> 3
    }

    /**
     * Library-free normalization. An international number ("+233 24 123 4567", "00233...") gives both forms. A local
     * number gives only [PhoneKey.national]: its country is unknown, so it is compared without one.
     */
    fun basicKey(raw: String): PhoneKey? {
        val t = raw.trim()
        if (!looksLikePhone(t)) return null
        val digits = t.filter(Char::isDigit)
        val intl = when {
            t.startsWith("+") -> digits
            digits.startsWith("00") && digits.length >= 10 -> digits.drop(2)
            // North America often writes the country code without "+": 1 555 123 4567.
            digits.length == 11 && digits.startsWith("1") -> digits
            else -> null
        }
        if (intl != null) {
            if (intl.length !in 8..15) return null
            val cc = callingCodeLength(intl)
            val code = intl.take(cc)
            // "+44 (0) 7700 900123": the zero in brackets is not dialed from abroad. Italy (+39) is the one plan that keeps it.
            val rest = intl.drop(cc)
            val national = if (code != "39" && rest.startsWith("0")) rest.drop(1) else rest
            if (national.length < 6) return null
            return PhoneKey("+$code$national", national)
        }
        val national = if (digits.startsWith("0")) digits.drop(1) else digits
        return if (national.length < 6) null else PhoneKey("", national)
    }

    val basic = PhoneNormalizer { basicKey(it) }

    /**
     * Two numbers are the same when their international forms are equal. If either was written without a country
     * code, the national numbers are compared instead (so "+1 555 123 4567" matches "(555) 123-4567").
     */
    fun same(a: PhoneKey?, b: PhoneKey?): Boolean {
        if (a == null || b == null) return false
        return if (a.international && b.international) a.e164 == b.e164
        else a.national.length >= 7 && a.national == b.national
    }
}
