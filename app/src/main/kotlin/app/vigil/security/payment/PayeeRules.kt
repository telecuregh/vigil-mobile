package app.vigil.security.payment

import java.text.Normalizer
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

/**
 * Fingerprints destinations with the store's secret key and finds them among the trusted payees.
 * The key never leaves the encrypted store; tests pass their own.
 */
class PayeeMatcher(private val key: ByteArray, val phones: PhoneNormalizer = PayeePhone.basic) {
    fun hmac(text: String): String {
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(key, "HmacSHA256"))
        return mac.doFinal(text.toByteArray(Charsets.UTF_8)).joinToString("") { "%02x".format(it) }
    }

    fun fingerprint(d: Destination): String = if (d.type == DestType.GIFT_CARD) "" else hmac(d.type.name + "|" + d.normalized)

    fun nationalFingerprint(d: Destination): String =
        if (d.type == DestType.PHONE_WALLET && d.national.isNotEmpty()) hmac("PHONE_WALLET|national|" + d.national) else ""

    fun known(d: Destination, id: String, now: Long, label: String = "", verified: Boolean = false) = KnownDestination(
        id = id, type = d.type.name, fp = fingerprint(d), fpNational = nationalFingerprint(d), intl = d.international,
        last4 = d.last4, label = label.trim().take(40), addedAt = now, verifiedAt = if (verified) now else 0)

    fun forCase(d: Destination) = CaseDestination(d.type.name, fingerprint(d), nationalFingerprint(d), d.international, d.last4, d.service)

    /**
     * True when [d] is the destination saved as [k]. A last-4 hint from the old version has no fingerprint and never
     * matches: four digits cannot prove a whole account. Phone numbers match on the full international number when
     * both sides have one, otherwise on the national number.
     */
    fun matches(k: KnownDestination, d: Destination): Boolean {
        if (k.fp.isEmpty() || k.type != d.type.name) return false
        if (d.type == DestType.PHONE_WALLET) {
            return if (k.intl && d.international) k.fp == fingerprint(d)
            else k.fpNational.isNotEmpty() && k.fpNational == nationalFingerprint(d)
        }
        return k.fp == fingerprint(d)
    }

    fun owner(d: Destination, payees: List<TrustedPayee>): TrustedPayee? = payees.firstOrNull { p -> p.destinations.any { matches(it, d) } }

    fun samePhone(a: String, b: String): Boolean = PayeePhone.same(phones.key(a), phones.key(b))

    /** A stable, keyed label for one message, so the same text seen twice is counted once. No text is kept. */
    fun messageMark(text: String): String = hmac("msg|" + text.trim().replace(Regex("\\s+"), " ")).take(24)
}

/** Reads destinations out of text, and checks the ones a person types in. */
object Destinations {
    private val I = RegexOption.IGNORE_CASE

    private val URL = Regex("""(?:https?://|www\.)[^\s<>"')\]]+|(?<![\w@.])(?:paypal\.me|paypal\.com/paypalme|cash\.app|venmo\.com|buy\.stripe\.com|checkout\.stripe\.com|square\.link|revolut\.me|monzo\.me|wise\.com/pay|paystack\.com/pay|paystack\.shop|flutterwave\.com/pay)/[^\s<>"')\]]+""", I)
    private val PAY_HOSTS = setOf("paypal.me", "cash.app", "venmo.com", "buy.stripe.com", "checkout.stripe.com", "square.link", "revolut.me",
        "monzo.me", "paystack.shop", "pay.sumup.com", "pay.google.com")
    private val PAY_BEFORE_LINK = Regex("""\b(?:pay|paying|payment|payments|checkout|invoice|settle|deposit|donate|transfer|send)\b[^.?!\n]{0,50}$""", I)
    private val EMAIL = Regex("""(?<![\w.+-])[A-Za-z0-9][A-Za-z0-9._%+-]*@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+""")
    private val EMAIL_CTX = Regex("""\b(?:paypal|pay pal|zelle|e-?transfer|interac|venmo|cash ?app|apple cash|friends and family|f&f)\b""", I)
    private val IBAN = Regex("""(?<![A-Za-z0-9])[A-Za-z]{2}\d{2}(?:[ -]?[A-Za-z0-9]{4}){2,7}(?:[ -]?[A-Za-z0-9]{1,3})?(?![A-Za-z0-9])""")
    private val CRYPTO = Regex("""(?<![A-Za-z0-9])(?:bc1[ac-hj-np-z02-9]{20,71}|[13][a-km-zA-HJ-NP-Z1-9]{25,34}|0x[a-fA-F0-9]{40}|T[1-9A-HJ-NP-Za-km-z]{33})(?![A-Za-z0-9])""")
    private val ACCOUNT = Regex("""\b(?:account|acct|acc|a/c)\b\.?(?: ?(?:number|num|no\.?|nr\.?|#))?(?: is| to| -|:)?[\s:#-]*((?:\d[ -]?){5,16}\d)(?!\d)""", I)
    private val ROUTING = Regex("""\b(?:routing|aba|rtn)(?: ?(?:number|num|no\.?|#))?(?: is|:)?[\s:#-]*(\d{9})(?!\d)|\bsort ?code(?: is|:)?[\s:#-]*(\d{2}[- ]?\d{2}[- ]?\d{2})(?!\d)""", I)
    private val MERCHANT = Regex("""\b(?:till|pay ?bill|buy goods|merchant|momo ?pay|business (?:number|no\.?))(?: ?(?:number|num|no\.?|#|id|code))?(?: is|:)?[\s:#-]*(\d{5,10})(?!\d)""", I)
    private val CASHTAG = Regex("""(?<![\w$])[$]([A-Za-z][A-Za-z0-9_-]{1,19})(?![\w-])""")
    private val CURRENCY_CODES = setOf("usd", "ghs", "kes", "ngn", "eur", "gbp", "cad", "aud", "zar", "ugx", "tzs", "rwf", "xof", "xaf")
    private val HANDLE = Regex("""(?<![\w@.+-])@([A-Za-z0-9][A-Za-z0-9_.-]{2,29})(?![\w@])""")
    private val VENMO_NAME = Regex("""\bvenmo(?: username| handle| name| id)?(?: is|:| -)? @?([A-Za-z0-9][A-Za-z0-9_-]{2,29})(?![\w@.])""", I)
    private val PHONE = Regex("""(?<![\w+$@#/.,:-])(?:\+|00)?\(?\d{1,4}\)?(?:[ -]?\(?\d{2,5}\)?){1,5}(?![\w@:]|[.,]\d)|(?<![\w+$@#/.,:-])\d{3}\.\d{3}\.\d{4}(?![\w@:]|[.,]\d)""")
    private val WALLET_CTX = Regex("""\b(?:zelle|momo|mo-mo|mobile money|m-?pesa|airtel ?money|airteltigo|at money|telecel|vodafone cash|voda ?cash|tigo ?cash|orange money|opay|palmpay|chipper|cash ?app|cashapp|venmo|paypal|apple cash|e-?transfer|interac|wallet|sendwave|remitly|worldremit|taptap)\b""", I)
    private val PAY_INTRO = Regex("""\b(?:send|transfer|pay|deposit|zelle|venmo|cash ?app|cashapp|momo|mo-mo|m-?pesa|mobile money|wallet|paypal|airtel|vodafone cash|telecel|tigo|orange money|opay|palmpay|e-?transfer|wire|remit)\b[^.?!\n]{0,45}$""", I)
    /** "Call me at ...": a number to ring, never a place to pay. */
    private val CALL_INTRO = Regex("""\b(?:call|text|reach|contact|whatsapp|ring|dial|phone|message)(?: me| us| him| her| them)?(?: back)?(?: on| at| via)?(?: this| my| the)?(?: new)?(?: number| line| phone)?[:, ]*$""", I)
    /** "My new number is ...": the sender's own number, which is also where mobile money would go. */
    private val MY_NUMBER_INTRO = Regex("""\b(?:my|our|his|her|new|the|this is my|here is my|here's my)(?: new| other| old| current)? (?:number|no\.?|cell|line|contact|phone|whatsapp)(?: number)?(?: is now| now is| is|:)?[:, ]*$|\b(?:number|line|phone) (?:is now|is|now)[:, ]*$""", I)
    private val GIFT = Regex("""\b(?:gift ?cards?|itunes cards?|apple cards?|google play cards?|steam cards?|amazon cards?|razer gold|ebay cards?|sephora cards?|vanilla cards?|visa gift|prepaid cards?|scratch cards?)\b""", I)
    private val GIFT_CODES = Regex("""\b(?:codes?|pins?|numbers? on the back|scratch(?: off| the back)?|pictures?|photos?|pics?|snap|screenshot)\b""", I)
    private val HANDLE_STOP = setOf("me", "it", "you", "us", "the", "to", "for", "is", "or", "and", "that", "this", "him", "her", "them", "payment",
        "request", "account", "app", "please", "now", "username", "handle", "name", "your", "my")

    /** Normalize a web address the way the knowledge pack does: lowercase scheme and host plus path, no query or fragment. */
    internal fun normalizeUrl(raw: String): Triple<String, String, String>? {
        var u = raw.trim().trimEnd('.', ',', ';', ':', '!', '?', ')', ']', '\'', '"')
        u = u.substringBefore('#').substringBefore('?')
        val rest = u.replace(Regex("^https?://", I), "")
        val host = rest.substringBefore('/').lowercase().removePrefix("www.")
        if (host.isEmpty() || '.' !in host || host.any { !(it.isLetterOrDigit() || it == '.' || it == '-') }) return null
        val path = ("/" + rest.substringAfter('/', "")).trimEnd('/')
        return Triple(host, path, "https://$host$path")
    }

    private fun ibanValid(compact: String): Boolean {
        if (compact.length !in 15..34) return false
        val moved = compact.drop(4) + compact.take(4)
        var rem = 0
        for (c in moved) {
            val v = when (c) { in '0'..'9' -> c - '0'; in 'A'..'Z' -> c - 'A' + 10; else -> return false }
            rem = if (v < 10) (rem * 10 + v) % 97 else (rem * 100 + v) % 97
        }
        return rem == 1
    }

    private fun phone(raw: String, phones: PhoneNormalizer, service: String = ""): Destination? {
        val k = phones.key(raw) ?: return null
        return Destination(DestType.PHONE_WALLET, raw.trim(), k.e164.ifEmpty { k.national }, k.national, k.international, service)
    }

    private fun cashtag(name: String): Destination? {
        val n = name.trim().removePrefix("$").lowercase()
        if (!Regex("[a-z][a-z0-9_-]{1,19}").matches(n) || n in CURRENCY_CODES) return null
        return Destination(DestType.CASHTAG, "$$n", "$$n", service = "Cash App")
    }

    private fun handle(name: String, service: String): Destination? {
        val n = name.trim().removePrefix("@").lowercase().trimEnd('.', '-', '_')
        if (!Regex("[a-z0-9][a-z0-9_.-]{2,29}").matches(n)) return null
        val s = if (service.lowercase().startsWith("paypal")) "paypal" else "venmo"
        return Destination(DestType.HANDLE, "@$n", "$s:$n", service = if (s == "paypal") "PayPal" else "Venmo")
    }

    /**
     * Checks a destination the person typed while adding a payee. Returns null when it is not a usable value of that
     * type, so the screen can say so instead of saving something that could never match.
     * [service] is only read for [DestType.HANDLE]: "venmo" or "paypal".
     */
    fun parse(type: DestType, raw: String, phones: PhoneNormalizer = PayeePhone.basic, service: String = "venmo"): Destination? {
        val t = raw.trim()
        if (t.isEmpty()) return null
        return when (type) {
            DestType.PHONE_WALLET -> phone(t, phones)
            DestType.CASHTAG -> cashtag(t)
            DestType.HANDLE -> handle(t.substringAfterLast('/'), service)
            DestType.PAY_EMAIL -> t.lowercase().takeIf { EMAIL.matches(it) }?.let { Destination(DestType.PAY_EMAIL, it, it) }
            DestType.BANK_ACCOUNT -> t.filter(Char::isDigit).takeIf { it.length in 6..17 && t.all { c -> c.isDigit() || c == ' ' || c == '-' } }
                ?.let { Destination(DestType.BANK_ACCOUNT, it, it) }
            DestType.IBAN -> t.uppercase().filter { it.isLetterOrDigit() }.takeIf { ibanValid(it) }?.let { Destination(DestType.IBAN, it, it) }
            DestType.MERCHANT_CODE -> t.filter(Char::isDigit).takeIf { it.length in 5..10 && t.all { c -> c.isDigit() || c == ' ' } }
                ?.let { Destination(DestType.MERCHANT_CODE, it, it) }
            DestType.CRYPTO -> t.takeIf { CRYPTO.matches(it) }?.let { Destination(DestType.CRYPTO, it, if (it.startsWith("0x")) it.lowercase() else it) }
            DestType.PAYMENT_LINK -> link(t, force = true)
            DestType.GIFT_CARD -> null
        }
    }

    /** A link is a destination when it goes to a known payment page, or when the words before it are about paying. */
    private fun link(raw: String, force: Boolean): Destination? {
        val (host, path, full) = normalizeUrl(raw) ?: return null
        when {
            host == "cash.app" && path.startsWith("/$") -> return cashtag(path.drop(1))
            host == "venmo.com" -> {
                val name = path.removePrefix("/u/").removePrefix("/").substringBefore('/')
                if (name.isNotEmpty() && name !in setOf("code", "signup", "account", "paycharge")) return handle(name, "venmo")
            }
            host == "paypal.me" && path.length > 1 -> return handle(path.drop(1).substringBefore('/'), "paypal")
            host == "paypal.com" && path.startsWith("/paypalme/") -> return handle(path.removePrefix("/paypalme/").substringBefore('/'), "paypal")
        }
        if (!force && host !in PAY_HOSTS && !(host.endsWith("wise.com") && path.startsWith("/pay")) &&
            !((host.endsWith("paystack.com") || host.endsWith("flutterwave.com")) && path.startsWith("/pay"))) return null
        return Destination(DestType.PAYMENT_LINK, full.removePrefix("https://"), full)
    }

    class Found(val destinations: List<Destination>, val contactNumbers: List<String>, val otherNumbers: List<String>, val giftCards: String?, val giftCodes: Boolean)

    /** Every destination named in [text]. Numbers introduced as "call me on" or "my new number is" are returned apart. */
    fun find(text: String, phones: PhoneNormalizer = PayeePhone.basic, hasAsk: Boolean = false): Found {
        val out = ArrayList<Destination>()
        val taken = ArrayList<IntRange>()
        fun free(r: IntRange) = taken.none { it.first <= r.last && r.first <= it.last }
        // [Destination.shown] is the text exactly as written, so it can be masked wherever the message is quoted.
        fun add(d: Destination?, r: IntRange) { taken += r; if (d != null && out.none { it.type == d.type && it.normalized == d.normalized }) out += d.copy(shown = text.substring(r.first, r.last + 1)) }
        val lower = text.lowercase()

        for (m in URL.findAll(text)) {
            val before = text.substring(maxOf(0, m.range.first - 60), m.range.first)
            add(link(m.value, force = PAY_BEFORE_LINK.containsMatchIn(before)), m.range)
        }
        val emailCtx = EMAIL_CTX.containsMatchIn(text)
        for (m in EMAIL.findAll(text)) if (free(m.range)) {
            val before = text.substring(maxOf(0, m.range.first - 60), m.range.first)
            val wanted = emailCtx || PAY_INTRO.containsMatchIn(before)
            add(if (wanted) Destination(DestType.PAY_EMAIL, m.value, m.value.lowercase()) else null, m.range)
        }
        for (m in IBAN.findAll(text)) if (free(m.range)) {
            val compact = m.value.uppercase().filter { it.isLetterOrDigit() }
            if (ibanValid(compact)) add(Destination(DestType.IBAN, compact, compact), m.range)
        }
        for (m in CRYPTO.findAll(text)) if (free(m.range))
            add(Destination(DestType.CRYPTO, m.value, if (m.value.startsWith("0x")) m.value.lowercase() else m.value), m.range)
        for (m in ROUTING.findAll(text)) if (free(m.range)) taken += m.range
        for (m in ACCOUNT.findAll(text)) {
            val g = m.groups[1] ?: continue
            if (!free(g.range)) continue
            val digits = g.value.filter(Char::isDigit)
            if (digits.length in 6..17) add(Destination(DestType.BANK_ACCOUNT, digits, digits), g.range)
        }
        for (m in MERCHANT.findAll(text)) {
            val g = m.groups[1] ?: continue
            if (free(g.range)) add(Destination(DestType.MERCHANT_CODE, g.value, g.value), g.range)
        }
        for (m in CASHTAG.findAll(text)) if (free(m.range)) add(cashtag(m.groupValues[1]), m.range)

        val cashAppCtx = Regex("cash ?app|cashapp").containsMatchIn(lower)
        val venmoCtx = "venmo" in lower
        val paypalCtx = "paypal" in lower || "pay pal" in lower
        for (m in HANDLE.findAll(text)) if (free(m.range)) {
            val name = m.groupValues[1]
            val near = lower.substring(maxOf(0, m.range.first - 60), m.range.first)
            val d = when {
                "venmo" in near -> handle(name, "venmo")
                "paypal" in near -> handle(name, "paypal")
                Regex("cash ?app|cashapp").containsMatchIn(near) -> cashtag(name)
                venmoCtx -> handle(name, "venmo")
                paypalCtx -> handle(name, "paypal")
                cashAppCtx -> cashtag(name)
                else -> null
            }
            if (d != null) add(d, m.range)
        }
        for (m in VENMO_NAME.findAll(text)) {
            val g = m.groups[1] ?: continue
            val name = g.value
            // Without "@", only something that looks like a username (has a digit, "-" or "_") counts: "venmo me" is not one.
            if (free(g.range) && name.lowercase() !in HANDLE_STOP && name.any { it.isDigit() || it == '-' || it == '_' } && !name.all(Char::isDigit))
                add(handle(name, "venmo"), g.range)
        }

        val walletCtx = WALLET_CTX.containsMatchIn(text)
        val contacts = ArrayList<String>()
        val others = ArrayList<String>()
        val loose = ArrayList<Destination>()
        for (m in PHONE.findAll(text)) {
            if (!free(m.range)) continue
            val digits = m.value.count(Char::isDigit)
            if (digits !in 9..15 || Regex("""^\d{4}[- ]\d{1,2}[- ]\d{1,2}$""").matches(m.value.trim())) continue
            val d = phone(m.value, phones) ?: continue
            val before = text.substring(maxOf(0, m.range.first - 60), m.range.first)
            when {
                PAY_INTRO.containsMatchIn(before) -> add(d, m.range)
                CALL_INTRO.containsMatchIn(before) -> contacts += m.value.trim()
                MY_NUMBER_INTRO.containsMatchIn(before) -> { contacts += m.value.trim(); loose += d }
                walletCtx -> add(d, m.range)
                else -> { others += m.value.trim(); loose += d }
            }
        }
        // "This is my new number 055... Please send the money to this number": the sender's one number is where to pay.
        if (hasAsk && out.none { it.type == DestType.PHONE_WALLET } && loose.distinctBy { it.normalized }.size == 1 &&
            (walletCtx || TO_THIS_NUMBER.containsMatchIn(text))) out += loose.first()

        val gift = GIFT.find(text)?.value
        val codes = gift != null && GIFT_CODES.containsMatchIn(text)
        return Found(out, contacts.distinct(), others.distinct(), gift, codes)
    }

    internal val TO_THIS_NUMBER = Regex("""\b(?:send|transfer|pay|deposit|momo|zelle|put|forward)\b[^.?!\n]{0,40}\b(?:to|on|onto|into|at|through|via|using) (?:this|that|my new|the new|my|the same) (?:new )?(?:number|line|phone|no\.?|sim|momo|wallet)\b""", RegexOption.IGNORE_CASE)
    internal val PAY_HERE = Regex("""\b(?:send|transfer|pay|deposit|momo|zelle|put|forward)\b[^.?!\n]{0,40}\b(?:here|to this (?:number|line|phone)|on this (?:number|line|phone)|to me here|to my new (?:number|line))\b""", RegexOption.IGNORE_CASE)
}

/**
 * The rules that decide whether a message should be confirmed with a call to the number already saved.
 *
 * What shaped them (public guidance, read December 2026; links are in the builder's report):
 *  - FTC on family-emergency scams: the story is urgent and comes with a request for secrecy; the answer is to
 *    contact the relative on a number you already know and to check with someone else in the family.
 *  - FBI IC3 on payment redirection: confirm any change of payment details on a number you had before the request,
 *    never one supplied in it, and treat secrecy or time pressure as a warning sign.
 *  - FBI IC3 on AI-made voices: agree a secret family word in advance.
 *  - ACCC on "Hi Mum" texts: a lost or broken phone and a new number come first, the request for money follows
 *    with a reason the usual banking can't be used; ring the number already saved.
 *  - Zelle and Venmo: pay only people you can confirm; scammers hurry you and copy a friend's name and photo.
 *  - Safaricom, MTN and the GSMA: check the number and the registered name before sending mobile money.
 *
 * Nothing here blocks or moves money, and no single weak signal raises anything: a decision needs a request for
 * money or a "my details changed" claim, together with a concrete place to pay or a claim about who is writing.
 */
object PayeeRules {
    private val I = RegexOption.IGNORE_CASE

    /** Ordered from least to most serious; a case keeps the most serious type it has seen. */
    enum class Type { NONE, VERIFY_CALLBACK, NEW_DESTINATION, NAME_MISMATCH, VELOCITY, COOLING_OFF, IMPERSONATION }

    enum class Role(val plain: String) {
        CHILD("your child"), GRANDCHILD("your grandchild"), PARENT("your parent"), GRANDPARENT("your grandparent"),
        SIBLING("your brother or sister"), SPOUSE("your partner"), FAMILY("a relative"), BOSS("your boss"),
        LANDLORD("your landlord"), NAMED(""), SOMEONE("someone you know")
    }

    data class IdentityClaim(val role: Role, val name: String = "", val words: String = "", val onBehalf: Boolean = false) {
        /** [onBehalf]: the writer does not claim to be this person, but to speak for them ("your grandson is in custody"). */
        val who: String get() = if (role == Role.NAMED) name else role.plain
    }

    /** Everything read out of one message, each with the exact words that triggered it. */
    data class Extraction(
        val text: String,
        val ask: String?,
        /** The ask is only "send it to..." wording, which is about money only when a destination is named too. */
        val askWeak: Boolean,
        val notice: Boolean,
        val destinations: List<Destination>,
        val contactNumbers: List<String>,
        val numberChange: String?,
        val accountChange: String?,
        val identity: IdentityClaim?,
        val secrecy: String?,
        val callAvoidance: String?,
        val urgency: String?,
        val thirdParty: String?,
        val holderName: String?,
        val giftCards: String?,
        val giftCodes: Boolean,
        val payHere: Boolean,
    )

    data class Decision(
        val type: Type,
        /** True: High risk, notify once. False: listed to check, no buzz. */
        val alert: Boolean = false,
        val title: String = "",
        val action: String = "",
        val reasons: List<String> = emptyList(),
        /** The exact words in the message that triggered the decision. */
        val quotes: List<String> = emptyList(),
        val payeeId: String? = null,
        val candidatePayeeIds: List<String> = emptyList(),
        val who: String = "",
        /** Destinations in the message that are not on file for the payee. */
        val newDestinations: List<Destination> = emptyList(),
        val numberChange: Boolean = false,
        val ask: Boolean = false,
        val senderKey: String = "",
        val senderIsPhone: Boolean = false,
        val senderKnown: Boolean = false,
        val senderDigits: String = "",
        /** What a sender this phone does not know said about who they are, so a later text from them can be read with it. */
        val claim: IdentityClaim? = null,
    ) {
        /** The contract's event tag for this decision. Name mismatch and repeated asks are both about a new place to pay. */
        val tag: String get() = when (type) {
            Type.VERIFY_CALLBACK -> "payee:number_change"
            Type.COOLING_OFF -> "payee:cooling_off"
            Type.IMPERSONATION -> "payee:impersonation"
            else -> "payee:new_destination"
        }
    }

    // ------------------------------------------------------------------------------------------------ text preparation

    /** Compatibility forms folded, invisible characters removed, quotes straightened, spaces collapsed. Line breaks stay. */
    fun prepare(message: String): String {
        val n = Normalizer.normalize(message.take(8000), Normalizer.Form.NFKC)
        val sb = StringBuilder(n.length)
        for (c in n) when {
            Character.getType(c) == Character.FORMAT.toInt() -> {}
            c == '\u2019' || c == '\u2018' || c == '\u02BC' || c == '`' -> sb.append('\'')
            c == '\u201C' || c == '\u201D' -> sb.append('"')
            c == '\u00A0' || c == '\u202F' || c == '\t' -> sb.append(' ')
            c == '\r' -> {}
            else -> sb.append(c)
        }
        return sb.toString().replace(Regex(" {2,}"), " ").replace(Regex(" ?\\n+ ?"), "\n").trim()
    }

    // ------------------------------------------------------------------------------------------------------ money asks

    private const val GAP = """[^.?!\n]"""
    private const val CUR = """(?:dollars?|bucks|usd|ghs|ghc|cedis?|naira|ngn|ksh|kes|bob|shillings?|rands?|zar|ugx|tzs|rwf|frw|cfa|fcfa|xof|xaf|birr|kwacha|euros?|eur|pounds?|gbp|quid)"""
    private const val AMOUNT = """(?:(?:[$]|£|€|₦|₵)\s?\d[\d,]*(?:\.\d{1,2})?k?|(?:ghs|ghc|gh₵|gh¢|ksh|kes|ngn|ugx|tzs|rwf|usd|zar|eur|gbp)\.?\s?\d[\d,]*(?:\.\d{1,2})?|\d[\d,]*(?:\.\d{1,2})?\s?$CUR\b|\d{2,}k\b)"""
    private const val MONEY = """(?:$AMOUNT|(?:some |any |more |extra |a little |a bit of )?(?:money|cash|funds)\b)"""
    private const val BILL = """(?:rent|deposit|down payment|payment|fees?|school fees|tuition|bills?|balance|invoice|bail|airtime)\b"""
    /** "lend me 200": a bare amount right after the verb, not a time, a count of photos or a code. */
    private const val BARE = """\d{2,6}(?![\d:/.-])(?! ?(?:am|pm|pics?|photos?|files?|mins?|minutes?|hours?|days?|weeks?|times|people|%|digit|st\b|nd\b|rd\b|th\b))"""
    private const val FILL = """(?: (?:me|us|him|her|them|over|through|across|back|it|that|this|in|out|some|about|around|like|just|only|a|an|the|my|your|our|his|another|at least|up to))"""
    private const val APPS = """(?:zelle|venmo|cash ?app|cashapp|paypal|momo|e-?transfer|western union|moneygram|m-?pesa)"""
    /** "I'll send you $50" is the sender paying, not asking: these words right before the verb cancel the ask. */
    private val OWN_ACTION = listOf("i'll ", "i will ", "we'll ", "we will ", "i'd ", "i would ", "i can ", "i could ", "i did ", "i just ",
        "i already ", "i have ", "i've ", "we can ", "we have ", "gonna ", "going to ", "i ", "we ", "he ", "she ", "they ", "will ", "would ",
        "did ", "didn't ", "to ", "you ", "was ", "were ").joinToString("") { "(?<!\\b${Regex.escape(it)})" }

    private val ASK_APP = Regex("""$OWN_ACTION\b$APPS (?:me|us|it|that|this|him|her|them|over|the (?:money|funds|cash|rent|deposit|payment|fees?|balance)\b|(?:the |my |your |about |around )?(?:[$]\s?)?\d)$GAP{0,60}""", I)
    private val ASK_VERB = Regex("""$OWN_ACTION\b(?:send|transfer|wire|deposit|forward|give|lend|loan|spot|borrow|pay|remit|advance)\b(?! you\b)$FILL{0,4} (?:$MONEY|(?:the |my |your |this |our |his |her )?$BILL|$BARE)""", I)
    private val ASK_REQUEST = Regex("""\b(?:(?:need|want|would like|'d like|asking|begging|beg) (?:you|u) to|(?:you|u)(?:'ll| will)? (?:need|have|must|should|got|ought)(?: to)?|(?:can|could|would|will|may) (?:you|u|ya)(?: please| pls| kindly| just| quickly| maybe)?|(?:please|pls|plz|kindly)(?: just| quickly| help me)?|help me(?: out)?(?: and)?) (?:send|transfer|wire|pay|deposit|forward|lend|loan|spot|give|remit|settle|cover|buy|get|grab|pick up|purchase|zelle|venmo|cash ?app|momo|help)\b$GAP{0,70}""", I)
    private val MONEYISH = Regex("""$MONEY|\b$BILL|\b$APPS\b|\b(?:me|us) $BARE|\bgift ?cards?\b|\b(?:to|into) (?:this|my|the|our|his|her) (?:new )?(?:account|acct|wallet|zelle|venmo|cashtag|momo)\b|[$][A-Za-z]""", I)
    private val ASK_NEED = Regex("""(?<!\byou )(?<!\bthey )\b(?:needs?|in need of)(?: to borrow| about| around| like| at least| another| bail of| bail money of| a loan of)? $MONEY|\bi need help (?:with|paying) (?:the |my |a |some )?(?:rent|bills?|fees|money|payment|tuition|bail)\b|\bneed (?:some |a little )?(?:money|cash)\b""", I)
    private val ASK_ROUTE = Regex("""\b(?:payments?|rent|invoices?|deposits?|transfers?|fees|funds|money|wires?)\b(?: (?:for|of) $GAP{1,30}?)? (?:should|must|will|can|need to|needs to|has to|have to|is to|are to)(?: now| all| only)? (?:be (?:sent|made|paid|wired|transferred|deposited|directed|remitted)|go|come)(?: only| directly| straight)? (?:to|into|through|via)\b|\b(?:direct|route|redirect|remit|make|send|forward|wire)(?: (?:all|any|future|your|the|this|next|month's|months)){0,3} (?:rent |invoice |loan |monthly |final |first )?(?:payments?|rent|invoices?|deposits?|transfers?|wires?|remittances?) (?:to|into|payable to|through|via|using|on)\b|\bmake (?:the |a |your |that |this |next |month's ){0,2}(?:rent |invoice |loan |monthly )?(?:payment|transfer|deposit)\b""", I)
    private val ASK_BY = Regex("""$OWN_ACTION\b(?:send|transfer|pay|deposit|forward)\b(?: (?:it|that|this|them|the money|me|us))? (?:by|via|through|using|with|on) $APPS\b$GAP{0,40}""", I)
    private val ASK_GIFT = Regex("""\b(?:buy|get|grab|pick up|purchase|send|need)\b$GAP{0,45}\b(?:gift ?cards?|itunes cards?|apple cards?|google play cards?|steam cards?|amazon cards?|razer gold|ebay cards?|sephora cards?|vanilla cards?|visa gift|prepaid cards?|scratch cards?)\b$GAP{0,60}""", I)
    private val ASK_WEAK = Regex("""$OWN_ACTION\b(?:send|transfer|pay|deposit|wire|forward|put|remit)\b(?: (?:it|that|this|them|everything|all|half|mine))?(?: (?:only|directly|straight|over))? (?:to|into|in|on|onto|through|via|at|here)\b|\buse (?:this|my|the|our|his|her)(?: new| other| updated)? (?:account|number|details|zelle|venmo|cashtag|cash ?app|paypal|momo|wallet|iban|link)\b|\b(?:here's|here is|here are|this is|these are|below is|below are) (?:my|the|our|his|her)(?: new| other| updated)? (?:account|details|zelle|venmo|cashtag|cash ?app|paypal|momo|wallet|iban|payment link)\b|\bmy (?:new )?(?:zelle|venmo|cash ?app|cashtag|paypal|momo|m-?pesa|wallet|account)(?: number| details| info| id| handle| username| tag)? (?:is|:)""", I)

    /** Automated receipts, balances and one-time codes. They state what happened; they never claim an identity. */
    private val NOTICE = Regex("""\byou(?:'ve| have)? (?:sent|received|paid|transferred|withdrawn|deposited|bought)\b|\b(?:has|have) been (?:credited|debited|sent|received|paid|deposited|transferred|processed|approved|declined|reversed)\b|\b(?:payment|transfer|transaction|deposit|withdrawal|purchase)(?: of [^.\n]{1,30})? (?:was |is |has been )?(?:received|successful|confirmed|completed|complete|processed|approved|declined|posted|scheduled|made)\b|\bconfirmed\.|\btransaction id\b|\btrans(?:action)?\.? ?(?:id|ref)\b|\bref(?:erence)?(?: no\.?| number| #)[: ]|\b(?:current|available|new|wallet) balance\b|\byour (?:\w+ )?balance is\b|\b(?:verification|security|one[- ]time|login|otp|confirmation) (?:code|pin|password)\b|\botp\b|\bdo not share\b|\bdon't share (?:this|it|your)\b|\bis your (?:\w+ ){0,2}code\b|\bunsubscribe\b|\b(?:reply|txt|text) stop\b|\bmsg ?& ?data rates\b|\bauto[- ]?pay\b""", I)

    // ------------------------------------------------------------------------------------------------- changed details

    private val NUMBER_CHANGE = Regex("""\b(?:new|different|another|temporary|temp) (?:phone )?(?:number|num|line|sim|cell|mobile|phone|contact)\b|\b(?:changed|switched|changing|switching) (?:my|our|the) (?:phone )?(?:number|sim|line|phone|carrier|network)\b|\bmy (?:phone )?number (?:has |have |is |was )?(?:changed|new)\b|\b(?:lost|broke|dropped|smashed|cracked|damaged|misplaced) my (?:phone|cell|mobile|iphone|android)\b|\bmy (?:old )?(?:phone|cell|mobile|iphone)(?: is| was| got| has been| just)? (?:broke|broken|dead|died|stolen|lost|damaged|in for repair|being repaired|being fixed|not working|smashed|cracked)\b|\bphone (?:fell|went) (?:in|into|down) (?:the )?(?:toilet|water|sink|pool|drain)\b|\b(?:texting|messaging|writing|using|borrowing)(?: you)? (?:from|on) (?:a|my|another|someone's|someone else's|some) ?(?:friend's|friends|colleague's|coworker's|roommate's|new|temporary|temp|borrowed|different|other)? (?:phone|number|cell|line)\b|\b(?:using|borrowing|on) (?:a |my |someone's |someone else's |another )?(?:friend's|friends|colleague's|coworker's|roommate's|dad's|mom's|mum's|sister's|brother's|borrowed|temporary|temp|different|new) (?:phone|number|cell|line)\b|\bsave (?:this|my new|the new) (?:number|contact|one)\b|\bdelete (?:my|the) old (?:number|one|contact)\b|\b(?:old|other|previous) (?:number|phone|line|sim) (?:is |was |got )?(?:no longer|not|doesn't|isn't|blocked|disconnected|off|dead|lost|stolen|gone)\b""", I)
    private val ACCOUNT_CHANGE = Regex("""\b(?:new|different|another|updated|changed|alternative|alternate|temporary) (?:bank |payment |account |banking |wire |zelle |venmo |cash ?app |paypal |momo |mobile money |m-?pesa )?(?:account|bank details|banking details|bank info|banking info(?:rmation)?|payment details|payment info(?:rmation)?|account details|account number|wire instructions|routing number|wallet|zelle|venmo|cashtag|cash ?app|paypal|momo number|momo|m-?pesa number|till)\b|\b(?:changed|switched|changing|updated|moved)(?: my| our| the)? (?:bank|banks|account|accounts|bank account|bank details|payment details|zelle|venmo|cash ?app|paypal|momo)\b|\b(?:my|our|the) (?:new )?(?:bank account|account|bank|zelle|venmo|cash ?app|paypal|momo)(?: number| details| info)? (?:has |have |is |was )?(?:been )?(?:changed|different now)\b|\b(?:bank|account|payment|banking|wire) (?:details|info|information|number|instructions) (?:has |have |is |are |was |were )?(?:been )?(?:changed|updated|new)\b|\b(?:my|our|the) (?:old |previous |usual |other |regular |normal |main )?(?:account|bank account|zelle|venmo|cash ?app|paypal|momo|wallet|card|bank app|banking app|online banking)(?: \w+){0,2}? (?:is|was|got|has been|are|were) (?:closed|frozen|blocked|locked|hacked|compromised|suspended|under audit|being audited|limited|restricted|down|not working)\b|\b(?:use|send (?:it |the money )?to|pay (?:it )?(?:to|into)) (?:this|the new|my new|a different|another) (?:one|number|account|zelle|venmo|cashtag|wallet|details)(?: \w+){0,2}? (?:instead|from now on|now|going forward|this time)\b|\b(?:don't|do not|stop) (?:use|using|send(?:ing)?(?: it| money)? to|pay(?:ing)?(?: into)?) (?:the|my|our) (?:old|usual|previous|other|regular|normal) (?:account|number|one|zelle|details)\b|\binstead of (?:the|my|our) (?:old|usual|previous|regular|normal) (?:account|number|one|zelle)\b|\b(?:can't|cannot|can not|couldn't|unable to) (?:access|get into|log ?in to|log into|use|open) (?:my|the|our) (?:bank|account|banking app|bank app|online banking|zelle|venmo|cash ?app|paypal|momo|wallet|card)\b|\blocked out of my (?:bank|account|banking|zelle|venmo|cash ?app|paypal|momo)\b""", I)

    // ---------------------------------------------------------------------------------------------- pressure and secrecy

    private val SECRECY = Regex("""\b(?:don't|do not|never|pls don't|please don't|dont) (?:tell|mention (?:this|it|anything) to|say anything to|inform|let) (?:anyone|anybody|any one|your \w+|the family|the others|my \w+|(?!me\b|us\b|you\b|i\b)\w+)\b|\bkeep (?:this|it) (?:between us|(?:a )?secret|private|quiet|to yourself|confidential|on the low)\b|\b(?:tell|telling) (?:no ?one|nobody)\b|\b(?:it's|its|it is|this is) (?:a )?(?:surprise|confidential|private)\b|\bbetween (?:you and me|us two|just us)\b|\bjust between us\b""", I)
    private val CALL_AVOIDANCE = Regex("""\b(?:can't|cannot|can not|cant|couldn't|unable to|not able to) (?:talk|call|speak|take (?:a |any )?calls?|pick up|answer|make (?:a |any )?calls?|hear you|do (?:a )?calls?)\b|\b(?:don't|do not|dont|please don't|pls don't) (?:call|ring|phone)\b|\b(?:mic|microphone|speaker|screen|camera) (?:is |isn't |not |doesn't |does not |stopped )?(?:broken|not working|working|damaged|cracked|dead|busted)\b|\b(?:only|just) (?:text|message|whatsapp|chat)\b|\btext (?:me )?(?:only|instead)\b|\bcalls? (?:don't|do not|aren't|are not|not|won't|will not) (?:work|go through|working|going through|connect|come through)\b|\bin (?:a|the) (?:meeting|conference|class|lecture|interview)\b""", I)
    private val URGENCY = Regex("""\burgent(?:ly)?\b|\basap\b|\ba\.s\.a\.p\b|\bright (?:now|away)\b|\bimmediately\b|\bstraight ?away\b|\bemergency\b|\bas soon as (?:possible|you can)\b|\bas fast as you can\b|\bhurry\b|\bwithin (?:the |an? |\d+ )?(?:hour|minutes?|mins?|hours?)\b|\bin the next (?:\d+ |few |couple (?:of )?)?(?:minutes?|mins?|hours?)\b|\bbefore (?:it's too late|(?:the )?(?:bank|office|shop|store)s? closes?|noon|midnight|tonight|close of business|end of (?:the )?day|\d{1,2}(?::\d{2})? ?(?:am|pm))\b|\bby (?:end of (?:the )?day|eod|tonight|close of business|cob|noon|today|\d{1,2}(?::\d{2})? ?(?:am|pm))\b|\b(?:need|needs|needed|must|has to|have to|due)\b$GAP{0,25}\b(?:today|tonight|now)\b|\b(?:pay|send|transfer|wire|zelle|venmo|deposit)\b$GAP{0,40}\b(?:today|tonight)\b|\btime[- ]sensitive\b|\bno time\b|\brunning out of time\b|\blast chance\b|\bquick(?:ly)?\b""", I)

    // -------------------------------------------------------------------------------------------- account in whose name

    private val HOLDER_NAME = Regex("""\b(?:account name|acct name|registered name|name on (?:the|it|that|this) ?(?:account|number|wallet)?|the name|name)(?: is| will (?:show|come|appear|pop)(?: up)?(?: as)?| shows?(?: up)? as| will be|:)\s*["']?([A-Z][\w'.-]+(?: [A-Z][\w'.-]+){0,3})""")
    private val THIRD_PARTY = Regex("""\b(?:(?:it's|its|that's|this is) )?(?:my|a|his|her|our) (friend|wife|husband|brother|sister|cousin|agent|colleague|coworker|uncle|aunt|auntie|mom|mum|dad|boyfriend|girlfriend|partner|manager|accountant|lawyer|secretary|assistant|pastor|business partner|roommate|neighbor|neighbour)'?s (?:account|number|zelle|venmo|cash ?app|cashtag|momo|wallet|paypal)\b|\b(?:in|under) (?:the |my |his |her )?(?:name of [A-Z]\w+|(?:friend|wife|husband|brother|sister|cousin|agent|partner)'?s name)\b""", I)

    // ------------------------------------------------------------------------------------------------------ who is this

    private const val PARENT_WORDS = "mom|mum|mommy|mummy|mama|momma|mother|dad|daddy|papa|pops|father"
    private const val GRAND_WORDS = "grandma|grandmother|granny|grannie|nana|nanna|gran|grandpa|grandfather|grandad|granddad|gramps"
    private const val NOT_ABOUT = "(?<!\\byour )(?<!\\bmy )(?<!\\bhis )(?<!\\bher )(?<!\\btheir )(?<!\\bour )(?<!\\bthe )(?<!\\bur )(?<!\\band )(?<!\\bwith )(?<!\\bfrom )(?<!\\bfor )(?<!\\bto )"
    /** "Hi mom", "Mom it's me": the writer addresses the reader as a parent, so claims to be their child. */
    private val GREETS_PARENT = Regex("""^\W*(?:(?:hi|hey|hello|hiya|heya|yo|dear|morning|good (?:morning|afternoon|evening))[ ,!]*)?($PARENT_WORDS)\b|$NOT_ABOUT\b($PARENT_WORDS),? (?:it's me|its me|this is|i |i'm |im |can you|could you|please|pls|i've |my |are you)""", I)
    private val GREETS_GRANDPARENT = Regex("""^\W*(?:(?:hi|hey|hello|hiya|heya|yo|dear|morning|good (?:morning|afternoon|evening))[ ,!]*)?($GRAND_WORDS)\b|$NOT_ABOUT\b($GRAND_WORDS),? (?:it's me|its me|this is|i |i'm |im |can you|could you|please|pls|i've |my |are you)""", I)
    private val SELF_ROLE = Regex("""\b(?:it's|its|this is|it is|i'm|im|i am)(?: me,?)? (?:your|ur) (?:(?:oldest|eldest|youngest|favorite|favourite|only|big|little|baby) )?(son|daughter|child|kid|boy|girl|grandson|granddaughter|grandchild|grandkid|mom|mum|mother|dad|father|brother|sister|husband|wife|hubby|nephew|niece|uncle|aunt|auntie|cousin|grandma|grandmother|grandpa|grandfather|boss|manager|supervisor|ceo|director|landlord|landlady|property manager)\b""", I)
    private const val KIN = "son|daughter|child|kid|grandson|granddaughter|grandchild|husband|wife|mom|mum|mother|dad|father|brother|sister|nephew|niece"
    private const val TROUBLE = """(?:arrested|in custody|in jail|detained|in (?:the |a )?hospital|in (?:an |a car |a bad )accident|had an accident|been in an accident|hurt|injured|kidnapped|in (?:serious |big )?trouble|being held|locked up|in court|needs? bail)"""
    /** "Your grandson is in custody": a stranger speaking for a relative, the FTC's fake lawyer, officer or doctor. */
    private val ON_BEHALF = Regex("""\byour ($KIN)\b(?: \w+)?$GAP{0,50}?\b$TROUBLE\b""", I)
    private val ITS_ME = Regex("""\b(?:it's|its|it is) me\b|\bguess who\b""", I)
    private val NAME_STOP = setOf("the", "and", "for", "you", "new", "old", "pay", "bank", "home", "work", "office", "rent", "mobile", "cell", "main")

    private fun roleOf(word: String): Role = when (word.lowercase()) {
        "son", "daughter", "child", "kid", "boy", "girl" -> Role.CHILD
        "grandson", "granddaughter", "grandchild", "grandkid" -> Role.GRANDCHILD
        "mom", "mum", "mother", "dad", "father" -> Role.PARENT
        "grandma", "grandmother", "grandpa", "grandfather" -> Role.GRANDPARENT
        "brother", "sister" -> Role.SIBLING
        "husband", "wife", "hubby" -> Role.SPOUSE
        "boss", "manager", "supervisor", "ceo", "director" -> Role.BOSS
        "landlord", "landlady", "property manager" -> Role.LANDLORD
        else -> Role.FAMILY
    }

    internal fun nameKey(s: String): String = s.lowercase().replace(Regex("[^\\p{L}\\p{N} ]"), " ").replace(Regex(" +"), " ").trim()

    /** The words a payee can be called by in a message: the full name, and the first name when it is distinctive. */
    private fun callNames(p: TrustedPayee): List<String> {
        val full = nameKey(p.name)
        if (full.length < 3) return emptyList()
        val first = full.substringBefore(' ')
        return listOfNotNull(full, first.takeIf { it != full && it.length >= 3 && it !in NAME_STOP })
    }

    private fun namedClaim(text: String, payees: List<TrustedPayee>): IdentityClaim? {
        for (p in payees) for (n in callNames(p)) {
            if (n in NAME_STOP) continue
            val q = Regex.escape(n).replace(" ", "\\E +\\Q")
            val m = Regex("""\b(?:it's|its|this is|it is|i'm|im|i am|my name is)(?: me,?)?(?: your (?:\w+ ){1,2})? ?($q)\b|(?:^|[\n.!?,] ?)(?:hi|hey|hello)?,? ?($q) here\b|[-~] ?($q)\s*$|\b(?:love|regards|thanks|cheers|sincerely),? ($q)\s*$""", I).find(text)
            if (m != null) return IdentityClaim(Role.NAMED, p.name, m.value.trim())
        }
        return null
    }

    private fun onBehalfClaim(text: String, payees: List<TrustedPayee>): IdentityClaim? {
        ON_BEHALF.find(text)?.let { return IdentityClaim(roleOf(it.groupValues[1]), words = it.value.trim().take(140), onBehalf = true) }
        for (p in payees) for (n in callNames(p)) {
            val q = Regex.escape(n).replace(" ", "\\E +\\Q")
            Regex("""\b$q\b$GAP{0,50}?\b$TROUBLE\b""", I).find(text)?.let { return IdentityClaim(Role.NAMED, p.name, it.value.trim().take(140), onBehalf = true) }
        }
        return null
    }

    // ---------------------------------------------------------------------------------------------------------- extract

    private fun first(text: String, vararg regexes: Regex): String? {
        for (r in regexes) r.find(text)?.let { return it.value.trim().take(140) }
        return null
    }

    fun extract(message: String, payees: List<TrustedPayee> = emptyList(), phones: PhoneNormalizer = PayeePhone.basic): Extraction {
        val text = prepare(message)
        var strong = first(text, ASK_APP, ASK_VERB, ASK_BY, ASK_NEED, ASK_ROUTE, ASK_GIFT)
        if (strong == null) strong = ASK_REQUEST.findAll(text).firstOrNull { MONEYISH.containsMatchIn(it.value) }?.value?.trim()?.take(140)
        val weak = if (strong == null) first(text, ASK_WEAK) else null
        val numberChange = first(text, NUMBER_CHANGE)
        val accountChange = first(text, ACCOUNT_CHANGE)
        val identity = namedClaim(text, payees)
            ?: SELF_ROLE.find(text)?.let { IdentityClaim(roleOf(it.groupValues[1]), words = it.value.trim()) }
            ?: GREETS_PARENT.find(text)?.let { IdentityClaim(Role.CHILD, words = it.value.trim()) }
            ?: GREETS_GRANDPARENT.find(text)?.let { IdentityClaim(Role.GRANDCHILD, words = it.value.trim()) }
            ?: onBehalfClaim(text, payees)
            ?: ITS_ME.find(text)?.let { IdentityClaim(Role.SOMEONE, words = it.value.trim()) }
        // A receipt or a one-time code is not a request, unless the same text also claims an identity or changed details
        // (no automated notice does that).
        val notice = NOTICE.containsMatchIn(text) && identity == null && numberChange == null && accountChange == null
        val ask = if (notice) null else strong ?: weak
        val found = Destinations.find(text, phones, hasAsk = ask != null)
        val gift = if (ask != null) found.giftCards else null
        val dests = if (gift != null) found.destinations + Destination(DestType.GIFT_CARD, gift, "giftcard", service = if (found.giftCodes) "codes" else "") else found.destinations
        val holder = HOLDER_NAME.find(text)?.groupValues?.get(1)?.trim()
        val callAvoidance = CALL_AVOIDANCE.find(text)?.let { m ->
            // Take the rest of the clause too ("can't talk right now"), so the quote reads naturally.
            val tail = Regex("""^(?: right now| at the moment| now| atm)?""", I).find(text.substring(m.range.last + 1))?.value.orEmpty()
            (m.value + tail).trim().take(140)
        }
        return Extraction(
            text = text, ask = ask, askWeak = strong == null && weak != null, notice = notice, destinations = dests,
            // With a "my number changed" story, a number in the message is the new number even when it is just "It's 646...".
            contactNumbers = if (numberChange != null) (found.contactNumbers + found.otherNumbers).distinct() else found.contactNumbers,
            numberChange = numberChange, accountChange = accountChange, identity = identity,
            secrecy = first(text, SECRECY), callAvoidance = callAvoidance,
            // "can't talk right now" is about the call, not a deadline: look for pressure in the rest of the message.
            urgency = first(if (callAvoidance == null) text else text.replace(callAvoidance, " "), URGENCY),
            thirdParty = first(text, THIRD_PARTY), holderName = holder, giftCards = gift, giftCodes = found.giftCodes,
            payHere = Destinations.PAY_HERE.containsMatchIn(text) || Destinations.TO_THIS_NUMBER.containsMatchIn(text),
        )
    }

    // ----------------------------------------------------------------------------------------------------------- sender

    internal enum class SenderKind { PAYEE_PHONE, PAYEE_NAME, CONTACT, UNKNOWN, UNVERIFIED_NAME, BUSINESS }

    internal class SenderInfo(val kind: SenderKind, val payee: TrustedPayee?, val key: String, val display: String,
                              val phone: PhoneKey?, val matchedPhone: String?)

    private val EMAIL_IN = Regex("""[A-Za-z0-9][A-Za-z0-9._%+-]*@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+""")

    /** A stable key for "the same sender" across messages: the national number, the email address, or the name. */
    fun senderKey(sender: String, phones: PhoneNormalizer = PayeePhone.basic): String {
        val s = sender.trim()
        phones.key(s)?.let { return "tel:" + it.national }
        EMAIL_IN.find(s)?.let { return "mail:" + it.value.lowercase() }
        return if (s.isEmpty()) "" else "name:" + nameKey(s)
    }

    internal fun classify(sender: String, saved: Boolean, payees: List<TrustedPayee>, matcher: PayeeMatcher): SenderInfo {
        val s = sender.trim()
        val key = senderKey(s, matcher.phones)
        val phone = matcher.phones.key(s)
        if (phone != null) {
            for (p in payees) for (n in p.phones) if (PayeePhone.same(matcher.phones.key(n), phone))
                return SenderInfo(SenderKind.PAYEE_PHONE, p, key, p.name, phone, n)
            return SenderInfo(if (saved) SenderKind.CONTACT else SenderKind.UNKNOWN, null, key, s, phone, null)
        }
        // Short codes (5 or 6 digits) are how banks, carriers and delivery firms text. They are never a relative.
        if (s.isNotEmpty() && s.all { it.isDigit() || it == ' ' || it == '-' } && s.count(Char::isDigit) in 3..6)
            return SenderInfo(SenderKind.BUSINESS, null, key, s, null, null)
        val email = EMAIL_IN.find(s)?.value?.lowercase()
        val display = (if (email != null) s.substringBefore('<').trim().trim('"', '\'') else s).ifBlank { email.orEmpty() }
        if (email != null) {
            val d = Destination(DestType.PAY_EMAIL, email, email)
            matcher.owner(d, payees)?.let { return SenderInfo(SenderKind.PAYEE_NAME, it, key, it.name, null, null) }
        }
        val dk = nameKey(display)
        if (dk.length >= 2) payees.firstOrNull { nameKey(it.name) == dk }?.let { return SenderInfo(SenderKind.PAYEE_NAME, it, key, it.name, null, null) }
        return when {
            s.isEmpty() -> SenderInfo(SenderKind.UNKNOWN, null, key, "", null, null)
            saved -> SenderInfo(SenderKind.CONTACT, null, key, display, null, null)
            else -> SenderInfo(SenderKind.UNVERIFIED_NAME, null, key, display, null, null)
        }
    }

    // --------------------------------------------------------------------------------------------------------- evaluate

    private fun relationFor(role: Role): Set<Relationship> = when (role) {
        Role.CHILD -> setOf(Relationship.CHILD)
        Role.GRANDCHILD -> setOf(Relationship.GRANDCHILD)
        Role.PARENT -> setOf(Relationship.PARENT)
        Role.GRANDPARENT -> setOf(Relationship.GRANDPARENT)
        Role.SIBLING -> setOf(Relationship.SIBLING)
        Role.SPOUSE -> setOf(Relationship.SPOUSE)
        Role.FAMILY -> setOf(Relationship.FAMILY)
        Role.BOSS -> setOf(Relationship.BOSS)
        Role.LANDLORD -> setOf(Relationship.LANDLORD)
        else -> emptySet()
    }

    private fun linked(id: IdentityClaim, payees: List<TrustedPayee>): List<TrustedPayee> = when (id.role) {
        Role.NAMED -> payees.filter { nameKey(it.name) == nameKey(id.name) }
        else -> relationFor(id.role).let { want -> payees.filter { Relationship.of(it.relationship) in want && it.relationship.isNotEmpty() } }
    }

    private fun hours(ms: Long): String {
        val h = ms / 3_600_000L
        return when { h <= 0L -> "less than an hour"; h == 1L -> "1 hour"; else -> "$h hours" }
    }

    private const val CLUSTER_MS = 10 * 60_000L

    /** Asks more than 10 minutes apart count separately; the same request read twice a moment apart does not. */
    private fun clusters(times: List<Long>): Int {
        var n = 0; var last = Long.MIN_VALUE
        for (t in times.sorted()) if (last == Long.MIN_VALUE || t - last > CLUSTER_MS) { n++; last = t }
        return n
    }

    /**
     * Decides what one message needs.
     *
     * @param sender phone number, chat display name or email "From" of whoever sent it
     * @param senderIsSavedContact the number is in the phone's contacts
     * @param history earlier payment asks (last 48 hours), for the repeated-ask rule
     */
    fun evaluate(
        message: String, sender: String, senderIsSavedContact: Boolean, payees: List<TrustedPayee>, nowMs: Long,
        history: List<PayAsk> = emptyList(), matcher: PayeeMatcher,
    ): Decision {
        val x = extract(message, payees, matcher.phones)
        val s = classify(sender, senderIsSavedContact, payees, matcher)
        var dests = x.destinations
        // "Send it here": the place to pay is the number the message came from.
        if (x.ask != null && x.payHere && dests.none { it.type == DestType.PHONE_WALLET } && s.phone != null)
            dests = dests + Destination(DestType.PHONE_WALLET, sender.trim(), s.phone.e164.ifEmpty { s.phone.national }, s.phone.national, s.phone.international)
        val ask = x.ask != null && !(x.askWeak && dests.isEmpty())
        val change = x.numberChange ?: x.accountChange
        val base = Decision(Type.NONE, ask = ask, senderKey = s.key, senderIsPhone = s.phone != null,
            senderKnown = s.kind == SenderKind.PAYEE_PHONE || s.kind == SenderKind.PAYEE_NAME || s.kind == SenderKind.CONTACT,
            senderDigits = s.phone?.digits.orEmpty(), numberChange = x.numberChange != null,
            claim = x.identity.takeIf { s.kind == SenderKind.UNKNOWN || s.kind == SenderKind.UNVERIFIED_NAME })
        if (!ask && change == null) return base
        if (s.kind == SenderKind.BUSINESS) return base

        val quotes = ArrayList<String>()
        // The triggering words are kept as written, except that an account or number to pay is cut down to its last 4:
        // a full account is never written to the case or the event log.
        fun quote(q: String?) {
            if (q.isNullOrBlank()) return
            var masked: String = q
            for (d in dests) if (d.type != DestType.GIFT_CARD && d.shown.length > 4) masked = masked.replace(d.shown, "…" + d.last4, ignoreCase = true)
            if (quotes.none { it.equals(masked, true) }) quotes += masked
        }
        val recent = history.filter { it.senderKey == s.key && s.key.isNotEmpty() && nowMs - it.at in 0 until COOLING_OFF_MS }
        // From someone this phone knows, "pick up a gift card for the party" is an errand. It only counts as a place to
        // pay when the codes are wanted back, or the request comes with secrecy, a rush or "I can't talk".
        val giftCounts = x.giftCodes || x.secrecy != null || x.callAvoidance != null || x.urgency != null

        /** Urgency, secrecy and refusing a call: what the FTC and FBI name as the marks of pressure. */
        fun pressure(reasons: MutableList<String>): Int {
            var n = 0
            x.urgency?.let { n++; reasons += "They are rushing you."; quote(it) }
            x.secrecy?.let { n++; reasons += "They ask you to keep it secret."; quote(it) }
            x.callAvoidance?.let { n++; reasons += "They say they can't take a call. That is exactly when to call the number you saved."; quote(it) }
            return n
        }

        return when (s.kind) {
            SenderKind.PAYEE_PHONE, SenderKind.PAYEE_NAME -> {
                val p = s.payee!!
                val counted = dests.filter { it.type != DestType.GIFT_CARD || giftCounts }
                val mine = counted.filter { d -> p.destinations.any { matcher.matches(it, d) } }
                val foreign = (counted - mine.toSet()).mapNotNull { d -> matcher.owner(d, payees.filter { it.id != p.id })?.let { d to it } }
                val fresh = counted - mine.toSet() - foreign.map { it.first }.toSet()
                val reasons = ArrayList<String>()
                val callFirst = "Call ${p.name} on the number you saved before you pay or change anything. Don't use a number from the message."

                // A chat or email account that only carries the payee's name, saying the number changed: the name proves nothing.
                if (s.kind == SenderKind.PAYEE_NAME && x.numberChange != null) {
                    reasons += "The message comes from an account named \"${p.name}\", and a name can be copied by anyone."
                    reasons += "It says their number or phone changed."
                    quote(x.numberChange); if (ask) { reasons += "It asks you to send money."; quote(x.ask) }
                    pressure(reasons)
                    return base.copy(type = Type.IMPERSONATION, alert = ask, payeeId = p.id, candidatePayeeIds = listOf(p.id), who = p.name,
                        title = if (ask) "Someone using ${p.name}'s name says the number changed and asks for money" else "Someone using ${p.name}'s name says the number changed",
                        action = callFirst, reasons = reasons, quotes = quotes, newDestinations = fresh)
                }
                if (ask) {
                    quote(x.ask)
                    val recentPhone = s.matchedPhone?.let { n -> p.phoneAddedAt[n]?.let { nowMs - it in 0 until COOLING_OFF_MS } } ?: false
                    val recentDest = mine.any { d -> p.destinations.any { matcher.matches(it, d) && it.verifiedAt == 0L && p.lastChangeAt > 0 && it.addedAt >= p.lastChangeAt } }
                    val oldAndNamed = mine.isNotEmpty() && fresh.isEmpty() && !recentDest && !recentPhone && s.kind == SenderKind.PAYEE_PHONE
                    if (p.coolingOff(nowMs) && !oldAndNamed) {
                        reasons += "You changed ${p.name}'s saved details ${hours(nowMs - p.lastChangeAt)} ago, and now there is a request to pay."
                        reasons += "A request right after a change is how a scam gets paid. Check with a call first."
                        if (fresh.isNotEmpty()) reasons += "It also names ${fresh.first().describe()}, which is not saved for ${p.name}."
                        x.accountChange?.let { quote(it) }; x.numberChange?.let { quote(it) }
                        pressure(reasons)
                        return base.copy(type = Type.COOLING_OFF, alert = true, payeeId = p.id, candidatePayeeIds = listOf(p.id), who = p.name,
                            title = "${p.name}'s details changed today and now there is a request to pay",
                            action = callFirst, reasons = reasons, quotes = quotes, newDestinations = fresh)
                    }
                    if (fresh.isNotEmpty()) {
                        val d = fresh.first()
                        reasons += "${p.name} asks you to pay to ${d.describe()}. That is not saved for ${p.name}."
                        if (d.type == DestType.BANK_ACCOUNT && p.accountHint.length == 4 && p.destinations.none { it.type == d.type.name && it.fp.isNotEmpty() } && d.last4 == p.accountHint.takeLast(4))
                            reasons += "The last 4 digits match the hint you saved, but 4 digits can't prove the whole account. Confirm it once and ShieldLark will remember it."
                        var extra = pressure(reasons)
                        change?.let { extra++; reasons += "They say their details changed."; quote(it) }
                        val third = x.thirdParty != null || (x.holderName != null && nameKey(x.holderName).split(' ').none { it.length > 1 && it in nameKey(p.name).split(' ') })
                        if (fresh.any { it.type == DestType.GIFT_CARD }) { extra++; reasons += "Gift card codes can't be traced or refunded. Real family, bosses and landlords don't ask for them." }
                        if (fresh.any { it.type == DestType.CRYPTO }) { extra++; reasons += "Crypto payments can't be reversed." }
                        val earlier = recent.filter { it.risky }
                        val before = earlier.flatMap { it.newFps }.toSet()
                        val another = before.isNotEmpty() && fresh.map { matcher.fingerprint(it) }.any { it.isNotEmpty() && it !in before }
                        val times = clusters(earlier.map { it.at } + nowMs)
                        if (another || times >= 3) {
                            reasons += if (another) "This is a different place to pay than the one asked for earlier today." else "This is request number $times today to pay somewhere new."
                            return base.copy(type = Type.VELOCITY, alert = true, payeeId = p.id, candidatePayeeIds = listOf(p.id), who = p.name,
                                title = "${p.name} keeps asking you to pay somewhere new", action = callFirst, reasons = reasons, quotes = quotes, newDestinations = fresh)
                        }
                        if (third) {
                            reasons += "The account is in someone else's name."; quote(x.thirdParty ?: x.holderName)
                            return base.copy(type = Type.NAME_MISMATCH, alert = true, payeeId = p.id, candidatePayeeIds = listOf(p.id), who = p.name,
                                title = "${p.name} asks you to pay into someone else's account", action = callFirst, reasons = reasons, quotes = quotes, newDestinations = fresh)
                        }
                        return base.copy(type = Type.NEW_DESTINATION, alert = extra >= 1, payeeId = p.id, candidatePayeeIds = listOf(p.id), who = p.name,
                            title = "${p.name} asks you to pay somewhere new", action = callFirst, reasons = reasons, quotes = quotes, newDestinations = fresh)
                    }
                    if (foreign.isNotEmpty()) {
                        val (d, other) = foreign.first()
                        reasons += "The message is from ${p.name}, but ${d.describe()} is saved for ${other.name}."
                        var extra = pressure(reasons)
                        change?.let { extra++; reasons += "They say their details changed."; quote(it) }
                        return base.copy(type = Type.NAME_MISMATCH, alert = extra >= 1, payeeId = p.id, candidatePayeeIds = listOf(p.id, other.id), who = p.name,
                            title = "That account is saved for ${other.name}, not ${p.name}", action = callFirst, reasons = reasons, quotes = quotes)
                    }
                    if (mine.isNotEmpty()) return base   // the usual place, asked for from the usual number
                    if (change != null) {
                        reasons += "${p.name} says their details changed and asks for money."
                        quote(change)
                        val extra = pressure(reasons)
                        return base.copy(type = Type.VERIFY_CALLBACK, alert = extra >= 1, payeeId = p.id, candidatePayeeIds = listOf(p.id), who = p.name,
                            title = "${p.name} says their details changed and asks for money", action = callFirst, reasons = reasons, quotes = quotes)
                    }
                    return base
                }
                // No request for money: only "my details changed", and only when the message gives the new number or account.
                if (x.contactNumbers.isEmpty() && fresh.isEmpty()) return base
                reasons += if (x.numberChange != null) "${p.name} says their number changed." else "${p.name} says their account changed."
                reasons += "Confirm it with a call to the number you already have before you save the new one."
                quote(change)
                var extra = (if (x.secrecy != null) 1 else 0) + (if (x.callAvoidance != null) 1 else 0)
                if (x.accountChange != null && fresh.isNotEmpty()) {
                    extra++
                    reasons += "The message gives ${fresh.first().describe()}, which is not saved for ${p.name}."
                }
                pressure(reasons)
                base.copy(type = Type.VERIFY_CALLBACK, alert = extra >= 1, payeeId = p.id, candidatePayeeIds = listOf(p.id), who = p.name,
                    title = if (x.numberChange != null) "${p.name} says their number changed" else "${p.name} says their account changed",
                    action = callFirst, reasons = reasons, quotes = quotes, newDestinations = fresh)
            }

            SenderKind.CONTACT -> {
                // A saved contact with nothing on file: friends share Venmo names every day, so a plain request is left alone.
                // It takes pressure, a changed-details story or someone else's account on top before anything is listed.
                if (!ask) return base
                val counted = dests.filter { it.type != DestType.GIFT_CARD || x.giftCodes || x.secrecy != null || x.callAvoidance != null }
                val fresh = counted.filter { matcher.owner(it, payees) == null }
                val reasons = ArrayList<String>()
                val who = if (s.phone != null || s.display.isBlank()) "your contact" else s.display
                val callFirst = "Call $who on the number in your contacts before you pay. A contact's phone or chat account can be taken over."
                quote(x.ask)
                val soft = if (x.urgency != null) 1 else 0
                var hard = (if (x.secrecy != null) 1 else 0) + (if (x.callAvoidance != null) 1 else 0)
                pressure(reasons)
                change?.let { hard++; reasons += "They say their details changed."; quote(it) }
                if (fresh.isEmpty()) {
                    // Money with no place to pay: only worth a look when a changed-details story comes with secrecy or "can't talk".
                    if (change == null || hard < 2) return base
                    return base.copy(type = Type.VERIFY_CALLBACK, alert = hard + soft >= 3, who = who, title = "Check with $who before you pay",
                        action = callFirst, reasons = listOf("A saved contact asks for money.") + reasons, quotes = quotes)
                }
                if (x.thirdParty != null) { hard++; reasons += "The account is in someone else's name."; quote(x.thirdParty) }
                if (fresh.any { it.type == DestType.GIFT_CARD }) { if (x.giftCodes) hard++; reasons += "Gift card codes can't be traced or refunded." }
                if (fresh.any { it.type == DestType.CRYPTO }) { hard++; reasons += "Crypto payments can't be reversed." }
                val before = recent.filter { it.risky }.flatMap { it.newFps }.toSet()
                val another = before.isNotEmpty() && fresh.map { matcher.fingerprint(it) }.any { it.isNotEmpty() && it !in before }
                if (another) { hard++; reasons += "This is a different place to pay than the one asked for earlier today." }
                if (hard == 0) return base
                val type = when { another && before.size >= 2 -> Type.VELOCITY; change != null -> Type.VERIFY_CALLBACK; x.thirdParty != null -> Type.NAME_MISMATCH; else -> Type.NEW_DESTINATION }
                base.copy(type = type, alert = hard + soft >= 2, who = who, title = "Check with $who before you pay", action = callFirst,
                    reasons = listOf("A saved contact asks you to pay to ${fresh.first().describe()}.") + reasons, quotes = quotes, newDestinations = fresh)
            }

            else -> {
                // A sender this phone does not know. Only a claim about who they are makes this a trusted-payee matter;
                // other scams from strangers are the message screener's job. A scam often comes in two texts, who they are
                // first and the request later, so what this sender said in the last day is read together with this message.
                val earlier = recent.lastOrNull { it.claimRole.isNotEmpty() }?.let { e ->
                    runCatching { IdentityClaim(Role.valueOf(e.claimRole), e.claimName, e.claimWords, e.claimOnBehalf) }.getOrNull()
                }
                val changedEarlier = recent.any { it.numberChange }
                val numberChanged = x.numberChange != null || changedEarlier
                val anyChange = change != null || changedEarlier
                val implied = if (numberChanged) IdentityClaim(Role.SOMEONE, words = x.numberChange.orEmpty()) else null
                val id = x.identity?.takeUnless { it.role == Role.SOMEONE && earlier != null } ?: earlier ?: x.identity ?: implied ?: return base
                val fromEarlier = id === earlier
                if (id.onBehalf) {
                    // "Your grandson is in custody, wire bail": needs the request for money and either a place to pay or pressure.
                    val pressed = x.urgency != null || x.secrecy != null || x.callAvoidance != null
                    if (!ask || !(dests.isNotEmpty() || pressed)) return base
                    val about = linked(id, payees)
                    val one = about.singleOrNull()
                    val whom = one?.name ?: id.who
                    val reasons = ArrayList<String>()
                    reasons += "A sender you don't know says $whom is in trouble and needs money. Scammers pose as police, lawyers and doctors to do this."
                    quote(id.words); quote(x.ask)
                    reasons += "They ask you to send money."
                    dests.firstOrNull()?.let { reasons += "They want it sent to ${it.describe()}." }
                    pressure(reasons)
                    return base.copy(type = Type.IMPERSONATION, alert = true, payeeId = one?.id, candidatePayeeIds = about.take(4).map { it.id }, who = whom,
                        title = "Someone says $whom is in trouble and asks for money",
                        action = "Call $whom on the number you already have before you pay. Then check with someone else in the family.",
                        reasons = reasons, quotes = quotes, newDestinations = dests.filter { matcher.owner(it, payees) == null })
                }
                // A chat display name or email address can't be checked either way. Without a "my number / account changed"
                // story it may simply be the real person, so nothing is raised.
                if (s.kind == SenderKind.UNVERIFIED_NAME && !anyChange) return base
                val matches = linked(id, payees)
                val family = id.role in setOf(Role.CHILD, Role.GRANDCHILD, Role.PARENT, Role.GRANDPARENT, Role.SIBLING, Role.SPOUSE, Role.FAMILY)
                val strong = family || id.role == Role.NAMED || ((id.role == Role.BOSS || id.role == Role.LANDLORD) && matches.isNotEmpty())
                val fires = when {
                    strong -> ask || numberChanged || (x.accountChange != null && dests.isNotEmpty())
                    id.role == Role.BOSS || id.role == Role.LANDLORD -> (ask && (dests.isNotEmpty() || anyChange)) || (anyChange && dests.isNotEmpty())
                    else -> ask && anyChange
                }
                if (!fires) return base
                val reasons = ArrayList<String>()
                val one = matches.singleOrNull()
                reasons += when {
                    s.kind == SenderKind.UNVERIFIED_NAME -> "The sender says they are ${id.who}, from an account this phone can't check."
                    one != null -> "The sender says they are ${id.who}, but this is not a number you saved for ${one.name}."
                    else -> "The sender says they are ${id.who}, from a number that is not in your contacts."
                }
                if (fromEarlier) reasons += "They said who they are in an earlier message."
                quote(id.words)
                x.numberChange?.let { reasons += "They say their number or phone changed."; quote(it) }
                if (x.numberChange == null && changedEarlier) reasons += "Earlier they said their number or phone changed."
                x.accountChange?.let { reasons += "They say their account changed or can't be used."; quote(it) }
                if (ask) { reasons += "They ask you to send money."; quote(x.ask) }
                dests.firstOrNull()?.let { d ->
                    val owner = matcher.owner(d, payees)
                    reasons += if (owner == null) "They want it sent to ${d.describe()}, which is not saved for anyone you trust."
                    else "They name ${d.describe()}, which is saved for ${owner.name}."
                }
                if (dests.any { it.type == DestType.GIFT_CARD }) reasons += "Gift cards can't be traced or refunded. Real family, bosses and landlords don't ask for them."
                pressure(reasons)
                x.thirdParty?.let { reasons += "The account is in someone else's name."; quote(it) }
                val whom = one?.name ?: when (id.role) { Role.SOMEONE -> "the person"; Role.NAMED -> id.name; else -> id.who }
                val redirect = x.accountChange != null && dests.isNotEmpty()
                val title = when {
                    ask && numberChanged -> "Someone says they are ${id.who} with a new number and asks for money"
                    ask -> "Someone says they are ${id.who} and asks for money"
                    numberChanged -> "Someone says they are ${id.who} with a new number"
                    else -> "Someone says they are ${id.who} and gives a new account"
                }
                // "Hi mom, new number" with no request is what a real child sends too: it is listed with the call button, and
                // becomes High risk (one notification) the moment the same sender asks for money. A new account handed over
                // with "we changed banks" is a payment redirect even without the word "pay", so that is High risk at once.
                base.copy(type = Type.IMPERSONATION, alert = ask || redirect, numberChange = numberChanged, payeeId = one?.id,
                    candidatePayeeIds = matches.take(4).map { it.id }, who = id.who,
                    title = title, action = "Call $whom on the number you already have before you reply, pay or save this number.",
                    reasons = reasons, quotes = quotes, newDestinations = dests.filter { matcher.owner(it, payees) == null })
            }
        }
    }
}
