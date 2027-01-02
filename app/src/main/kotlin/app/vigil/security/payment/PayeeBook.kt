package app.vigil.security.payment

import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import java.security.MessageDigest
import java.security.SecureRandom
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.PBEKeySpec

/**
 * The trusted-payee registry, its verification cases and the short history of payment asks, with no Android in it.
 * [PaymentGuard] owns one instance, keeps it in the encrypted store and turns its outcomes into events and alerts.
 *
 * The HMAC key that fingerprints destinations is created once, lives only inside the encrypted store, and is passed
 * in here so plain JVM tests can supply their own.
 */
class PayeeBook internal constructor(private val key: ByteArray, @Volatile var phones: PhoneNormalizer, store: PayeeStore?) {
    constructor(key: ByteArray = newKey(), phones: PhoneNormalizer = PayeePhone.basic) : this(key, phones, null)

    private val lock = Any()
    private var dirty = false
    private var payeeList: List<TrustedPayee> = store?.payees ?: emptyList()
        set(v) { if (v != field) { field = v; dirty = true } }
    private var standalone: List<TrustedPhone> = store?.phones ?: emptyList()
        set(v) { if (v != field) { field = v; dirty = true } }
    private var caseList: List<VerificationCase> = store?.cases ?: emptyList()
        set(v) { if (v != field) { field = v; dirty = true } }
    private var askList: List<PayAsk> = store?.asks ?: emptyList()
        set(v) { if (v != field) { field = v; dirty = true } }
    private var safeWord: SafeWord? = store?.safeWord
        set(v) { if (v != field) { field = v; dirty = true } }

    /** True once since the last call if anything that is saved has changed. Most screened messages change nothing. */
    fun takeDirty(): Boolean = synchronized(lock) { dirty.also { dirty = false } }

    val matcher: PayeeMatcher get() = PayeeMatcher(key, phones)

    /** What [screen] found, for the caller to turn into one event and at most one notification. */
    class Outcome(
        val case: VerificationCase,
        val decision: PayeeRules.Decision,
        val created: Boolean,
        /** Something new for the history: a new case, a more serious finding, or another place to pay. */
        val log: Boolean,
        /** The case is High risk and has not been notified yet. Call [markNotified] after notifying. */
        val notify: Boolean,
    )

    class Loaded(val book: PayeeBook, val migrated: Boolean)

    // ------------------------------------------------------------------------------------------------------------ reads

    fun payees(): List<TrustedPayee> = synchronized(lock) { payeeList.sortedBy { it.name.lowercase() } }
    fun payee(id: String?): TrustedPayee? = synchronized(lock) { payeeList.firstOrNull { it.id == id } }
    fun standalonePhones(): List<TrustedPhone> = synchronized(lock) { standalone.sortedBy { it.label.lowercase() } }

    /** Open cases first (most serious, then newest), then closed ones, newest first. */
    fun cases(): List<VerificationCase> = synchronized(lock) {
        caseList.sortedWith(compareByDescending<VerificationCase> { it.open }.thenByDescending { it.open && it.alert }.thenByDescending { it.updatedAt })
    }

    fun case(id: String): VerificationCase? = synchronized(lock) { caseList.firstOrNull { it.id == id } }

    /** The name a call-back number is saved under, or null when it is not on file. */
    fun trustedPhoneOwner(number: String): String? = synchronized(lock) {
        val k = phones.key(number) ?: return null
        payeeList.firstOrNull { p -> p.phones.any { PayeePhone.same(phones.key(it), k) } }?.name
            ?: standalone.firstOrNull { PayeePhone.same(phones.key(it.number), k) }?.label
    }

    // ----------------------------------------------------------------------------------------------------------- payees

    private fun storedPhones(raw: List<String>): List<String> {
        val out = ArrayList<String>()
        for (r in raw) {
            val k = phones.key(r) ?: continue
            if (out.none { PayeePhone.same(phones.key(it), k) }) out += k.e164.ifEmpty { r.filter(Char::isDigit) }
        }
        return out
    }

    private fun knownList(m: PayeeMatcher, items: List<Pair<Destination, String>>, now: Long, existing: List<KnownDestination> = emptyList()): List<KnownDestination> {
        val out = ArrayList<KnownDestination>()
        for ((d, label) in items) {
            if (d.type == DestType.GIFT_CARD) continue
            if ((existing + out).any { m.matches(it, d) }) continue
            out += m.known(d, "dst-" + randomHex(4), now, label)
        }
        return out
    }

    /**
     * Adds a payee with details the person already trusts. Adding does not start the 24 hours of extra checks; only a
     * later edit does. [accountHint] is the old version's "last 4 digits" field and is kept for display only.
     */
    fun addPayee(
        name: String, relationship: Relationship?, phoneNumbers: List<String>, destinations: List<Pair<Destination, String>>, now: Long,
        accountHint: String = "", bankLabel: String = "", notes: String = "",
    ): TrustedPayee = synchronized(lock) {
        val p = TrustedPayee(
            id = "payee-" + randomHex(4), name = name.trim().take(60), accountHint = accountHint.filter(Char::isDigit).takeLast(4),
            bankLabel = bankLabel.trim().take(40), phones = storedPhones(phoneNumbers), createdAt = now, notes = notes.take(200),
            relationship = relationship?.name.orEmpty(), destinations = knownList(matcher, destinations, now), updatedAt = now)
        payeeList = payeeList + p
        p
    }

    /**
     * Edits a payee. Changing the call-back numbers or the saved accounts by hand starts 24 hours of extra checks,
     * and a newly added number is not offered for call-backs during that time. Renaming does not.
     */
    fun updatePayee(
        id: String, name: String, relationship: Relationship?, phoneNumbers: List<String>, keepDestinationIds: Set<String>,
        addDestinations: List<Pair<Destination, String>>, now: Long,
    ): TrustedPayee? = synchronized(lock) {
        val old = payeeList.firstOrNull { it.id == id } ?: return null
        val newPhones = storedPhones(phoneNumbers)
        val addedPhones = newPhones.filter { n -> old.phones.none { PayeePhone.same(phones.key(it), phones.key(n)) } }
        val removedPhones = old.phones.filter { o -> newPhones.none { PayeePhone.same(phones.key(it), phones.key(o)) } }
        // Keep the stored spelling of numbers that did not change, so their "added" time carries over.
        val phonesOut = newPhones.map { n -> old.phones.firstOrNull { PayeePhone.same(phones.key(it), phones.key(n)) } ?: n }
        val kept = old.destinations.filter { it.id in keepDestinationIds }
        val added = knownList(matcher, addDestinations, now, kept)
        val detailsChanged = addedPhones.isNotEmpty() || removedPhones.isNotEmpty() || added.isNotEmpty() || kept.size != old.destinations.size
        val p = old.copy(
            name = name.trim().take(60), relationship = relationship?.name.orEmpty(), phones = phonesOut, destinations = kept + added,
            phoneAddedAt = old.phoneAddedAt.filterKeys { it in phonesOut } + addedPhones.associateWith { now },
            updatedAt = now, lastChangeAt = if (detailsChanged) now else old.lastChangeAt)
        payeeList = payeeList.map { if (it.id == id) p else it }
        p
    }

    fun removePayee(id: String): Boolean = synchronized(lock) {
        val had = payeeList.any { it.id == id }
        payeeList = payeeList.filter { it.id != id }
        standalone = standalone.filter { it.payeeId != id }
        had
    }

    fun addTrustedPhone(number: String, label: String, payeeId: String?, now: Long): TrustedPhone? = synchronized(lock) {
        val stored = storedPhones(listOf(number)).firstOrNull() ?: return null
        val t = TrustedPhone(stored, label.trim().take(60), payeeId, now)
        standalone = standalone.filterNot { PayeePhone.same(phones.key(it.number), phones.key(stored)) } + t
        t
    }

    // -------------------------------------------------------------------------------------------------------- screening

    /** Closes open cases nobody acted on for a week, and drops old closed cases and asks. */
    fun tidy(now: Long) = synchronized(lock) {
        caseList = caseList.map { if (it.open && now - it.updatedAt > CASE_EXPIRES_MS) it.copy(status = CaseStatus.EXPIRED.name, closedAt = now) else it }
            .filter { it.open || now - it.closedAt <= CASE_KEEP_MS }
            .let { kept -> if (kept.size > 60) kept.sortedByDescending { it.updatedAt }.take(60) else kept }
        askList = askList.filter { now - it.at in 0..(2 * COOLING_OFF_MS) }.takeLast(200)
    }

    /**
     * Checks one incoming message. Returns null when it needs nothing (most messages). Otherwise opens a verification
     * case, or adds to the open case for the same sender, and says what is worth logging and notifying.
     */
    fun screen(message: String, sender: String, channel: String, senderIsSavedContact: Boolean, now: Long): Outcome? = synchronized(lock) {
        tidy(now)
        val m = matcher
        var d = PayeeRules.evaluate(message, sender, senderIsSavedContact, payeeList, now, askList, m)
        val mark = m.messageMark(message)
        // Remember the ask (for the repeated-ask rule) and, for a sender this phone does not know, who they said they
        // were and whether they said their number changed (for a request that arrives in a later text).
        val claim = d.claim.takeIf { !d.senderKnown }
        val saidChanged = d.numberChange && !d.senderKnown
        if ((d.ask || claim != null || saidChanged) && d.senderKey.isNotEmpty() && askList.none { it.msg == mark && it.senderKey == d.senderKey })
            askList = askList + PayAsk(now, d.senderKey, d.newDestinations.map { m.fingerprint(it) }.filter { it.isNotEmpty() },
                d.ask && d.newDestinations.isNotEmpty(), mark, claim?.role?.name.orEmpty(), claim?.name.orEmpty(), claim?.words.orEmpty().take(80),
                claim?.onBehalf == true, saidChanged)
        if (d.type == PayeeRules.Type.NONE) return null
        if (d.senderKey.isNotEmpty() && caseList.any { it.senderKey == d.senderKey && it.status == CaseStatus.SCAM.name })
            d = d.copy(alert = true, reasons = d.reasons + "You marked an earlier message from this sender as a scam.")

        // Enrich a real payment case without creating another alert or saving the full conversation.
        val tactics = app.vigil.security.ai.VigilAutoReview.paymentSigns(message)
        if (tactics.isNotEmpty()) d = d.copy(reasons = (d.reasons + tactics).distinct())
        val open = caseList.firstOrNull { it.open && !it.manual && (it.payeeId == null || d.payeeId == null || it.payeeId == d.payeeId) && ((d.senderKey.isNotEmpty() && it.senderKey == d.senderKey) || mark in it.seen) }
        val dests = d.newDestinations.map { m.forCase(it) }
        if (open == null) {
            val c = VerificationCase(
                id = "case-" + randomHex(5), openedAt = now, updatedAt = now, type = d.type.name, alert = d.alert, channel = channel.take(40),
                sender = sender.trim().take(120), senderKey = d.senderKey, senderIsPhone = d.senderIsPhone, senderKnown = d.senderKnown,
                payeeId = d.payeeId, candidatePayeeIds = d.candidatePayeeIds, who = d.who, title = d.title, action = d.action,
                reasons = d.reasons.take(12), quotes = d.quotes.take(8), destinations = dests.take(6), numberChange = d.numberChange, seen = listOf(mark))
            caseList = caseList + c
            return Outcome(c, d, created = true, log = true, notify = d.alert)
        }
        if (mark in open.seen) {
            val same = open.copy(channels = (open.channels + open.channel + channel.take(40)).distinct().takeLast(8))
            caseList = caseList.map { if (it.id == same.id) same else it }
            return Outcome(same, d, created = false, log = false, notify = same.alert && !same.notified)
        }
        val moreSerious = d.type.ordinal > PayeeRules.Type.valueOf(open.type).ordinal
        val mergedDests = (open.destinations + dests).distinctBy { it.type + "|" + it.fp + "|" + it.fpNational }.take(6)
        val c = open.copy(
            channels = (open.channels + open.channel + channel.take(40)).distinct().takeLast(8),
            updatedAt = now, type = if (moreSerious) d.type.name else open.type, alert = open.alert || d.alert,
            title = if (moreSerious || (d.alert && !open.alert)) d.title else open.title, action = d.action.ifBlank { open.action },
            payeeId = open.payeeId ?: d.payeeId, candidatePayeeIds = (open.candidatePayeeIds + d.candidatePayeeIds).distinct().take(4),
            who = open.who.ifBlank { d.who }, reasons = (open.reasons + d.reasons).distinct().take(12), quotes = (open.quotes + d.quotes).distinct().take(8),
            destinations = mergedDests, numberChange = open.numberChange || d.numberChange, asks = open.asks + 1, seen = (open.seen + mark).takeLast(20))
        caseList = caseList.map { if (it.id == c.id) c else it }
        val escalated = moreSerious || (d.alert && !open.alert)
        Outcome(c, d, created = false, log = escalated || mergedDests.size > open.destinations.size, notify = c.alert && !open.notified)
    }

    fun markNotified(caseId: String) = synchronized(lock) { caseList = caseList.map { if (it.id == caseId) it.copy(notified = true) else it } }

    /** Remembers the activity-log entry written for a case (a case that grows can have a few; only the newest are kept). */
    fun noteEvent(caseId: String, eventId: Long) = synchronized(lock) {
        if (eventId != 0L) caseList = caseList.map { if (it.id == caseId && eventId !in it.eventIds) it.copy(eventIds = (it.eventIds + eventId).takeLast(8)) else it }
    }

    fun checkAccount(id: String, input: String, channel: String, now: Long): AccountReview = synchronized(lock) {
        require(channel in PaymentReview.channels)
        val p = payeeList.firstOrNull { it.id == id } ?: return AccountReview("Payee no longer available.")
        val signs = PaymentReview.tactics(input)
        val account = PaymentReview.account(input, phones)
        if (account == null && signs.isEmpty()) return AccountReview("Could not compare the account. Enter one full bank account number or IBAN at a time.")
        val m = matcher
        val dest = account?.let(m::forCase)
        val known = account != null && p.destinations.any { m.matches(it, account) }
        if (known && !p.coolingOff(now) && signs.isEmpty()) return AccountReview("Ending ${dest?.last4} matches a saved account. This does not verify the invoice or the sender.")
        tidy(now)
        val prior = p.destinations.filter { DestType.of(it.type) in PaymentReview.banks }
        val reason = when {
            account == null -> "No single bank account to compare. Check each account separately."
            known && !p.coolingOff(now) -> "The account matches, but the message warrants a separate check."
            known -> "The account matches, but the payee was edited within 24 hours."
            prior.isEmpty() -> "No saved bank account for comparison. Verify before paying."
            prior.any { it.last4 == dest?.last4 } -> "The full number differs even though the last four digits match."
            else -> "Different from saved account endings " + prior.map { it.last4 }.distinct().take(4).joinToString() + "."
        }
        val existing = caseList.firstOrNull { it.open && it.manual && it.payeeId == id && it.destinations.singleOrNull()?.fp == dest?.fp }
        val label = dest?.let { "Account ending ${it.last4}" } ?: "Payment request"
        val mark = m.messageMark(input)
        val c = if (existing == null) VerificationCase(
            id = "case-" + randomHex(5), openedAt = now, updatedAt = now,
            type = if (known || dest == null) "VERIFY_CALLBACK" else "NEW_DESTINATION", alert = true, channel = channel,
            sender = "Manual check", senderKey = "", payeeId = id, who = p.name,
            title = "Check ${p.name} · $label", reasons = listOf(reason) + signs, seen = listOf(mark),
            action = "Call a number you already trust before paying.", destinations = listOfNotNull(dest),
            channels = listOf(channel), manual = true
        ) else existing.copy(updatedAt = now, channels = (existing.channels + channel).distinct(),
            reasons = (existing.reasons + reason + signs).distinct().takeLast(12),
            seen = (existing.seen + mark).distinct().takeLast(20),
            asks = existing.asks + if (mark in existing.seen && channel in existing.channels) 0 else 1)
        caseList = caseList.filterNot { it.id == c.id } + c
        AccountReview("$label. $reason See the open check below.", c.id)
    }

    fun recordCallback(expected: VerificationCase, number: String?, result: String, remember: Boolean, now: Long): VerificationCase? = synchronized(lock) {
        val c = caseList.firstOrNull { it.id == expected.id && it.open } ?: return null
        if (c != expected || now - c.updatedAt !in 0..CASE_EXPIRES_MS) return null
        val p = payeeList.firstOrNull { it.id == c.payeeId }
        if (number != null && (p == null || number !in p.callbackPhones(now))) return null
        if (result !in listOf("Confirmed", "Denied", "No answer")) return null
        val keep = remember && result == "Confirmed" && p != null && c.destinations.size <= 1
        val receipt = CallbackReceipt(now, result, number?.takeLast(4).orEmpty(),
            if (number == null) "Independently sourced number" else "Saved number", keep, c.destinations.map { it.last4 })
        val noted = c.copy(callbacks = (c.callbacks + receipt).takeLast(12))
        caseList = caseList.map { if (it.id == c.id) noted else it }
        when (result) {
            "Confirmed" -> markVerified(c.id, keep, now)
            "Denied" -> markScam(c.id, now)
            else -> noted
        }
    }

    /**
     * "They confirmed it": the person called the saved number and the request was real. With [remember], what the
     * message introduced (the new account, and the new number if that was the claim) is saved for the payee. Because
     * it was just confirmed by a call, this does not start the 24 hours of extra checks.
     */
    fun markVerified(caseId: String, remember: Boolean, now: Long): VerificationCase? = synchronized(lock) {
        val c = caseList.firstOrNull { it.id == caseId && it.open } ?: return null
        val closed = c.copy(status = CaseStatus.VERIFIED.name, closedAt = now, updatedAt = now)
        caseList = caseList.map { if (it.id == caseId) closed else it }
        val p = payeeList.firstOrNull { it.id == c.payeeId }
        if (remember && p != null) {
            val add = c.destinations.filter { cd -> cd.fp.isNotEmpty() && cd.type != DestType.GIFT_CARD.name && p.destinations.none { it.type == cd.type && it.fp == cd.fp } }
                .map { KnownDestination("dst-" + randomHex(4), it.type, it.fp, it.fpNational, it.intl, it.last4, it.service, now, now) }
            val newPhone = if (c.numberChange && c.senderIsPhone && !c.senderKnown) storedPhones(listOf(c.sender)).firstOrNull() else null
            val phonesOut = if (newPhone != null && p.phones.none { PayeePhone.same(phones.key(it), phones.key(newPhone)) }) p.phones + newPhone else p.phones
            val updated = p.copy(destinations = p.destinations + add, phones = phonesOut, updatedAt = now)
            payeeList = payeeList.map { if (it.id == p.id) updated else it }
        }
        closed
    }

    /** "It was a scam": the case is closed and later messages from the same sender are always treated as High risk. */
    fun markScam(caseId: String, now: Long): VerificationCase? = synchronized(lock) {
        val c = caseList.firstOrNull { it.id == caseId && it.open } ?: return null
        val closed = c.copy(status = CaseStatus.SCAM.name, closedAt = now, updatedAt = now)
        caseList = caseList.map { if (it.id == caseId) closed else it }
        closed
    }

    // -------------------------------------------------------------------------------------------------------- safe word

    val hasSafeWord: Boolean get() = synchronized(lock) { safeWord != null }

    private fun wordKey(word: String) = word.trim().lowercase().replace(Regex("\\s+"), " ")

    private fun slowHash(word: String, salt: ByteArray, rounds: Int): ByteArray =
        SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256").generateSecret(PBEKeySpec(wordKey(word).toCharArray(), salt, rounds, 256)).encoded

    // The hash is slow on purpose (120,000 rounds, a noticeable part of a second on a phone). It is computed outside
    // the lock, which is held only to read or swap the stored value: message screening and the screen take the same
    // lock and must not wait for a hash.

    /** Keeps only a salted, slow hash: the word itself is never written, so nobody reading the store can learn it. */
    fun setSafeWord(word: String, rounds: Int = SAFE_WORD_ROUNDS): Boolean {
        if (wordKey(word).length < 3) return false
        val salt = ByteArray(16).also { SecureRandom().nextBytes(it) }
        val hashed = SafeWord(hex(salt), hex(slowHash(word, salt, rounds)), rounds)
        synchronized(lock) { safeWord = hashed }
        return true
    }

    fun clearSafeWord() = synchronized(lock) { safeWord = null }

    fun checkSafeWord(word: String): Boolean {
        val s = synchronized(lock) { safeWord } ?: return false
        return MessageDigest.isEqual(slowHash(word, unhex(s.salt), s.rounds), unhex(s.hash))
    }

    // ------------------------------------------------------------------------------------------------------ persistence

    fun encode(): String = synchronized(lock) {
        json.encodeToString(PayeeStore(STORE_VERSION, payeeList, standalone, hex(key), caseList, askList, safeWord))
    }

    companion object {
        /**
         * 1: the first version (2.1.84). 2: call-back verification. 3: the same, after the one-time pass that gives
         * numbers saved as digits only their country code back (see [fullNumber]).
         */
        const val STORE_VERSION = 3
        const val SAFE_WORD_ROUNDS = 120_000
        private val json = Json { ignoreUnknownKeys = true; encodeDefaults = true }

        fun newKey(): ByteArray = ByteArray(32).also { SecureRandom().nextBytes(it) }
        internal fun randomHex(bytes: Int): String = hex(ByteArray(bytes).also { SecureRandom().nextBytes(it) })
        internal fun hex(b: ByteArray): String = b.joinToString("") { "%02x".format(it) }
        internal fun unhex(s: String): ByteArray = ByteArray(s.length / 2) { s.substring(it * 2, it * 2 + 2).toInt(16).toByte() }

        /**
         * Opens a saved store. A file from the first version (payees with a name, a last-4 hint and digit-only phones,
         * no key) is carried over without losing anyone: the payees and their call-back numbers stay, the hint stays a
         * hint, and a new HMAC key is created for the accounts saved from now on.
         */
        fun decode(text: String, phones: PhoneNormalizer = PayeePhone.basic, makeKey: () -> ByteArray = ::newKey): Loaded {
            val s = json.decodeFromString<PayeeStore>(text)
            val hasKey = s.hmacKey.length == 64 && s.hmacKey.all { it in "0123456789abcdef" }
            val migrated = s.version < STORE_VERSION || !hasKey
            val key = if (hasKey) unhex(s.hmacKey) else makeKey()
            if (!migrated) return Loaded(PayeeBook(key, phones, s), false)
            val payees = s.payees.map { p ->
                val numbers = p.phones.map { fullNumber(it, phones) }.distinct()
                p.copy(
                    updatedAt = if (p.updatedAt == 0L) p.createdAt else p.updatedAt, phones = numbers,
                    // The time a number was added by an edit follows the number to its new spelling.
                    phoneAddedAt = p.phoneAddedAt.mapKeys { (n, _) -> fullNumber(n, phones) },
                )
            }
            val saved = s.phones.map { it.copy(number = fullNumber(it.number, phones)) }
            // The old version stored each payee's numbers twice (on the payee and in a separate list). Keep one copy.
            val basic = PayeePhone.basic
            val alone = saved.filter { t ->
                val owner = payees.firstOrNull { it.id == t.payeeId }
                owner == null || owner.phones.none { PayeePhone.same(basic.key(it), basic.key(t.number)) }
            }
            return Loaded(PayeeBook(key, phones, s.copy(version = STORE_VERSION, payees = payees, phones = alone)), true)
        }

        /**
         * 2.1.84 saved every number as digits only, so "+233 24 123 4567" is on disk as 233241234567. On a phone in
         * another country that reads as a local number, the payee's own messages no longer match it, and the call
         * button dials it without the plus. So, once, when an older store is opened: a digits-only number that this
         * phone cannot read as a full international number is tried again with a leading plus, and when a
         * numbering-plan check says that is a real number it is stored in that form ("+233241234567").
         *
         * Numbers the phone already reads in full (a local number valid here, "1 212 ...", "00 233 ...") are left as
         * they are, and so is anything the check does not confirm: a guess here would turn a relative's local number
         * into some other country's.
         */
        internal fun fullNumber(stored: String, phones: PhoneNormalizer): String {
            if (stored.isEmpty() || !stored.all(Char::isDigit)) return stored
            if (stored.length !in 8..15 || stored.startsWith("0")) return stored
            if (phones.key(stored)?.international == true) return stored
            return phones.validE164("+$stored") ?: stored
        }
    }
}
