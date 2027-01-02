package app.vigil.security.payment

import android.content.Context
import android.os.Handler
import android.os.Looper
import android.telephony.TelephonyManager
import android.util.Log
import app.vigil.security.core.AlertDedup
import app.vigil.security.core.CrashReporter
import app.vigil.security.core.EventKind
import app.vigil.security.core.EventLog
import app.vigil.security.core.Feedback
import app.vigil.security.core.Notifier
import app.vigil.security.core.PrivateRecords
import app.vigil.security.core.Severity
import app.vigil.security.core.StoreRecovery
import app.vigil.security.core.StoreStrikes
import app.vigil.security.incident.IncidentCorrelationEngine
import app.vigil.security.screening.NumberIntel
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.serialization.Serializable
import java.io.File
import java.util.Locale
import java.util.UUID

/**
 * Trusted payees: people you pay and call-back verification.
 *
 * When a message says "my number changed, send money here", or asks to pay somewhere that is not on file for that
 * person, Vigil opens a verification case and prompts a call to the number saved *before* the message arrived. It
 * never uses a number from the message to verify, never moves or blocks money, and makes no network calls.
 *
 * The rules ([PayeeRules]) and the registry ([PayeeBook]) are plain Kotlin and unit-tested; this object keeps the
 * registry in the encrypted store and turns its outcomes into events and at most one notification per case.
 */
object PaymentGuard {

    private const val TAG = "PaymentGuard"
    private const val PREFS = "vigil_payee"
    private const val KEY_ENABLED = "enabled"
    private const val FILE = "payment_guard.vjson"

    /** Set by the app at start-up. While it returns false nothing is screened, logged or notified. */
    @Volatile var allowed: () -> Boolean = { true }

    private val lock = Any()
    private val saveLock = Any()
    /** False when the saved store could not be opened: it is then left untouched instead of being overwritten. */
    @Volatile private var canSave = true
    @Volatile private var book = PayeeBook(PayeeBook.newKey(), LibPhoneNormalizer(Locale.getDefault().country))
    @Volatile private var storeFile: PrivateRecords? = null
    @Volatile private var appCtx: Context? = null
    @Volatile private var enabledNow = true

    val storageError: Boolean get() = storeFile?.error == true

    private val _payees = MutableStateFlow<List<TrustedPayee>>(emptyList())
    /** Trusted payees, by name. */
    val payees: StateFlow<List<TrustedPayee>> get() = _payees

    private val _cases = MutableStateFlow<List<VerificationCase>>(emptyList())
    /** Verification cases: open ones first (High risk before listed), then recently closed ones. */
    val cases: StateFlow<List<VerificationCase>> get() = _cases

    private val _lastAlert = MutableStateFlow<PaymentAlert?>(null)
    val lastAlert: StateFlow<PaymentAlert?> get() = _lastAlert

    @Serializable
    data class PaymentAlert(
        val id: String,
        val ts: Long,
        val type: AlertType,
        val summary: String,
        val detail: String,
        val suspiciousValue: String = "",
        val recommendedAction: String
    )

    enum class AlertType {
        DESTINATION_CHANGE,
        UNKNOWN_PAYEE,
        CALLBACK_MISMATCH,
        SUSPICIOUS_LINK,
        PAYMENT_INSTRUCTION,
        NEW_ACCOUNT_NUMBER
    }

    // ---------------------------------------------------------------------------------------------------------- start

    /** Opens the encrypted store (same file as before, so existing payees carry over). Safe to call once at start-up. */
    fun init(ctx: Context) {
        val app = ctx.applicationContext
        appCtx = app
        val phones = LibPhoneNormalizer(region(app))
        val path = File(app.filesDir, FILE)
        var file = PrivateRecords(path)
        storeFile = file
        val strikes = StoreStrikes(app, FILE)
        synchronized(lock) {
            canSave = true
            book = try {
                val loaded = file.read { PayeeBook.decode(it, phones) }
                StoreRecovery.afterOpen(true, path, strikes)
                loaded?.book.also { if (loaded?.migrated == true) runCatching { file.write(loaded.book.encode()) } }
                    ?: PayeeBook(PayeeBook.newKey(), phones)
            } catch (t: Throwable) {
                // The store could not be opened (a Keystore problem or a damaged file). The first time, work from memory:
                // the screen shows that changes cannot be saved, and the file is left untouched in case this passes.
                // The second start in a row, set the file aside and begin a new one, so saving works again. This is an
                // expected outcome with its own message, so it does not go to the crash report (which would show
                // "Vigil closed unexpectedly" at every launch).
                Log.w(TAG, "Failed to load payees")
                val fresh = PayeeBook(PayeeBook.newKey(), phones)
                canSave = StoreRecovery.afterOpen(false, path, strikes) == StoreRecovery.Step.START_FRESH && runCatching {
                    file = PrivateRecords(path)
                    file.read { it }
                    file.write(fresh.encode())
                    storeFile = file
                }.isSuccess
                if (canSave) logLater("Trusted payees need to be added again",
                    "ShieldLark could not open its saved payees on two starts in a row, so it set that file aside and started a new one. " +
                        "Open Trusted payees and add the people you pay again, from numbers you already had.")
                fresh
            }
            book.tidy(System.currentTimeMillis())
            book.takeDirty()
        }
        enabledNow = runCatching { app.getSharedPreferences(PREFS, Context.MODE_PRIVATE).getBoolean(KEY_ENABLED, true) }.getOrDefault(true)
        publish()
        Log.i(TAG, "PaymentGuard ready (${_payees.value.size} payees, ${_cases.value.count { it.open }} open cases)")
    }

    /** One entry in the activity log, written once start-up has finished: the log itself is opened after this object. */
    private fun logLater(title: String, detail: String) {
        runCatching {
            Handler(Looper.getMainLooper()).post {
                Thread { runCatching { EventLog.add(EventKind.SYSTEM, Severity.LOW, title, detail) } }.start()
            }
        }
    }

    /** The country local phone numbers are read in: the SIM's, else the network's, else the phone's language region. */
    private fun region(ctx: Context): String {
        val tm = runCatching { ctx.getSystemService(TelephonyManager::class.java) }.getOrNull()
        val sim = runCatching { tm?.simCountryIso }.getOrNull().orEmpty()
        val net = runCatching { tm?.networkCountryIso }.getOrNull().orEmpty()
        return sim.ifBlank { net }.ifBlank { Locale.getDefault().country }.uppercase(Locale.ROOT)
    }

    private fun publish() {
        _payees.value = book.payees()
        _cases.value = book.cases()
    }

    /** Saves when something that is stored has changed, and refreshes what the screen shows. */
    private fun changed() {
        val wrote = synchronized(saveLock) {
            if (!book.takeDirty()) return
            // Encoded inside the lock, after the flag is cleared, so the last write always holds the newest state.
            val file = storeFile
            if (file != null && canSave) try { file.write(book.encode()) } catch (t: Throwable) { CrashReporter.recordCaught("PaymentGuard.save", t) }
            true
        }
        if (wrote) publish()
    }

    // ------------------------------------------------------------------------------------------------------- settings

    /** The person's own switch (kept in this feature's own preferences file). Off: messages are not checked. */
    var enabled: Boolean
        get() = enabledNow
        set(value) {
            enabledNow = value
            appCtx?.let { c -> runCatching { c.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit().putBoolean(KEY_ENABLED, value).apply() } }
        }

    val hasSafeWord: Boolean get() = book.hasSafeWord
    fun setSafeWord(word: String): Boolean = book.setSafeWord(word).also { changed() }
    fun clearSafeWord() { book.clearSafeWord(); changed() }
    fun checkSafeWord(word: String): Boolean = book.checkSafeWord(word)

    // ------------------------------------------------------------------------------------------------------ screening

    /**
     * Checks one incoming message (SMS, chat notification, or an email's subject and body).
     *
     * @param channel "SMS", "WhatsApp message", "Email"...
     * @param sender the number, chat display name or email "From"
     * @param senderIsSavedContact the sender's number is in the phone's contacts
     * @param userSaid the person's own earlier verdict for this sender or message (1 scam, 0 not a scam), if the caller
     *   already looked it up; a sender or message they marked "not a scam" is never raised
     */
    fun screen(ctx: Context, channel: String, sender: String, text: String, senderIsSavedContact: Boolean, userSaid: Int? = null, scope: String = "") {
        try {
            if (text.isBlank() || !enabledNow || !allowed()) return
            val said = userSaid ?: runCatching { Feedback.override(sender, text) }.getOrNull()
            if (said == 0) return
            // Chat apps show a number when the sender is not saved; ask the phone's contacts so a saved number is known.
            val saved = senderIsSavedContact ||
                (PayeePhone.looksLikePhone(sender) && runCatching { NumberIntel.inContacts(ctx, sender) }.getOrDefault(false))
            val out = synchronized(lock) { book.screen(text, sender, channel, saved, System.currentTimeMillis()) }
            changed()
            if (out == null) return
            val c = out.case
            val tags = listOf("payee", out.decision.tag) + listOfNotNull(out.decision.senderDigits.takeIf { it.isNotEmpty() }?.let { "phone:$it" })
            if (out.log) {
                val event = EventLog.add(EventKind.SECURITY, if (c.alert) Severity.HIGH else Severity.MEDIUM, c.title, describe(c), source = sender.trim(), tags = tags)
                synchronized(lock) { book.noteEvent(c.id, event.id) }
                changed()
            }
            // One notification per case, and never a second one for a text another check already alerted on.
            if (out.notify && AlertDedup.firstMessage(channel, sender, text, scope)) {
                Notifier.alert(ctx, c.title, c.action, Severity.HIGH, route = "payment")
                synchronized(lock) { book.markNotified(c.id) }
                changed()
            }
        } catch (t: Throwable) {
            // Screening other things must go on even if this check fails.
            CrashReporter.recordCaught("PaymentGuard.screen", t)
        }
    }

    /** The event detail: the plain reasons, the quoted words, and what to do. Each line reads on its own. */
    private fun describe(c: VerificationCase): String = buildString {
        c.reasons.forEach { appendLine(it) }
        if (c.quotes.isNotEmpty()) appendLine("They wrote: " + c.quotes.joinToString(", ") { "\"$it\"" })
        append("What to do: ").append(c.action)
    }

    // ---------------------------------------------------------------------------------------------------------- cases

    fun checkAccount(id: String, input: String, channel: String): AccountReview {
        val result = synchronized(lock) { book.checkAccount(id, input, channel, System.currentTimeMillis()) }
        changed()
        return result
    }

    fun recordCallback(expected: VerificationCase, number: String?, result: String, remember: Boolean): Boolean {
        val c = synchronized(lock) { book.recordCallback(expected, number, result, remember, System.currentTimeMillis()) } ?: return false
        changed()
        if (result == "Confirmed") confirmed(c, c.callbacks.last().remembered)
        return true
    }

    /**
     * "They confirmed it": the person called the saved number and the request was real. With [remember], the new
     * account (and the new number, when that was the claim) is saved for the payee.
     */
    fun markVerified(caseId: String, remember: Boolean = false): VerificationCase? {
        val c = synchronized(lock) { book.markVerified(caseId, remember, System.currentTimeMillis()) } ?: return null
        changed()
        confirmed(c, remember)
        return c
    }

    private fun confirmed(c: VerificationCase, remember: Boolean) {
        // The request was real, so it is no longer a sign of an attack either.
        c.eventIds.forEach { IncidentCorrelationEngine.retract(it) }
        runCatching {
            val who = book.payee(c.payeeId)?.name ?: c.who.ifBlank { "the sender" }
            EventLog.add(EventKind.SECURITY, Severity.INFO, "Confirmed by a call: $who",
                "You reported confirming the request by phone." + if (remember && c.payeeId != null) "\nThe new details were saved for $who." else "",
                source = c.sender, tags = listOf("payee", "payee:verified") + phoneTag(c))
        }
    }

    /** "It was a scam": closes the case. Later messages from the same sender are always treated as High risk. */
    fun markScam(caseId: String): VerificationCase? {
        val c = synchronized(lock) { book.markScam(caseId, System.currentTimeMillis()) } ?: return null
        changed()
        runCatching {
            EventLog.add(EventKind.SYSTEM, Severity.INFO, "Marked as a scam: ${c.title}", "You marked this request as a scam.",
                source = c.sender, tags = listOf("payee") + phoneTag(c))
        }
        return c
    }

    private fun phoneTag(c: VerificationCase): List<String> =
        if (c.senderIsPhone) listOfNotNull(book.phones.key(c.sender)?.digits?.let { "phone:$it" }) else emptyList()

    // --------------------------------------------------------------------------------------------------------- payees

    /** Checks a destination the person typed (see [Destinations.parse]) with the phone's own number rules. */
    fun parseDestination(type: DestType, raw: String, service: String = "venmo"): Destination? = Destinations.parse(type, raw, book.phones, service)

    /** True when [raw] can be saved as a call-back number. */
    fun validPhone(raw: String): Boolean = book.phones.key(raw) != null

    fun addTrustedPayee(name: String, relationship: Relationship?, phones: List<String>, destinations: List<Pair<Destination, String>>): TrustedPayee {
        val p = synchronized(lock) { book.addPayee(name, relationship, phones, destinations, System.currentTimeMillis()) }
        changed()
        return p
    }

    /** Edits a payee. Changing numbers or accounts starts 24 hours of extra checks ([COOLING_OFF_MS]). */
    fun editPayee(id: String, name: String, relationship: Relationship?, phones: List<String>, keepDestinationIds: Set<String>,
                  addDestinations: List<Pair<Destination, String>>): TrustedPayee? {
        val p = synchronized(lock) { book.updatePayee(id, name, relationship, phones, keepDestinationIds, addDestinations, System.currentTimeMillis()) }
        changed()
        return p
    }

    fun removePayee(id: String) {
        synchronized(lock) { book.removePayee(id) }
        changed()
    }

    fun payee(id: String?): TrustedPayee? = book.payee(id)

    // ---- Kept from the first version: the assistant, the device self-check and older screens still call these. ----

    /**
     * First-version entry point. [accountHint] used to be "the last 4 digits": four digits are kept as a hint only,
     * while a full account number (6 digits or more) is saved as a keyed fingerprint.
     */
    fun addPayee(name: String, accountHint: String, bankLabel: String = "", phones: List<String> = emptyList(), notes: String = ""): TrustedPayee {
        val account = Destinations.parse(DestType.BANK_ACCOUNT, accountHint, book.phones)
        val p = synchronized(lock) {
            book.addPayee(name, null, phones, listOfNotNull(account?.let { it to bankLabel }), System.currentTimeMillis(), accountHint = accountHint, bankLabel = bankLabel, notes = notes)
        }
        changed()
        return p
    }

    fun addTrustedPhone(number: String, label: String, payeeId: String? = null): TrustedPhone {
        val t = synchronized(lock) { book.addTrustedPhone(number, label, payeeId, System.currentTimeMillis()) }
        requireNotNull(t) { "Not a phone number" }
        changed()
        return t
    }

    fun allPayees(): List<TrustedPayee> = book.payees()

    /** Every call-back number on file: each payee's numbers, then numbers saved on their own. */
    fun allPhones(): List<TrustedPhone> {
        val all = book.payees()
        return all.flatMap { p -> p.phones.map { TrustedPhone(it, p.name, p.id, p.createdAt) } } + book.standalonePhones()
    }

    /**
     * Check one destination typed or pasted by the person (an account, a number, a \$cashtag, a link...). A saved
     * call-back number vouches for its owner; a destination is on file only when its full fingerprint matches.
     */
    fun checkDestination(accountHintOrPhone: String, claimedPayeeName: String = "", accountOnly: Boolean = false): PaymentAlert? {
        val raw = accountHintOrPhone.trim()
        val b = book
        val m = b.matcher
        val all = b.payees()
        var owner: String? = if (accountOnly) null else b.trustedPhoneOwner(raw)
        if (owner == null) {
            val candidates = DestType.entries.filter { it != DestType.GIFT_CARD && !(accountOnly && it == DestType.PHONE_WALLET) }.flatMap { t ->
                if (t == DestType.HANDLE) listOf("venmo", "paypal").mapNotNull { Destinations.parse(t, raw, m.phones, it) }
                else listOfNotNull(Destinations.parse(t, raw, m.phones))
            }
            owner = candidates.firstNotNullOfOrNull { m.owner(it, all)?.name }
        }
        if (owner != null) {
            if (claimedPayeeName.isNotBlank() && !owner.equals(claimedPayeeName.trim(), ignoreCase = true)) {
                return alert(
                    AlertType.DESTINATION_CHANGE,
                    "Payee name mismatch",
                    "The message says \"$claimedPayeeName\", but this destination is saved for \"$owner\". Check with a call to a number you saved earlier, not a number in the message.",
                    mask(raw),
                    "Call the payee on a number from your trusted list, or don't pay."
                )
            }
            return null
        }
        return alert(
            AlertType.UNKNOWN_PAYEE,
            "Unknown payment destination",
            "This destination is not saved for any of your trusted payees.",
            mask(raw),
            "Confirm it with a call to a number you saved earlier before you pay. Add it to the payee only after they confirm it."
        )
    }

    /**
     * Call-back verification: the number to call must already be on file.
     * A replacement number given in a suspicious message is never accepted.
     */
    fun verifyCallback(proposedCallbackNumber: String): PaymentAlert? {
        if (book.trustedPhoneOwner(proposedCallbackNumber) != null) return null
        return alert(
            AlertType.CALLBACK_MISMATCH,
            "Untrusted callback number",
            "The number $proposedCallbackNumber is not one of your saved call-back numbers. Do not call it to \"verify\". Use a number you saved earlier.",
            proposedCallbackNumber,
            "Look the organization up in your trusted list or an official directory. Never call a number from a suspicious message."
        )
    }

    private val PAYMENT_WORDS = listOf(
        "transfer", "wire", "iban", "sort code", "account number", "pay now",
        "update your payment", "new bank details", "send money", "gift card",
        "bitcoin", "crypto", "western union", "moneygram", "zelle", "venmo",
        "change of account", "updated account", "pay to"
    ).map { Regex("""\b${Regex.escape(it)}s?\b""") }
    private val CHARGE_WORDS = Regex("""(?i)\b(?:fraud|charge|refund|transaction|bank|debit|invoice|payment)\b""")
    private val LINK = Regex("""https?://[^\s<>"']+""", RegexOption.IGNORE_CASE)
    private val CALL_THIS = Regex("""(?i)\b(?:call|ring|contact)\s+(?:us\s+)?(?:on|at)?\s*(\+?\d[\d\s\-()]{7,})""")

    /**
     * An on-demand check of text the person pasted (the assistant's "check this message"). It reports what is in the
     * text; it opens no case and logs nothing. Incoming messages go through [screen] instead.
     */
    fun analyzeMessage(text: String, sender: String = ""): List<PaymentAlert> {
        val alerts = mutableListOf<PaymentAlert>()
        val b = book
        val m = b.matcher
        val all = b.payees()
        val x = PayeeRules.extract(text, all, m.phones)
        val lower = x.text.lowercase()
        val paymentLanguage = x.ask != null || PAYMENT_WORDS.any { it.containsMatchIn(lower) }

        // What the trusted-payee rules make of it, with the sender unknown unless the caller knows it.
        val d = PayeeRules.evaluate(text, sender, false, all, System.currentTimeMillis(), emptyList(), m)
        if (d.type != PayeeRules.Type.NONE)
            alerts += alert(AlertType.PAYMENT_INSTRUCTION, d.title, d.reasons.joinToString(" "), sender, d.action)

        if (paymentLanguage) {
            for (dest in x.destinations) {
                if (dest.type == DestType.GIFT_CARD || m.owner(dest, all) != null) continue
                alerts += when (dest.type) {
                    DestType.BANK_ACCOUNT, DestType.IBAN -> alert(
                        AlertType.NEW_ACCOUNT_NUMBER,
                        "New account number in payment message",
                        "The message names ${dest.describe()}, which is not saved for any of your trusted payees.",
                        "…" + dest.last4,
                        "Call the person on a number you saved earlier before you pay."
                    )
                    DestType.PAYMENT_LINK -> alert(
                        AlertType.SUSPICIOUS_LINK,
                        "Payment link in message",
                        "The message asks for a payment through a link: ${dest.shown.take(80)}. Treat it as high risk until you have checked it yourself.",
                        dest.shown,
                        "Do not tap the link. Type the official website yourself if you need to pay."
                    )
                    else -> alert(
                        AlertType.UNKNOWN_PAYEE,
                        "Unknown payment destination",
                        "The message names ${dest.describe()}, which is not saved for any of your trusted payees.",
                        "…" + dest.last4,
                        "Confirm it with a call to a number you saved earlier before you pay."
                    )
                }
            }
            val shownLinks = x.destinations.filter { it.type == DestType.PAYMENT_LINK }.map { it.shown }
            LINK.findAll(text).filter { it.value !in shownLinks }.forEach { link ->
                alerts += alert(
                    AlertType.SUSPICIOUS_LINK,
                    "Payment link in message",
                    "The message combines payment wording with a link: ${link.value.take(80)}. Treat it as high risk until you have checked it yourself.",
                    link.value,
                    "Do not tap the link. Type the official website yourself if you need to pay."
                )
            }
        }

        // "Call this number about your charge": a call-back number that is not on file.
        if (paymentLanguage || CHARGE_WORDS.containsMatchIn(text)) CALL_THIS.findAll(text).forEach { verifyCallback(it.groupValues[1].trim())?.let { a -> alerts += a } }

        alerts.firstOrNull()?.let { _lastAlert.value = it }
        return alerts.distinctBy { it.type to it.suspiciousValue }
    }

    fun raiseAlertsToEventLog(alerts: List<PaymentAlert>) {
        for (a in alerts) {
            EventLog.add(
                EventKind.SECURITY,
                if (a.type == AlertType.CALLBACK_MISMATCH || a.type == AlertType.DESTINATION_CHANGE) Severity.HIGH else Severity.MEDIUM,
                a.summary,
                a.detail + "\nRecommended: " + a.recommendedAction,
                source = a.suspiciousValue,
                tags = listOf("payment", a.type.name.lowercase())
            )
        }
    }

    // ── helpers ─────────────────────────────────────────────────────────────

    /** Accounts are shown by their last 4 only; a short value (a hint, a \$cashtag) is shown as typed. */
    private fun mask(raw: String): String = if (raw.count(Char::isDigit) >= 6) "…" + raw.filter(Char::isDigit).takeLast(4) else raw

    private fun alert(type: AlertType, summary: String, detail: String, value: String, action: String) =
        PaymentAlert(UUID.randomUUID().toString().take(10), System.currentTimeMillis(), type, summary, detail, value, action)
}
