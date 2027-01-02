package app.vigil.security.screening

import android.Manifest
import android.content.Context
import android.content.pm.PackageManager
import android.net.Uri
import android.provider.CallLog
import android.provider.ContactsContract
import android.telephony.TelephonyManager
import androidx.core.content.ContextCompat
import app.vigil.security.core.Prefs
import app.vigil.security.core.Severity

data class NumberVerdict(
    val number: String,
    val severity: Severity,
    val reasons: List<String>,
    val inContacts: Boolean,
    val score: Float,
    /** True for 3-6 digit SMS short codes (banks, 2FA, carriers... and some premium services). Informational only. */
    val isShortCode: Boolean = false,
    /** True for alphanumeric sender IDs such as "AMAZON" (these can be spoofed). */
    val isAlphaSender: Boolean = false,
    /** Something worth knowing before calling back, for the caller card. Never a reason to alert. */
    val note: String? = null,
    val warning: CallerWarning? = null,
    val callReport: CallReport? = null,
)

/**
 * Local caller-reputation: user blocklist, organization blocklist, built-in spam seed
 * numbers, call-back bait (one brief ring from a listed prefix), and the phone numbers on Vigil's threat list.
 * No network required for core detection.
 */
object NumberIntel {
    // International prefixes with a long record of wangiri / premium-rate call-back fraud (FTC, Ofcom, ACMA, CRTC advisories).
    private val RISKY_PREFIXES = listOf(
        // Caribbean NANP (classic one-ring)
        "+1268", "+1284", "+1345", "+1441", "+1473", "+1649", "+1664", "+1721", "+1758", "+1767",
        "+1784", "+1809", "+1829", "+1849", "+1868", "+1869", "+1876", "+1242", "+1246",
        // Premium / shared cost
        "+1900", "+1976",
        // West / Central Africa & others frequently cited in wangiri advisories
        "+232", "+252", "+269", "+224", "+225", "+227", "+228", "+229", "+231", "+236", "+245", "+248",
        "+261", "+262", "+265", "+290", "+355", "+371", "+372", "+375", "+381", "+387", "+389",
        "+590", "+592", "+599", "+675", "+680", "+685", "+688", "+690", "+691", "+850",
        // Satellite / international premium
        "+881", "+882", "+883", "+979"
    )
    private val PREMIUM_DOMESTIC_US = listOf("900", "976") // after country code stripping
    private val userBlocklist = HashSet<String>()
    /** prefix or full number → category from assets/spam_seed_numbers.tsv */
    private val seedPrefixes = LinkedHashMap<String, String>()
    private val seedExact = HashSet<String>()
    private var blocklistLoaded = false
    @Volatile private var seedsLoaded = false
    private const val PREFS = "vigil_number_intel"
    private const val KEY_BLOCK = "blocklist"

    private fun prefs() = runCatching { app.vigil.security.VigilApp.instance.getSharedPreferences(PREFS, Context.MODE_PRIVATE) }.getOrNull()

    /** Load built-in spam seeds from assets (once). */
    fun loadSeeds(ctx: Context) {
        if (seedsLoaded) return
        synchronized(seedPrefixes) {
            if (seedsLoaded) return
            runCatching {
                ctx.assets.open("spam_seed_numbers.tsv").bufferedReader().useLines { lines ->
                    lines.forEach { line ->
                        val t = line.trim()
                        if (t.isEmpty() || t.startsWith("#")) return@forEach
                        val parts = t.split('\t')
                        if (parts.isEmpty()) return@forEach
                        val num = normalize(parts[0])
                        val cat = parts.getOrNull(1) ?: "spam"
                        if (num.isBlank()) return@forEach
                        // Short entries are treated as prefixes; long E.164 as exact
                        if (num.length <= 6 || (num.startsWith("+") && num.length <= 5)) {
                            seedPrefixes[num] = cat
                        } else {
                            seedExact += num
                        }
                    }
                }
            }
            // Always merge hard-coded risky prefixes into seed map
            for (p in RISKY_PREFIXES) seedPrefixes.putIfAbsent(p, "wangiri")
            seedsLoaded = true
        }
    }

    @Synchronized private fun ensureLoaded() {
        if (blocklistLoaded) return
        val sp = prefs() ?: return
        userBlocklist += sp.getStringSet(KEY_BLOCK, emptySet()) ?: emptySet()
        blocklistLoaded = true
    }

    @Synchronized private fun persist() {
        prefs()?.edit()?.putStringSet(KEY_BLOCK, HashSet(userBlocklist))?.apply()
    }

    /** The SIM's country, then the network's. Empty when the phone knows neither (no SIM and no signal). */
    private fun regions(): List<String> {
        val tm = runCatching { app.vigil.security.VigilApp.instance.getSystemService(TelephonyManager::class.java) }.getOrNull() ?: return emptyList()
        return listOf(runCatching { tm.simCountryIso }.getOrNull(), runCatching { tm.networkCountryIso }.getOrNull())
            .mapNotNull { it?.trim()?.uppercase(java.util.Locale.ROOT)?.takeIf { c -> c.length == 2 } }.distinct()
    }

    fun normalize(n: String?): String = PhoneNumbers.normalize(n, regions())

    /** True when the person has a contact whose number starts with [prefix] ("+1876"). */
    private fun hasContactsIn(ctx: Context, prefix: String): Boolean {
        if (ContextCompat.checkSelfPermission(ctx, Manifest.permission.READ_CONTACTS) != PackageManager.PERMISSION_GRANTED) return false
        val phone = ContactsContract.CommonDataKinds.Phone.CONTENT_URI
        return runCatching {
            ctx.contentResolver.query(phone, arrayOf(ContactsContract.CommonDataKinds.Phone._ID),
                "${ContactsContract.CommonDataKinds.Phone.NORMALIZED_NUMBER} LIKE ?", arrayOf("$prefix%"), null)?.use { it.count > 0 } ?: false
        }.getOrDefault(false)
    }

    /** True when one of [ids] ([NoticePreview.identities]) is a saved contact. False without the contacts permission. */
    fun savedContact(ctx: Context, ids: List<String>): Boolean = ids.any { id ->
        if (id.startsWith("tel:")) inContacts(ctx, id.drop(4))
        else ContextCompat.checkSelfPermission(ctx, Manifest.permission.READ_CONTACTS) == PackageManager.PERMISSION_GRANTED && runCatching {
            // A link into the address book can point to an entry that is gone.
            ctx.contentResolver.query(Uri.parse(id), arrayOf(ContactsContract.Contacts._ID), null, null, null)?.use { it.count > 0 } ?: false
        }.getOrDefault(false)
    }

    fun inContacts(ctx: Context, number: String): Boolean {
        if (number.isBlank() || ContextCompat.checkSelfPermission(ctx, Manifest.permission.READ_CONTACTS) != PackageManager.PERMISSION_GRANTED) return false
        val uri = Uri.withAppendedPath(ContactsContract.PhoneLookup.CONTENT_FILTER_URI, Uri.encode(number))
        return runCatching { ctx.contentResolver.query(uri, arrayOf(ContactsContract.PhoneLookup._ID), null, null, null)?.use { it.count > 0 } ?: false }.getOrDefault(false)
    }

    /**
     * Recent calls with this number in the last [windowMs]. Returns (count, one-ring count). A one-ring call is a missed
     * call that Android itself recorded as having rung only briefly. Android records that since version 12; before that a
     * missed call says nothing about how long it rang, so none is counted.
     */
    fun recentCalls(ctx: Context, number: String, windowMs: Long = 60 * 60 * 1000): Pair<Int, Int> {
        if (ContextCompat.checkSelfPermission(ctx, Manifest.permission.READ_CALL_LOG) != PackageManager.PERMISSION_GRANTED) return 0 to 0
        val since = System.currentTimeMillis() - windowMs
        var count = 0; var short = 0
        runCatching {
            val reasons = android.os.Build.VERSION.SDK_INT >= 31
            val regions = regions()
            // The filter address compares phone numbers, so "024 412 3456" in the log still matches the international form.
            ctx.contentResolver.query(Uri.withAppendedPath(CallLog.Calls.CONTENT_FILTER_URI, Uri.encode(number)),
                arrayOf(CallLog.Calls.TYPE, CallLog.Calls.DATE, CallLog.Calls.NUMBER) + (if (reasons) arrayOf(CallLog.Calls.MISSED_REASON) else emptyArray()),
                null, null, null)?.use { c ->
                while (c.moveToNext()) {
                    // That comparison is loose (the last digits), and a one-ring call must be this very number's.
                    if (c.getLong(1) <= since || PhoneNumbers.normalize(c.getString(2), regions) != number) continue
                    count++
                    if (reasons && c.getInt(0) == CallLog.Calls.MISSED_TYPE && c.getLong(3) and CallLog.Calls.USER_MISSED_SHORT_RING != 0L) short++
                }
            }
        }
        return count to short
    }

    /** True when the call log shows an outgoing call to this number, or an answered call longer than 30 seconds. */
    fun talkedBefore(ctx: Context, number: String): Boolean {
        if (number.length < 7 || ContextCompat.checkSelfPermission(ctx, Manifest.permission.READ_CALL_LOG) != PackageManager.PERMISSION_GRANTED) return false
        return runCatching {
            val uri = Uri.withAppendedPath(CallLog.Calls.CONTENT_FILTER_URI, Uri.encode(number))
            ctx.contentResolver.query(uri, arrayOf(CallLog.Calls.TYPE, CallLog.Calls.DURATION), null, null, null)?.use { c ->
                var hit = false
                while (!hit && c.moveToNext()) hit = c.getInt(0) == CallLog.Calls.OUTGOING_TYPE || (c.getInt(0) == CallLog.Calls.INCOMING_TYPE && c.getLong(1) > 30)
                hit
            } ?: false
        }.getOrDefault(false)
    }

    /** [n] is the international form of [raw]. Entries saved before 2.3.1 may still be written as a US number. */
    private fun onUserList(n: String, raw: String?): Boolean =
        synchronized(this) { n in userBlocklist || (raw != null && !raw.contains('+') && PhoneNumbers.usForm(raw) in userBlocklist) }

    /** On the person's own block list or the organization's. These calls are always rejected. */
    fun isBlocked(number: String?): Boolean {
        if (number.isNullOrBlank()) return false
        if (number.any(Char::isLetter)) return app.vigil.security.enterprise.EnterpriseClient.isBlockedSender(number)
        ensureLoaded()
        val n = normalize(number); if (n.isBlank()) return false
        return onUserList(n, number) || app.vigil.security.enterprise.EnterpriseClient.isBlockedSender(n)
    }

    /**
     * The verdict for a saved contact, or a number the person has called or talked with. Neither is a stranger, so none of
     * the guesses about unknown numbers apply. The one thing that still counts is proof: a number the signed threat list
     * proves is a scam is high risk, and says why first. A weaker listing changes nothing for a number the person knows.
     */
    internal fun familiar(number: String, contact: Boolean, listed: app.vigil.security.threatintel.IntelFinding?): NumberVerdict {
        val known = if (contact) "Saved contact" else "You have talked with this number before"
        val effect = listed?.let { app.vigil.security.threatintel.IntelConsult.phone(it) }?.takeIf { it.proof }
            ?: return NumberVerdict(number, Severity.INFO, listOf(known), contact, if (contact) 0.02f else 0.03f)
        return NumberVerdict(number, Severity.HIGH, listOf(effect.reason, known), contact, effect.risk)
    }

    fun assess(ctx: Context, rawNumber: String?, isHidden: Boolean = false): NumberVerdict {
        val v = assessLocal(ctx, rawNumber, isHidden)
        if (isHidden || v.isAlphaSender || rawNumber.orEmpty().any(Char::isLetter)) return v
        val alert = CallerWarnings.match(ctx, v.number) ?: return v
        return CallerWarnings.apply(v, alert)
    }

    /** Keep voice complaints out of the SMS classifier. */
    fun assessCall(ctx: Context, rawNumber: String?, isHidden: Boolean = false): NumberVerdict {
        val v = assess(ctx,rawNumber,isHidden)
        if (isHidden || v.inContacts || v.warning != null || v.severity >= Severity.HIGH ||
            rawNumber.orEmpty().any { it !in "+0123456789 ().-" }) return v
        val report = CallReports.forNumber(ctx,v.number) ?: return v
        return CallReports.apply(v,report)
    }

    private fun assessLocal(ctx: Context, rawNumber: String?, isHidden: Boolean): NumberVerdict {
        ensureLoaded()
        loadSeeds(ctx)
        val trimmed = rawNumber?.trim().orEmpty()
        // "AMAZON", "HSBC-ALERT" ... alphanumeric sender IDs carry letters and no phone number at all
        val alphaSender = trimmed.any { it.isLetter() }
        val number = if (alphaSender) trimmed.uppercase() else normalize(rawNumber)
        val reasons = ArrayList<String>()
        var risk = 0f
        if (alphaSender) {
            reasons += "Alphanumeric sender ID \"$number\" (any sender can claim a brand name here, so it proves nothing)"
            risk += 0.1f
        } else if (isHidden || number.isBlank()) { reasons += "Caller ID withheld (doctors, hospitals and offices often do this)"; risk += 0.2f }
        // Threat intelligence: phone-number indicators only, matched exactly and in international form, with expired
        // entries ignored (ThreatIntelEngine.checkPhone). Asked before anything below can end the check: someone who was
        // talked into calling a scammer back, or into saving the number, has "talked with this number before".
        val listed = if (alphaSender || number.isBlank()) null
            else runCatching { app.vigil.security.threatintel.ThreatIntelEngine.checkPhone(number) }.getOrNull()
        val contact = !alphaSender && inContacts(ctx, number)
        if (contact) return familiar(number, true, listed)
        val userBlocked = !alphaSender && number.isNotBlank() && onUserList(number, rawNumber)
        // Someone you have called, or talked with for more than half a minute, is not a stranger.
        if (!userBlocked && !alphaSender && !isHidden && talkedBefore(ctx, number))
            return familiar(number, false, listed)
        if (userBlocked) { reasons += "On your block list"; risk += 1f }
        if (app.vigil.security.enterprise.EnterpriseClient.isBlockedSender(number)) { reasons += "On your organization's block list"; risk += 1f }

        // Built-in spam seed: an exact number counts against the caller. A country or premium prefix is only a note on the
        // caller card, unless the bait itself is there too (see PhoneNumbers.prefixRisk).
        val seedExactHit = number in seedExact
        if (seedExactHit) { reasons += "Number is on ShieldLark's built-in high-risk spam seed list"; risk += 0.55f }
        val (cnt, short) = if (alphaSender) 0 to 0 else recentCalls(ctx, number)
        val prefixNote = if (alphaSender || seedExactHit) null
            else seedPrefixes.entries.filter { number.startsWith(it.key) }.maxByOrNull { it.key.length }
                ?.let { PhoneNumbers.prefixNote(number, it.key, it.value, regions()) { p -> hasContactsIn(ctx, p) } }

        // Name / alphanumeric brand impersonation
        if (alphaSender) {
            val nameV = NameAndSpamDetector.assessName(number)
            reasons += nameV.reasons
            risk += nameV.score
        }

        var proof = userBlocked || app.vigil.security.enterprise.EnterpriseClient.isBlockedSender(number) || seedExactHit
        if (!alphaSender && number.length >= 7) {
            if (number.startsWith("+1") && PREMIUM_DOMESTIC_US.any { number.removePrefix("+1").startsWith(it) }) {
                reasons += "US premium-rate prefix"; risk += 0.5f; proof = true
            }
            val own = normalize(Prefs.ownNumber)
            if (own.length >= 7) {
                if (number == own) { reasons += "Caller is spoofing YOUR number"; risk += 1f; proof = true }
                else if (number.take(8) == own.take(8) && number.length == own.length) {
                    reasons += "Matches your own number's area code and exchange (a common spoofing trick, though neighbours legitimately share it)"
                    risk += 0.25f
                }
            }
        }

        // A number the signed list proves is a scam counts as proof; a weaker listing adds a little risk and stays under
        // the alert line by itself (IntelConsult.phone).
        if (listed != null) {
            val effect = app.vigil.security.threatintel.IntelConsult.phone(listed)
            reasons += effect.reason
            risk += effect.risk
            if (effect.proof) proof = true
        }

        val bait = PhoneNumbers.prefixRisk(prefixNote, short >= 1)
        if (bait > 0f) {
            reasons.add(0, "This number rang once and hung up in the last hour, and it is from a place or price range used for call-back scams. Don't call it back.")
            risk += bait; proof = true
        } else if (short >= 1) { reasons += "This number rang only briefly and hung up in the last hour"; risk += 0.2f }
        prefixNote?.let { reasons += it.text }
        if (cnt >= 3) { reasons += "$cnt calls in the last hour"; risk += 0.2f }
        if (cnt >= 5) { reasons += "Burst of repeated calls (robocall pattern)"; risk += 0.25f; proof = true }
        val shortCode = !alphaSender && number.isNotEmpty() && !number.startsWith("+") && number.length in 3..6
        if (shortCode && !isHidden) { reasons += "Short code: could be legitimate (bank, 2FA) or a premium service"; risk += 0.15f }

        // With proof (blocklist, exact seed, strong TI, confirmed wangiri) allow full score;
        // pure heuristics stay capped so routine foreign family calls are not auto-scam.
        val score = if (proof) risk.coerceIn(0f, 1f) else risk.coerceIn(0f, 0.49f)
        val sev = when {
            score >= 0.85f -> Severity.CRITICAL
            score >= 0.55f -> Severity.HIGH
            score >= 0.3f -> Severity.MEDIUM
            score > 0.1f -> Severity.LOW
            else -> Severity.INFO
        }
        // Peer reports add context only. They cannot raise severity or reject a call.
        if (app.vigil.security.enterprise.EnterpriseClient.reportedSender(number))
            reasons += "Recently flagged on multiple phones in your organization. Verify the caller independently."
        if (reasons.isEmpty()) reasons += "Unknown number, no local red flags"
        return NumberVerdict(number, sev, reasons.distinct(), false, score, shortCode, alphaSender, prefixNote?.text)
    }

    fun block(number: String) {
        if (!PhoneNumbers.canBlock(number)) return
        ensureLoaded()
        val n = normalize(number)
        if (n.isBlank()) return
        synchronized(this) { userBlocklist += n }
        persist()
    }

    fun unblock(number: String) {
        ensureLoaded()
        synchronized(this) { userBlocklist -= normalize(number); userBlocklist -= PhoneNumbers.usForm(number) }
        persist()
    }

    fun blocklist(): Set<String> {
        ensureLoaded()
        return synchronized(this) { userBlocklist.toSet() }
    }
}
