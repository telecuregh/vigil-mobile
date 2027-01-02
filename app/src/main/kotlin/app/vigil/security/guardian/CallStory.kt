package app.vigil.security.guardian

import kotlinx.serialization.Serializable

/**
 * Joins what happens around calls with people who are not in the contacts. One sign alone means little: many honest calls
 * are long, and many people buy gift cards. Scams have an order: a stranger calls, keeps the person talking, gets them to
 * a store, a bank app or a cash machine, and money leaves. This looks for that order.
 *
 * The patterns come from published warnings: the FTC on gift cards ("stay on the phone while you shop"), the FBI on phantom
 * hackers, cash couriers and Bitcoin machines, banks' own active-call checks, and the mobile money "sent by mistake" trick.
 * See docs/CALL-PATTERNS.md. Pure Kotlin, no Android, so every pattern is tested.
 */
enum class Sign {
    MOVED, LEFT_WIFI, GIFT_CARD, MONEY_APP, CRYPTO, MONEY_SENT, NEW_PAYEE, CASH_OUT, MONEY_IN, CODE, REMOTE_TOOL, SCAM_TALK, SCAM_MESSAGE, PROTECTION_OFF
}

@Serializable data class Fact(val sign: Sign, val at: Long)

/** A call with someone not in the contacts. [end] is 0 while it lasts. [app] is true for a call inside a chat app. */
@Serializable data class StrangerCall(val start: Long, val end: Long = 0, val incoming: Boolean = true, val number: String = "", val app: Boolean = false, val flagged: Boolean = false) {
    fun until(now: Long) = if (end == 0L) maxOf(now, start) else end
    fun minutes(now: Long) = ((until(now) - start) / 60_000L).toInt()
}

enum class Risk { NONE, LOOK, WARN, STOP }

/** [id] names the pattern, so each is said once. [steps] is what happened, in order, in plain words. */
data class Chain(val id: String, val risk: Risk, val title: String, val steps: List<String>, val advice: String)

object CallStory {
    const val DAY = 24 * 3_600_000L
    private const val MIN = 60_000L
    /** From here a call with a stranger is long enough for coaching. */
    const val LONG = 10
    const val VERY_LONG = 25
    private const val AFTER = 60 * MIN

    /** Every pattern that fits now, most serious first. */
    fun read(calls: List<StrangerCall>, facts: List<Fact>, now: Long): List<Chain> {
        val day = calls.filter { now - it.until(now) in 0..DAY }.sortedBy { it.start }
        val out = ArrayList<Chain>()
        for (c in day) {
            val m = c.minutes(now)
            val during = facts.filter { it.at in c.start..c.until(now) }
            val after = facts.filter { it.at > c.until(now) && it.at - c.until(now) <= AFTER && c.end != 0L }
            fun on(s: Sign) = during.any { it.sign == s }
            fun near(s: Sign) = on(s) || after.any { it.sign == s }
            // People ring companies themselves and wait on hold for a long time, so a call they placed needs more.
            val came = c.incoming || c.flagged || day.any { it !== c && it.incoming && it.end != 0L && c.start - it.end in 0..12 * 60 * MIN }
            val who = if (c.number.isBlank()) "a hidden number" else c.number
            val base = "You ${if (c.end == 0L) "have been" else "were"} on a call with $who, not in your contacts" + if (m >= 1) ", for ${minutes(m)}." else "."
            val left = on(Sign.MOVED)
            val leftText = "You left the place where the call began while still on the line."
            val coached = came && (m >= LONG || on(Sign.SCAM_TALK))

            if ((on(Sign.GIFT_CARD) && (came && m >= 2 || m >= 5)) || (near(Sign.GIFT_CARD) && came && m >= 4)) out += Chain("giftcard", if (on(Sign.GIFT_CARD) || m >= LONG) Risk.STOP else Risk.WARN, "Stop. Do not read out the gift card numbers.",
                listOfNotNull(base, leftText.takeIf { left }, "A gift card was bought or used ${if (on(Sign.GIFT_CARD)) "during the call" else "right after it"}."),
                "No company, police or government office is ever paid with gift cards. Hang up. Keep the card and the receipt, and call the number on the back of the card now to freeze it.")
            if ((on(Sign.CRYPTO) && came && m >= 2) || (near(Sign.CRYPTO) && coached)) out += Chain("crypto", if (coached) Risk.STOP else Risk.WARN, "Stop. Do not send crypto.",
                listOfNotNull(base, leftText.takeIf { left }, "Crypto was opened, bought or sent ${if (on(Sign.CRYPTO)) "during the call" else "right after it"}."),
                "Nobody honest asks for crypto over the phone, and it can't be taken back. Hang up. Call someone you trust before you do anything else.")
            val moneyNow = on(Sign.MONEY_SENT) || on(Sign.NEW_PAYEE)
            if (came && m >= 2 && (moneyNow || coached && (near(Sign.MONEY_SENT) || near(Sign.NEW_PAYEE)))) out += Chain("moneysent", if (coached && moneyNow) Risk.STOP else Risk.WARN, "Money moved around a call with a stranger",
                listOfNotNull(base, "A new payee was added.".takeIf { near(Sign.NEW_PAYEE) }, "Money was sent ${if (on(Sign.MONEY_SENT)) "during the call" else "soon after it"}.".takeIf { near(Sign.MONEY_SENT) }),
                "If the caller asked for this payment, call your bank now on the number on your card and say \"I think I was scammed\". Minutes matter.")
            if (came && m >= 5 && near(Sign.CASH_OUT)) out += Chain("cash", Risk.STOP, "Stop. Do not hand over or deposit this cash.",
                listOfNotNull(base, leftText.takeIf { left }, "Cash was taken out ${if (on(Sign.CASH_OUT)) "during the call" else "soon after it"}."),
                "Banks, police and the government never send someone to collect cash or gold, and never ask you to feed cash into a machine. Hang up and call someone you trust.")
            if (c.end == 0L && c.incoming && on(Sign.CODE)) out += Chain("code", Risk.STOP, "Do not read this code to the caller",
                listOf(base, "A security code just arrived while you were talking."), "The code opens your account. Whoever asks for it on the phone is breaking in, even if they say they are your bank.")
            if (on(Sign.PROTECTION_OFF) && came) out += Chain("protection", Risk.STOP, "ShieldLark was switched off during this call",
                listOf(base, "A ShieldLark protection was turned off while you were talking."), "Scammers ask for this first. Hang up, then turn it back on.")
            if (coached && on(Sign.REMOTE_TOOL)) out += Chain("remote", Risk.STOP, "Someone may be controlling this phone",
                listOf(base, "A remote-control app was opened or installed during the call."), "Hang up, close that app and turn on airplane mode. Then change your bank password from another device.")
            // A money message first, the stranger's call after it: "I sent it by mistake, please send it back".
            val got = facts.lastOrNull { it.sign == Sign.MONEY_IN && c.start - it.at in 0..90 * MIN }
            if (got != null && c.incoming) out += Chain("mistake", if (on(Sign.MONEY_APP) || near(Sign.MONEY_SENT)) Risk.STOP else Risk.WARN, "Did they say they sent you money by mistake?",
                listOfNotNull("A message said you received money.", "Then $who called you, not in your contacts.", "You opened a money app during the call.".takeIf { on(Sign.MONEY_APP) }),
                "Those messages are often fake. Check your real balance in the app, not the message. Never send it back yourself: tell them to ask their own provider to reverse it, and never give your PIN.")
            val msg = facts.lastOrNull { it.sign == Sign.SCAM_MESSAGE && c.start - it.at in 0..12 * 60 * MIN }
            if (msg != null && c.incoming) out += Chain("followup", if (on(Sign.MONEY_APP)) Risk.STOP else Risk.WARN, "This call may belong to the scam message you got",
                listOf("ShieldLark warned you about a message earlier.", "Then $who called you, not in your contacts."), "Scammers send a message first and call to follow it up. Hang up and call the real company yourself.")
            if (c.end == 0L && coached && left && out.none { it.risk == Risk.STOP }) out += Chain("coached", Risk.WARN, "Is the caller sending you somewhere?",
                listOf(base, leftText), "If they asked you to go to a store, a bank or a cash machine and stay on the line, it is a scam. Hang up. A real company will let you call back.")
            if (c.end == 0L && coached && on(Sign.MONEY_APP)) out += Chain("moneyapp", Risk.WARN, "A long call, and now a money app",
                listOf(base, "You opened a money app during the call."), PauseRules.ADVICE)
            if (c.end == 0L && came && m >= VERY_LONG && !left) out += Chain("long", Risk.LOOK, "A long call with a stranger",
                listOf(base), "Is anyone asking for money, a code, or to keep this secret? If yes, hang up. If you know them, save the number and ShieldLark will not ask again.")
        }
        // One "department" hands over to the next: tech support, then the bank, then the government.
        val relay = day.filter { it.incoming && it.minutes(now) >= 5 }
        val money = setOf(Sign.MONEY_APP, Sign.MONEY_SENT, Sign.CASH_OUT, Sign.CRYPTO, Sign.GIFT_CARD, Sign.NEW_PAYEE)
        if (relay.map { it.number.ifBlank { "hidden${it.start}" } }.distinct().size >= 2 && relay.sumOf { it.minutes(now) } >= 40) {
            val moved = facts.any { it.sign in money && it.at >= relay.first().start }
            out += Chain("relay", if (moved) Risk.STOP else Risk.WARN, "Several strangers, one after another",
                listOfNotNull("${relay.size} long calls today from numbers not in your contacts, ${minutes(relay.sumOf { it.minutes(now) })} in total.", "Money was opened, moved or taken out after they started.".takeIf { moved }),
                "Being passed from \"support\" to \"your bank\" to \"the government\" is one gang. Stop answering, and call your bank on the number on your card.")
        }
        val repeat = day.filter { it.incoming }.groupBy { it.number }.filterKeys { it.isNotBlank() }.values.maxByOrNull { it.size }
        if (repeat != null && repeat.size >= 4 && repeat.sumOf { it.minutes(now) } >= 10) out += Chain("repeat", Risk.LOOK, "The same stranger keeps calling",
            listOf("${repeat.first().number} reached you ${repeat.size} times today."), "Pressure is a warning sign. If you don't know them, block the number.")
        return out.groupBy { it.id }.map { (_, l) -> l.maxBy { it.risk } }.sortedByDescending { it.risk }
    }

    private fun minutes(m: Int) = if (m == 1) "1 minute" else if (m < 60) "$m minutes" else "${m / 60} h ${m % 60} min"
}

/** What a notification or a text from a bank, store or wallet says happened. Null when it reports nothing about money. */
object MoneyWords {
    private val CODE = Regex("""\b(?:(?:verification|security|one[- ]time|login|sign[- ]?in|access|confirmation|authentication)\s+(?:pass)?(?:code|password|pin)|otp|passcode)\b""")
    private val DIGITS = Regex("""\b\d{4,8}\b|\b\d{3}[- ]\d{3}\b""")
    private val ASKED = Regex("""\b(?:win|chance|save|off|sale|deal|offers?|promo|discount|free|earn|up to|coupon|shop now|ideas?|last[- ]minute|limited)\b""")
    private val GIFT = Regex("""\b(?:e-?)?gift ?cards?\b|\b(?:google play|itunes|steam|razer gold|vanilla(?: visa)?|xbox|playstation)\s+cards?\b""")
    private val GIFT_DONE = Regex("""\b(?:purchased?|bought|activated?|activation|receipt|order(?:ed)?|redeemed?|thank you|charged|spent|transaction|loaded|has been (?:sent|delivered)|payment of|debit)\b""")
    private val CRYPTO = Regex("""\b(?:bitcoin|btc|usdt|usdc|ethereum|eth|crypto|coinflip|bitcoin depot|athena bitcoin)\b""")
    private val DID = Regex("""\b(?:sent|bought|purchased|withdr[ae]w[a-z]*|transferred|deposit(?:ed)?|confirmed|completed)\b""")
    private val CASH = Regex("""\b(?:atm (?:withdrawal|cash)|cash (?:withdrawal|withdrawn|out)|withdrew|withdrawal of|withdrawn)\b""")
    private val PAYEE = Regex("""\b(?:new|added)\b.{0,30}\b(?:payee|recipient|beneficiary)\b|\b(?:payee|recipient|beneficiary)\b.{0,30}\b(?:added|enrolled|registered)\b|enrolled .{0,40}\bzelle\b""")
    private val AMOUNT = Regex("""[$€£₵₦₹]\s?\d|\b(?:usd|ghs|ghc|kes|ksh|ngn|ugx|tzs|rs|inr)\.?\s?\d|\d(?:\.\d\d)?\s?(?:usd|ghs|ghc|cedis|kes|ksh|naira|dollars)\b""")
    private val IN = Regex("""\b(?:you(?:'ve| have)? received|payment received|received (?:a )?(?:payment|transfer|money)|(?:has|was|been) (?:credited|deposited)|credited (?:to|with)|sent you|cash in)\b""")
    private val OUT = Regex("""\b(?:you (?:sent|paid|transferred)|payment (?:sent|of|to|made)|transfer (?:sent|of|to|completed|made)|money sent|debited|wire (?:sent|transfer)|zelle (?:payment|transfer)|your (?:payment|transfer) .{0,60}(?:was sent|has been sent|completed|successful))\b""")
    private val NOT_YET = Regex("""\b(?:declined|failed|due|reminder|request(?:ed|s)?|scheduled|autopay|bill is|invoice|statement|refund(?:ed)?)\b""")

    fun sign(text: String): Sign? {
        val t = text.take(1500).lowercase()
        if (CODE.containsMatchIn(t) && DIGITS.containsMatchIn(t)) return Sign.CODE
        val advert = ASKED.containsMatchIn(t)
        if (GIFT.containsMatchIn(t)) return if (GIFT_DONE.containsMatchIn(t) && !advert) Sign.GIFT_CARD else null
        if (NOT_YET.containsMatchIn(t) || advert) return null
        if (PAYEE.containsMatchIn(t)) return Sign.NEW_PAYEE
        if (CRYPTO.containsMatchIn(t) && DID.containsMatchIn(t)) return Sign.CRYPTO
        if (!AMOUNT.containsMatchIn(t)) return null
        return when {
            CASH.containsMatchIn(t) -> Sign.CASH_OUT
            IN.containsMatchIn(t) -> Sign.MONEY_IN
            OUT.containsMatchIn(t) -> Sign.MONEY_SENT
            else -> null
        }
    }

    private val CRYPTO_APPS = listOf("com.coinbase", "com.binance", "co.mona.android", "com.kraken", "piuk.blockchain", "com.wallet.crypto.trustapp", "io.metamask", "com.bitcoin.mwallet", "com.gemini.android", "com.strike.android", "com.okinc.okex", "com.bybit", "com.kubi.kucoin")
    fun cryptoApp(pkg: String) = CRYPTO_APPS.any { pkg.startsWith(it) }
}
