package app.vigil.security.ml

import java.util.Locale

/** A learned wording score never establishes identity, confirms money, or clears other findings. */
internal object MessageContext {
    private val weights by lazy { CONTEXT_WEIGHTS.trim().lineSequence().associate {
        it.substringBefore(' ') to it.substringAfter(' ').toInt()
    } }
    private val token = Regex("[a-z]+")
    private val split = Regex("""[.!?;]+(?:\s+|$)|\n\s*\n""")
    private val space = Regex("""\s+""")
    private val advice = Regex("""\b(?:never|do not|don't|dont|won't|will not|avoid|beware|scammers?|fraudsters?|example|shouldn't|must not|no need to)\b""")
    private val action = Regex("""\b(?:pay|send|click|follow|give|enter|reply|scan|share|wire|forward|authorize|accept|approve|confirm|visit|install|call|transfer|verify|update|reset|log in|sign in|read|remit|deposit|buy|tell me|provide|download)\b""")
    private val routine = Regex("""\b(?:processed|credited|completed|successful(?:ly)?|delivered|shipped|received|renewed|has been paid|is ready|no further action|expires|was changed|was reset|was approved)\b""")
    private val credential = Regex("""\b(?:forward|text|send|share|tell|reply with|read|email|give)\b.{0,52}\b(?:one[ -]time (?:password|code)|login code|passcode|otp|verification code|security code|pairing code|six digits|voucher pin|gift card (?:codes?|numbers?))\b""")
    private val debit = Regex("""\b(?:approve|authorize|accept|confirm)\b.{0,28}\b(?:debit|withdrawal|payment|prompt)\b.{0,30}\b(?:to get paid|to (?:receive|collect|release|claim) (?:your |the )?(?:refund|money|funds|cash|payment))\b""")
    private val scan = Regex("""\bscan\b.{0,30}\b(?:qr|code)\b.{0,75}\b(?:prevent (?:account |mailbox )?(?:closure|suspension)|keep your mailbox active|revalidate your password|avoid suspension|restore (?:mailbox |account )?access)\b""")
    private val redirect = Regex("""\b(?:wire|send|transfer|pay|remit|use)\b.{0,42}\b(?:replacement account|updated bank details|different account|personal wallet instead)\b""")
    private val fee = Regex("""\b(?:pay|send|deposit)\b.{0,36}\b(?:fee|money)\b.{0,38}\b(?:unlock (?:the |your )?next task|release (?:your |the )?(?:winnings|profits|prize)|withdraw your earnings)\b""")
    private val gift = Regex("""\b(?:pay\b.{0,55}\b(?:by|with|using) gift cards?|buy gift cards?\b.{0,50}\b(?:send|share|email)\b.{0,25}\b(?:codes?|numbers?))\b""")
    private val remote = Regex("""\b(?:install\b.{0,28}\bremote access|share your screen)\b""")
    private val refund = Regex("""\b(?:refund|reimbursement)\b""")
    private val quoted = Regex("""(?im)^(?:> |on [^\n]{1,140} wrote:|[- ]*original message[- ]*\r?$)""")
    internal fun score(line: String): Int {
        val words = token.findAll(line.lowercase(Locale.ROOT)).map { it.value }.take(160).toList()
        val features = words.toMutableSet()
        words.zipWithNext { a,b -> features.add(a+"_"+b) }
        return features.sumOf { weights[it] ?: 0 }
    }
    fun familiar(text: String): Boolean {
        if (text.length !in 12..600 || !routine.containsMatchIn(text.lowercase(Locale.ROOT))) return false
        val remaining = text.lowercase(Locale.ROOT).replace("password was reset successfully", "password change completed")
        return !action.containsMatchIn(remaining) && OwnLinks.none(text) && score(text) <= -2000
    }
    private object OwnLinks {
        private val links = Regex("""(?i)(?:https?://|www\.|\b[a-z0-9-]+\.[a-z]{2,}|@|\d(?:[ ()+-]*\d){8,})""")
        fun none(text: String) = !links.containsMatchIn(text)
    }
    /** Manual and automatic checks share the same explicit request patterns. */
    fun evidence(raw: String): Proof? {
        val text = raw.take(12000).lowercase(Locale.ROOT).replace('’','\'')
        if (!action.containsMatchIn(text)) return null
        val current = text.take(quoted.find(text)?.range?.first ?: text.length)
        val asked = Genuine.asked(current)
        for (piece in split.splitToSequence(asked).take(64)) {
            val s = piece.replace(space, " ")
            if (s.length !in 12..900 || advice.containsMatchIn(s) || !action.containsMatchIn(s)) continue
            val finding = when {
                credential.containsMatchIn(s) -> Proof("code","Someone wants a private code sent to them. Keep it to yourself.",true)
                debit.containsMatchIn(s) && !ScamWorld.declinedApproval(s) -> Proof("walletprompt","Asks you to approve a debit to receive money. Check the wallet directly.",true)
                scan.containsMatchIn(s) -> Proof("qrlogin","Pressure to scan a code to keep account access. Open the service independently.",true)
                redirect.containsMatchIn(s) -> Proof("bankchange","Asks you to change where a payment goes. Check with the recipient using a known number.",false)
                gift.containsMatchIn(s) -> Proof("giftpay","Gift card payment requests are risky. Keep the codes private.",true)
                remote.containsMatchIn(s) && refund.containsMatchIn(s) -> Proof("remote","A refund should not require screen sharing or remote access.",true)
                fee.containsMatchIn(s) -> Proof("advancefee","Asks for payment before releasing earnings or a prize.",true)
                else -> continue
            }
            return finding
        }
        return null
    }
}
