package app.vigil.security.proof

import app.vigil.security.email.MailIntent

/** What Vigil suggests doing. BLOCK means "do not act on it"; Vigil can only stop it itself where Android allows that. */
enum class Decision { ALLOW, WARN, VERIFY, BLOCK }

/**
 * The one card a person reads first: a number, what to do, and four plain answers.
 * @property score how risky it would be to do what it asks, 0 to 100. It is a risk, not a proof.
 */
data class RiskCard(val score: Int, val decision: Decision, val saw: String, val why: String, val wants: String, val next: String)

/**
 * Turns a finished [CaseFile] into a score and a decision. It never looks at a message itself, so it can neither raise an alarm
 * nor clear one: the detectors decide what was found, and this only says how serious that is. Pure Kotlin.
 *
 * Bands: 0 to 19 normal care, 20 to 39 check one thing, 40 to 79 verify another way first, 80 to 100 do not act.
 */
internal object RiskScore {
    /** What the sender is after, by the kind of proof. The first one present is named. */
    private val WANTS: List<Pair<Set<String>, String>> = listOf(
        setOf("session") to "Access to your signed-in account.",
        setOf("billlink") to "Payment through a link supplied in the notice.",
        setOf("jobidentity") to "Your ID and bank details together.",
        setOf("messageaccess") to "Your login details on a page that may imitate your provider.",
        setOf("filepressure") to "A quick response before you can check who shared the file.",
        setOf("conceal") to "To keep your bank from checking the transaction.",
        setOf("checkout", "ticketpay") to "Payment through a method that may offer less protection.",
        setOf("advancefee") to "A payment before you receive the promised funds.",
        setOf("seed") to "Everything in your crypto wallet.",
        setOf("code", "verifyreal", "devicecode", "invitelink", "qrlogin", "ussdpin") to "Your code or PIN, to get into your account.",
        setOf("remote", "techsupport") to "Control of your phone or computer.",
        setOf("safeacct", "cashcourier", "reversal", "overpay", "fakecheck", "walletprompt") to "Your money, moved by you, so it is hard to get back.",
        setOf("giftpay") to "A payment that nobody can call back.",
        setOf("reroute") to "To redirect a payment to another account.",
        setOf("bankchange", "payroll", "boss") to "A payment sent to the wrong account.",
        setOf("bankinfo", "interest", "prizecall") to "Your card or bank details.",
        setOf("ssn", "ssnsuspend") to "Your identity details, to open accounts in your name.",
        setOf("minor") to "Something they can use to control a young person.",
        setOf("agentorder") to "To make an AI helper act against you.",
        setOf("apk", "protectoff", "runcommand", "attachrun") to "To run a harmful program on your phone or computer.",
        setOf("trial") to "Your card number, for charges that keep coming.",
        setOf("appgrant") to "Lasting access to your mail or files.",
        setOf("fee", "prizefee", "loanfee", "walletfee", "jobfee", "recovery", "gold", "delivery", "qrpay") to "A small payment first, and your card details with it.",
        setOf("blackmail", "kidnap", "hitman", "digitalarrest", "gov", "paythreat", "immigration", "utility") to "To frighten you into paying before you can check.",
        setOf("family", "newnumber", "romance", "wrongnum") to "Your trust first, and money after that.",
        setOf("invest", "incomebrag", "task", "jobpay") to "A deposit you will not see again.",
        setOf("reship", "mule") to "To move stolen goods or money through you.",
        setOf("bankcall", "callback", "accountblock") to "You on the phone with them, not with the real company.",
        setOf("rental") to "Money for something that is not theirs to sell.",
        setOf("brandlink", "link", "riskylink") to "You on a site they control.",
    )
    /** Doing what these ask cannot be undone, so they are never less than "do not act". */
    private val HARD = setOf("session", "conceal", "seed", "code", "devicecode", "invitelink", "ussdpin", "remote", "safeacct", "giftpay", "cashcourier", "walletprompt", "apk", "protectoff", "runcommand", "attachrun", "minor", "agentorder")
    private val byWhy: Map<String, String> by lazy { (WANTS.flatMap { it.first } + HARD).distinct().filter { Why.kind(it).isNotEmpty() }.associateBy { Why.kind(it) } }

    private fun kinds(c: CaseFile) = c.clues.mapNotNull { byWhy[it.why] }.toSet()

    fun score(c: CaseFile): Int {
        if (c.sure == Sure.NONE) return 10
        val strong = c.clues.count { it.strong }
        val hard = c.clues.any { it.strong && byWhy[it.why] in HARD }
        // The same trick often leaves several marks. They add a little, never a pile.
        val extra = minOf(((strong - 1).coerceAtLeast(0)) * 4 + (if (c.links.any { it.bad }) 4 else 0) + minOf(c.tactics.size, 3) * 2, 14)
        return when (c.sure) {
            Sure.POSSIBLE -> (30 + extra + (if (strong > 0) 10 else 0) - (if (c.good.isNotEmpty()) 4 else 0)).coerceIn(24, 59)
            Sure.STRONG -> (66 + extra).let { if (hard) maxOf(it, 82) else it }.coerceIn(60, 94)
            Sure.PROVEN -> (86 + extra).coerceIn(86, 98)
            Sure.NONE -> 10
        }.coerceAtLeast(if (c.verification.firstOrNull()?.bad == true) 40 else 0)
    }

    fun decision(score: Int) = when { score < 20 -> Decision.ALLOW; score < 40 -> Decision.WARN; score < 80 -> Decision.VERIFY; else -> Decision.BLOCK }

    fun card(c: CaseFile): RiskCard {
        val score = score(c)
        val decision = decision(score)
        val top = c.numbered.firstOrNull { it.why.isNotBlank() } ?: c.numbered.firstOrNull()
        val kinds = kinds(c)
        val context = c.smsContext.ifEmpty { c.verification }
        val request = context.firstOrNull { it.label == MailIntent.ACTION }
        val wants = when {
            request != null -> context.filter { it.label == MailIntent.ACTION || it.label == MailIntent.METHOD }
                .joinToString(" ") { it.value.trimEnd('.') + "." }
            c.sure == Sure.NONE -> ""
            c.basis != null && c.basis !in setOf(app.vigil.security.core.WarningBasis.MESSAGE, app.vigil.security.core.WarningBasis.MAIL, app.vigil.security.core.WarningBasis.REQUEST) && kinds.isEmpty() -> ""
            else -> WANTS.firstOrNull { (ids, _) -> ids.any { it in kinds } }?.second ?: "ShieldLark cannot tell for certain. Look at what it asks you to do."
        }
        val next = when {
            decision == Decision.ALLOW -> "Nothing to do. If it asks for money or a code later, check again."
            c.basis != null && c.basis !in setOf(app.vigil.security.core.WarningBasis.REQUEST, app.vigil.security.core.WarningBasis.MESSAGE, app.vigil.security.core.WarningBasis.MAIL, app.vigil.security.core.WarningBasis.AI) && c.verification.isEmpty() -> c.basis.guidance
            decision == Decision.VERIFY && c.verification.firstOrNull()?.bad == true -> c.verification.first().note
            c.check.isNotBlank() && decision != Decision.BLOCK -> c.check
            decision == Decision.BLOCK -> "Do not tap, reply, pay or share a code." + (if (c.check.isNotBlank()) " " + c.check else " Reach the person or company on a number you already had.")
            decision == Decision.VERIFY -> "Check first on a number or app you already use, not one from this message."
            else -> "Check one thing before you go on: who really sent this."
        }
        return RiskCard(score, decision, top?.what ?: "Nothing that stands out.", top?.why.orEmpty(), wants, next)
    }

    /** For the voice: the same card in a few short sentences. */
    fun spoken(k: RiskCard): String = listOf(
        when (k.decision) {
            Decision.BLOCK -> "Stop. Risk ${k.score} of 100."
            Decision.VERIFY -> "Pause and check this first. Risk ${k.score} of 100."
            Decision.WARN -> "Check one thing. Risk ${k.score} of 100."
            Decision.ALLOW -> "I found nothing against it. That is not proof that it is safe."
        }, if (k.decision == Decision.ALLOW) "" else k.saw.trimEnd('.') + ".", if (k.decision == Decision.ALLOW || k.wants.isBlank()) "" else k.wants.trimEnd('.') + ".", if (k.decision == Decision.ALLOW) "" else k.next).filter { it.isNotBlank() }.joinToString(" ")
}
