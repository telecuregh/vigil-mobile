package app.vigil.security.knowledge

/** A recorded security event, reduced to what an answer needs. [level] runs from 0 (info) to 4 (critical). */
data class FactEvent(val ts: Long, val kind: String, val level: Int, val title: String, val detail: String, val source: String, val tags: List<String>)

/** One set of linked warnings as the incident engine reports it. */
data class StoryFact(val title: String, val level: Int, val updatedAt: Long, val events: Int, val sources: List<String>, val why: String, val firstStep: String)

/** What the baseline engine knows, in a form the assistant can quote. Null until that engine is connected. */
data class BaselineView(
    /** True while Vigil is still learning what is normal for this phone, so nothing has been compared yet. */
    val learning: Boolean,
    /** One plain line per change that is still open, newest first ("Dec 20, 3:05 PM · New accessibility service: Quick Support"). */
    val changes: List<String>,
    /** When the phone was last compared with its baseline (Unix ms; 0 if never). */
    val checkedAt: Long,
)

/** An answer made only of what the engines recorded. [route] is the screen that shows the same facts in full. */
data class FactsAnswer(val source: String, val text: String, val route: String?, val saveable: Boolean)

/**
 * Turns the engines' findings into answers to "am I under attack?", "what changed on my phone?", "is this number
 * safe?" and "who is asking me for money?". Everything said here is a recorded finding or a count of them; when there
 * are none the answer says so plainly and never claims the phone is safe. Pure Kotlin, so the wording is unit-tested.
 */
object PhoneFactsText {
    const val DAY = 86_400_000L
    private val LEVELS = listOf("Info", "Low", "Suspicious", "High risk", "Critical")
    fun level(n: Int): String = LEVELS[n.coerceIn(0, 4)]

    fun attack(stories: List<StoryFact>, warnings24h: Int, time: (Long) -> String): FactsAnswer {
        if (stories.isEmpty()) {
            return FactsAnswer("Attack stories", buildString {
                appendLine("ShieldLark does not see an attack in progress.")
                appendLine("An attack story is two or more warnings that share the same number, website or app. There is no open one right now.")
                appendLine(if (warnings24h == 0) "No separate warnings were recorded in the last 24 hours either."
                    else "$warnings24h separate warning${if (warnings24h == 1) " was" else "s were"} recorded in the last 24 hours. Ask \"show alerts\" to see ${if (warnings24h == 1) "it" else "them"}.")
                append("This only covers what ShieldLark's protections saw. Ask \"protection gaps\" to check that none are off.")
            }, "incidents", false)
        }
        val ranked = stories.sortedWith(compareByDescending<StoryFact> { it.level }.thenByDescending { it.updatedAt })
        return FactsAnswer("Attack stories", buildString {
            appendLine(if (ranked.size == 1) "ShieldLark sees 1 possible attack in progress." else "ShieldLark sees ${ranked.size} possible attacks in progress.")
            for (s in ranked.take(3)) {
                appendLine()
                appendLine("${level(s.level)} · ${s.title.take(120)}")
                appendLine("${s.events} linked warnings · last one ${time(s.updatedAt)}" + if (s.sources.isEmpty()) "" else " · from ${s.sources.distinct().take(4).joinToString(", ")}")
                if (s.why.isNotBlank()) appendLine(s.why.take(400))
                if (s.firstStep.isNotBlank()) appendLine("Do first: ${s.firstStep.take(200)}")
            }
            if (ranked.size > 3) appendLine().appendLine("${ranked.size - 3} more in Attack stories.")
            appendLine()
            append("Linked warnings are a reason to stop and check, not proof. Do not pay, share codes or install anything until you have checked with someone you trust.")
        }.trim(), "incidents", true)
    }

    /** Changes recorded as events (tag "drift"), used on their own or under the baseline engine's own list. */
    private fun driftEvents(events: List<FactEvent>, now: Long, days: Int) =
        events.filter { "drift" in it.tags && it.ts in (now - days * DAY)..now }.sortedByDescending { it.ts }

    fun changes(baseline: BaselineView?, events: List<FactEvent>, now: Long, time: (Long) -> String): FactsAnswer {
        val recorded = driftEvents(events, now, 7)
        val lines = baseline?.changes?.takeIf { it.isNotEmpty() } ?: recorded.map { "${time(it.ts)} · ${level(it.level)} · ${it.title.take(140)}" }
        return FactsAnswer("Change Watch", buildString {
            if (baseline?.learning == true) appendLine("ShieldLark is still learning what is normal for this phone, so some changes are not compared yet.")
            if (lines.isEmpty()) {
                appendLine(if (baseline != null) "ShieldLark found no open change on this phone." else "ShieldLark has not recorded any change to this phone's apps or sensitive settings in the last 7 days.")
            } else {
                appendLine(if (lines.size == 1) "1 change needs a look:" else "${lines.size} changes need a look:")
                lines.take(8).forEach { appendLine("• $it") }
                if (lines.size > 8) appendLine("…and ${lines.size - 8} more in Change Watch.")
                appendLine("If a change was you, mark it \"This was me\". If not, remove the app or undo the setting, then check again.")
            }
            if (baseline != null && baseline.checkedAt > 0) appendLine("Last compared ${time(baseline.checkedAt)}.")
            append("ShieldLark watches new apps with special access, accessibility services, device admin apps, default SMS and phone apps, VPN and private DNS, certificates and USB debugging.")
        }.trim(), "baseline", lines.isNotEmpty())
    }

    private val MONEY_WORDS = Regex("\\b(pay|pays|paid|payment|send money|sent money|transfer|wire|deposit|fee|fees|gift cards?|voucher|bitcoin|crypto|momo|mobile money|m-pesa|" +
        "cash app|zelle|venmo|paypal|western union|moneygram|invoice|bank details|account number|loan|refund|owe|owed|bail|ransom)\\b")

    /** Trusted-payee findings, and flagged messages that talk about a payment, from the last [days] days. */
    fun money(events: List<FactEvent>, now: Long, time: (Long) -> String, days: Int = 14): FactsAnswer {
        val recent = events.filter { it.ts in (now - days * DAY)..now }
        val cases = recent.filter { e -> e.tags.any { it == "payee" || it == "payment" } && "payee:verified" !in e.tags }.sortedByDescending { it.ts }
        val messages = recent.filter { e ->
            e !in cases && e.level >= 2 && e.kind in MESSAGE_KINDS && MONEY_WORDS.containsMatchIn((e.title + " " + e.detail).lowercase())
        }.sortedByDescending { it.ts }
        if (cases.isEmpty() && messages.isEmpty()) {
            return FactsAnswer("Trusted payees", "ShieldLark has not recorded anyone asking you for money in the last $days days.\n" +
                "That covers the texts, chats and emails ShieldLark screens. It cannot see calls, or apps you have not let it screen.\n" +
                "If someone is asking now, paste the message after \"Check payment:\" and call the person on the number you saved before sending anything.", "payment", false)
        }
        fun who(e: FactEvent) = e.source.ifBlank { "unknown sender" }.take(60)
        return FactsAnswer("Trusted payees", buildString {
            val senders = (cases + messages).map(::who).distinct()
            appendLine("In the last $days days ShieldLark recorded ${cases.size + messages.size} request${if (cases.size + messages.size == 1) "" else "s"} for money from ${senders.size} sender${if (senders.size == 1) "" else "s"}.")
            if (cases.isNotEmpty()) {
                appendLine().appendLine("Payment warnings")
                cases.take(5).forEach { appendLine("• ${time(it.ts)} · ${who(it)} · ${level(it.level)} · ${it.title.take(120)}") }
                if (cases.size > 5) appendLine("…and ${cases.size - 5} more in Trusted payees.")
            }
            if (messages.isNotEmpty()) {
                appendLine().appendLine("Flagged messages that mention a payment")
                messages.take(5).forEach { appendLine("• ${time(it.ts)} · ${who(it)} · ${level(it.level)} · ${it.title.take(120)}") }
                if (messages.size > 5) appendLine("…and ${messages.size - 5} more in the activity log.")
            }
            appendLine()
            append("Before you pay anyone on this list, call them on a number you already had. A name or number in a message can be faked.")
        }.trim(), "payment", true)
    }

    private val MESSAGE_KINDS = setOf("SMS", "MESSAGE", "EMAIL", "CALL")

    /** True when [event] is about [digits] (its sender, or a "phone:" tag), comparing the last nine digits so +1 and local forms meet. */
    internal fun about(event: FactEvent, digits: String): Boolean {
        if (digits.length < 7) return false
        val tail = digits.takeLast(9)
        fun same(other: String): Boolean { val d = other.filter(Char::isDigit); return d.length >= 7 && d.takeLast(9) == tail }
        return (event.source.none(Char::isLetter) && same(event.source)) || event.tags.any { it.startsWith("phone:") && same(it.substring(6)) }
    }

    fun number(
        shown: String, level: Int, reasons: List<String>, inContacts: Boolean, blocked: Boolean,
        /** What threat intelligence says, already in plain words, or null when it has no entry. */
        intel: String?, events: List<FactEvent>, now: Long, time: (Long) -> String,
        name: String? = null, source: String? = null, reported: Boolean = false,
        callReport: app.vigil.security.screening.CallReport? = null,
    ): FactsAnswer {
        val digits = shown.filter(Char::isDigit)
        val history = events.filter { it.ts in (now - 90 * DAY)..now && it.level >= 2 && about(it, digits) }.sortedByDescending { it.ts }
        val flagged = level >= 2 || blocked || intel != null || history.isNotEmpty() || reported
        return FactsAnswer("Number check", buildString {
            val label = name ?: if (inContacts) "Saved contact" else callReport?.headline ?: "Unknown caller"
            appendLine(if (name != null && source != null) "$label · $source" else label)
            appendLine(shown)
            if (!flagged) {
                if (callReport != null) {
                    if (name != null) appendLine(callReport.headline)
                    append(callReport.detail)
                } else append("No local warnings. Caller ID can be spoofed.")
                return@buildString
            }
            appendLine(when {
                blocked -> "Blocked"
                level >= 3 -> "High risk"
                level == 2 || reported -> "Possible spam"
                else -> "Previous warnings"
            })
            val firstReason = reasons.firstOrNull { it != "Saved contact" && it != "On your block list" }
            if (callReport != null && firstReason?.startsWith(callReport.headline) == true) appendLine(callReport.detail)
            else firstReason?.let { appendLine(it.take(120)) }
            if (intel != null) appendLine(intel.take(120))
            if (history.isNotEmpty()) appendLine("${history.size} flagged · ${time(history[0].ts)} · ${history[0].title.take(70)}")
            append("Do not call back, pay or share codes.")
        }.trim(), "callerid", flagged)
    }

    fun numberNeeded() = FactsAnswer("Number check", "Which number should I check?", "callerid", false)
}
