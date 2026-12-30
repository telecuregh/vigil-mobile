package app.vigil.security.incident

/** Local, read-only comparisons. Only fixed labels and detector reasons enter spoken answers. */
internal object ChannelContext {
    enum class Channel(val label: String) {
        EMAIL("Email"), SMS("SMS"), CALL("Call"), WHATSAPP("WhatsApp"), SIGNAL("Signal"),
        TELEGRAM("Telegram"), MESSENGER("Messenger"), INSTAGRAM("Instagram"), CHAT("Message")
    }

    // Notification titles and app display names are untrusted. Do not store arbitrary package names.
    fun tag(pkg: String): String? = when (pkg) {
        "com.whatsapp", "com.whatsapp.w4b" -> "channel:whatsapp"
        "org.thoughtcrime.securesms" -> "channel:signal"
        "org.telegram.messenger", "org.telegram.messenger.web" -> "channel:telegram"
        "com.facebook.orca" -> "channel:messenger"
        "com.instagram.android" -> "channel:instagram"
        else -> null
    }

    fun channel(s: Signal): Channel? = when {
        s.type in RiskLinks.mail -> Channel.EMAIL
        s.type == SignalType.FLAGGED_CALL -> Channel.CALL
        s.type !in RiskLinks.messages -> null
        s.kind == "SMS" -> Channel.SMS
        else -> when (s.facets.singleOrNull { it.startsWith("channel:") }) {
            "channel:whatsapp" -> Channel.WHATSAPP
            "channel:signal" -> Channel.SIGNAL
            "channel:telegram" -> Channel.TELEGRAM
            "channel:messenger" -> Channel.MESSENGER
            "channel:instagram" -> Channel.INSTAGRAM
            else -> Channel.CHAT
        }
    }

    data class Match(val first: Signal, val last: Signal, val number: Boolean) {
        val path = NextRisk.path(last.facets) ?: NextRisk.path(first.facets)
        val explanation: String get() {
            val a = channel(first)!!.label
            val b = channel(last)!!.label
            val link = if (number) "showed the same number" else "contained links to the same site"
            val clue = path?.let {
                val source = if (NextRisk.path(last.facets) != null) b else a
                " The $source warning flagged " + when (it) {
                    NextRisk.Path.ACCESS -> "a remote access request."
                    NextRisk.Path.TRANSFER -> "a transfer or change to payment details."
                    NextRisk.Path.DEBIT -> "a wallet approval request."
                    NextRisk.Path.CODE -> "a private code request."
                    NextRisk.Path.QR -> "a sign-in QR code request."
                    NextRisk.Path.SITE -> "a risky link."
                }
            }.orEmpty()
            return "$a came first, then $b. Both $link.$clue I can't confirm who was behind them."
        }
        val step get() = path?.step ?: if (number)
            "Caller ID can be copied. Call back using a number you already trust."
            else NextRisk.Path.SITE.step
    }

    private val numberFormat = Regex("""\+?[0-9]{10,15}""")

    private fun keys(s: Signal, channel: Channel): List<String> {
        // Do not join an SMS with its own notification, or compare truncated phone suffixes.
        if (channel == Channel.CHAT) return emptyList()
        if (channel == Channel.CALL || channel == Channel.SMS) {
            val n = s.subject.filterNot { it in " ()-." }
            if (n.matches(numberFormat)) return listOf("number:$n") + RiskLinks.keys(s)
        }
        return RiskLinks.keys(s)
    }

    /** Compare across cases as well as within one. Keep the latest earlier event per channel and key. */
    fun latest(entries: List<ReviewOrder.Entry>, anchor: Set<Long>? = null, pinned: Set<Long>? = null): Match? {
        val previous = mutableMapOf<String, MutableMap<Channel,Signal>>()
        var result: Match? = null
        val signals = entries.filterNot { it.privateReview }.flatMap { it.signs }.filter { it.proof && (pinned == null || it.eventId in pinned) }
            .distinctBy { it.eventId }.sortedBy { it.ts }
        for (s in signals) {
            val c = channel(s) ?: continue
            for (key in keys(s,c)) {
                if (key.startsWith("url:") && RiskLinks.key(key.drop(4)) != key) continue
                val prior = previous.getOrPut(key) { mutableMapOf() }
                val earlier = prior.values.filter { it.ts < s.ts && channel(it) != c &&
                    (anchor == null || s.eventId in anchor || it.eventId in anchor) }.maxByOrNull { it.ts }
                if (earlier != null && (result?.last != s || result.first.ts < earlier.ts))
                    result = Match(earlier,s,key.startsWith("number:"))
                if (anchor == null || s.eventId in anchor || prior[c]?.eventId !in anchor) prior[c] = s
            }
        }
        return result
    }
}
