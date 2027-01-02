package app.vigil.security.email

import app.vigil.security.ml.Advice
import app.vigil.security.ml.IntentCue
import app.vigil.security.ml.PublicationMail
import app.vigil.security.ml.UrlVerdict
import app.vigil.security.ml.UrlRedirects
import app.vigil.security.ml.UrlFeaturizer
import app.vigil.security.proof.Row
import org.jsoup.Jsoup

/** Describes observable requests, never authenticates a sender or opens a URL. */
internal object MailIntent {
    const val NO_REQUEST = "No clear request found in the text checked."
    const val ACTION = "What they ask you to do"
    const val METHOD = "How they ask"
    const val REASON = "Stated reason"
    const val PRESSURE = "Timing and pressure"
    private val footer = Regex("""(?i)\b(?:unsubscribe|privacy policy|manage preferences|view in browser|terms and conditions|opt out)\b""")
    private val click = Regex("""(?i)\b(?:click|tap|follow|open|visit|view|review|download|verify|confirm|activate|restore|unlock|claim|redeem|sign in|log in|pay|shop|buy|order|track|update|reset|secure|access|continue|register|book|join|read more)\b""")
    private val sensitive = Regex("""(?i)\b(?:password|passcode|pin|otp|code|credentials|recovery phrase|bank details|card number|account number|social security number)\b""")
    private val give = Regex("""(?i)\b(?:reply|respond|send|enter|submit|provide|confirm|share|tell|forward|give|text|read back|type|fill in|upload)\b""")
    private val quotedHistory = Regex("""(?i)(?:on .{1,180} wrote:|[- ]*original message[- ]*|[- ]*forwarded message[- ]*)""")
    private val messenger = Regex("""(?i)\b(?:whatsapp|telegram|signal)\b""")
    private val reply = Regex("""(?i)\b(?:reply|respond|email back)\b""")
    private val bank = Regex("""(?i)\b(?:wire|bank transfer|bank account)\b""")
    private val qr = Regex("""(?i)\b(?:scan|use) (?:the |this )?qr\b""")
    private val attachment = Regex("""(?i)\b(?:open|download|review) (?:the |this )?attach""")
    private val transfer = Regex("""(?i)\b(?:pay (?:now|the|your|this|us|me|via|by)|send (?:us |me )?(?:money|funds|payment|the remainder)|(?:wire|transfer|deposit) (?:the|your|this|it|funds|money)|(?:buy|purchase|send) (?:\w+ ){0,3}gift cards?|(?:pay|transfer|wire|send)\s*[$£€₵]\s*\d)""")
    private val login = Regex("""(?i)\b(?:sign in|log in|(?:verify|confirm|unlock|restore|secure|update|validate|reactivate) (?:your |the )?(?:account|identity|login|payment|access|details))\b""")
    private val install = Regex("""(?i)\b(?:install|allow remote access|share your screen|enable macros|run the installer)\b""")
    private val call = Regex("""(?i)\b(?:call|dial|phone) (?:us|me|our|now|back|support|this|the|at|\+?\d)""")
    private val sale = Regex("""(?i)\b(?:clearance|sale|special offer|promo code|discount|shop now|save \d+%|\d+% off)""")
    private val receipt = Regex("""(?i)\b(?:receipt|payment (?:received|confirmed|was successful)|received (?:your payment|a deposit)|has been paid|was completed|balance is|order confirmation|appointment reminder|statement is available|your (?:security|verification) code is)\b""")
    private val deadline = Regex("""(?i)\b(?:urgent(?:ly)?|immediately|asap|act now|right away|final (?:notice|warning)|within \d+ (?:minutes?|hours?|days?)|(?:ends?|expires?) (?:today|tonight|soon)|today only|last chance)\b""")
    private val threat = Regex("""(?i)\b(?:avoid|prevent|or (?:else|your)|will be|has been|is now|we will|risk)\b[^.!?\n]{0,60}\b(?:losing|loss|suspension|suspended|locked|closed|closure|blocked|deleted|termination|deactivated|restricted|penalty|arrest)\b""")
    private val ignore = Regex("""(?i)\b(?:do not|don't|never|avoid) (?:click|open|send|share|reply|call|pay|install|follow|give|enter|transfer)\b[^.!?;\n,]*""")
    private val reported = Regex("""(?i)\b(?:(?:i|we|they|he|she) (?:will|can|may|might|have to|plan to|already|need to)|(?:i|we|they|he|she)['’]ll|you (?:do not|don['’]t) need to|no need to)\s+(?:pay|wire|transfer|send|reply|provide|share|install|call|open|scan|confirm|verify)\b[^.!?;\n,]*?(?=\b(?:but|however|please|could you|can you)\b|[.!?;\n,]|$)""")
    private val web = Regex("""(?i)https?://[^\s<>"']+""")
    private val clean = Regex("""[\p{Cc}\p{Cf}\s]+""")
    private fun display(s: String) = clean.replace(s, " ").trim().take(72)
    private val actionVerb = Regex("""(?i)\b(?:buy|pay|wire|send|transfer|deposit|reply|call|install|open|forward|share|enter|provide|submit|give|tell|confirm|verify|click|sign in|log in|download|scan|allow|activate|redeem|claim|dial|text|upload|return|purchase|read back)\b""")
    private val topic = Regex("""(?i)\b(?:your|a|the|my) (?:wire transfer|deposit|transfer|purchase|call|payment)\b|\bwire transfer (?:was|is|has)\b""")
    fun actionableQuote(ask: String, text: String): Boolean {
        if (ask.isBlank()) return false
        val quote = clean.replace(ask, " ").trim()
        val active = clean.replace(ignore.replace(Advice.without(text.take(20_000)), " "), " ")
        if (!active.contains(quote,true)) return false
        return actionVerb.containsMatchIn(topic.replace(web.replace(quote," "), " "))
    }

    /** A quoted instruction must carry the risky action itself. An unrelated URL elsewhere is not enough. */
    fun consequential(ask: String): Boolean {
        val words = web.replace(ask, " ")
        return listOf(transfer, login, install, call, attachment, qr).any { it.containsMatchIn(words) } ||
            (give.containsMatchIn(words) && sensitive.containsMatchIn(words)) ||
            app.vigil.security.ml.ScamJudge.neverAsked(words)
    }

    private val references = Regex("""(?i)\b(?:unsubscribe|subscription preferences|mailing list|newsletters?|weekly digest|listinfo|in this (?:issue|edition)|list archives?|leave (?:us )?a review|rate (?:us|your experience)|give us feedback|share your feedback|take (?:our|a) survey)\b""")
    private val riskyTopic = Regex("""(?i)\b(?:accounts?|passwords?|credentials?|passcode|pin|otp|gift cards?|bank|cards?|invoice|wallet|cash|refund|billing|payments?|transfer|deposit|crypto\w*|bitcoin|login|sign[ -]?in|verify|authenticate|activate|claim|win|won|prize|urgent\w*|immediately|unlock|suspend\w*|restricted|penalty|fees?|install|attachment|download|upload|qr|whatsapp|telegram|confidential)\b|[$£€]\s?\d""")

    /** An unfamiliar reference in a newsletter or a feedback request does not
     * corroborate a wording score. Only eligible after every destination was checked. */
    fun referenceOnly(text: String, urls: Collection<UrlVerdict>): Boolean {
        if (text.length !in 40..4000 || urls.size !in 1..8 || urls.any {
            !PublicationMail.direct(it) || it.hosts.size != 1 ||
                UrlFeaturizer.sharedHost(it.host) || it.openHost != it.displayHost
        }) return false
        val words = web.replace(text, " ")
        return references.containsMatchIn(words) && !riskyTopic.containsMatchIn(words) &&
            !threat.containsMatchIn(words) && !consequential(words) && !messenger.containsMatchIn(words)
    }

    private fun rank(label: String) = when {
        footer.containsMatchIn(label) -> -1
        login.containsMatchIn(label) || sensitive.containsMatchIn(label) || transfer.containsMatchIn(label) -> 3
        click.containsMatchIn(label) -> 2
        else -> 0
    }

    /** Parse in memory only. Keep footer destinations for security checks, behind the primary requests. */
    fun anchors(html: String): List<Pair<String,String>> {
        val doc = Jsoup.parse(html.take(400_000))
        return doc.select("a[href],area[href]").asSequence().take(1000).mapNotNull { a ->
            val href = a.attr("href").trim().let { if (it.startsWith("//")) "https:$it" else it }
            if (!href.startsWith("https://",true) && !href.startsWith("http://",true)) return@mapNotNull null
            val label = a.text().ifBlank { a.selectFirst("img[alt]")?.attr("alt").orEmpty() }
                .ifBlank { a.attr("aria-label") }.ifBlank { a.attr("title") }
            href to display(label)
        }.sortedByDescending { rank(it.second) }.toList()
    }

    data class Reading(val purpose: String, val action: String, val method: String, val reason: String,
                       val pressure: String, val targets: List<Row>, val verify: String = "") {
        fun rows() = buildList {
            add(Row("Message type", purpose))
            add(Row(ACTION, action))
            if (method.isNotEmpty()) add(Row(METHOD, method))
            if (reason.isNotEmpty() || targets.isNotEmpty()) add(Row(REASON, reason.ifEmpty { "The reason for the click is unclear." }))
            if (pressure.isNotEmpty()) add(Row(PRESSURE, pressure))
            addAll(targets)
            if (verify.isNotEmpty()) add(Row("How to verify", verify))
        }
    }

    private fun destination(url: String, label: String): Row {
        val first = UrlRedirects.expand(url).addresses.firstOrNull()?.host.orEmpty()
        val forwards = UrlRedirects.forwards(url).take(3)
        val note = when {
            forwards.isNotEmpty() -> "Embedded destination may be " + forwards.joinToString() + ". No page was opened."
            first in UrlFeaturizer.SHORTENERS -> "Short link. Final destination unknown."
            else -> "First destination only. Redirects may change it."
        }
        // Do not put tracking parameters, reset tokens or private paths into the report.
        return Row("Requested link", (if (label.isBlank() || web.containsMatchIn(label) || '?' in label || '@' in label) "" else "“$label” → ") +
            first.ifBlank { "Destination unclear" }, note)
    }

    fun explain(r: EmailReport): Reading {
        val source = r.source
        val body = source?.let { it.requestPassage.ifBlank { it.written.ifBlank { it.text } } } ?: r.bodyPreview
        return read(r.subject + "\n" + body, source?.buttons.orEmpty(), cue = r.intent)
    }

    private fun currentText(limited: String) = limited.lineSequence().takeWhile { !quotedHistory.matches(it.trim()) }
        .filterNot { it.trimStart().startsWith(">") }.joinToString("\n")

    private fun active(current: String) = reported.replace(ignore.replace(Advice.without(current), " "), " ")
    internal fun activeText(text: String) = active(currentText(text))

    fun read(raw: String, anchors: List<Pair<String,String>> = emptyList(), sms: Boolean = false,
             cue: IntentCue = IntentCue.UNCLEAR): Reading {
        val current = currentText(raw.take(if (sms) 20_000 else 40_400))
        val active = active(current)
        val base = interpret(current,active, anchors, sms)
        if (base.purpose == "Account setup") return base.copy(verify = "Return to the signup screen you opened yourself. Keep the code private.")
        val observed = RequestGuide.explain(active, base)
        // Never substitute a guess for an observed request, channel, deadline or safety instruction.
        if (observed.action != NO_REQUEST || observed.pressure.isNotBlank() ||
            observed.verify.isNotBlank() || observed.reason.isNotBlank()) return observed
        return when (cue) {
            IntentCue.REQUEST -> observed.copy(action = "A reply or other action may be expected.")
            IntentCue.STATEMENT -> observed.copy(action = "This reads like an update. No clear request found.")
            IntentCue.UNCLEAR -> observed
        }
    }

    private fun interpret(raw: String, active: String, anchors: List<Pair<String,String>>, sms: Boolean): Reading {
        if (anchors.isEmpty() && app.vigil.security.ml.RoutineNotice.signupOnly(raw)) {
            return Reading("Account setup", "Enter the code only if you started registration.",
                "In the signup screen you opened yourself", "To confirm your email address.", "", emptyList())
        }
        val words = web.replace(active, " ") + anchors.asSequence()
            .map { it.second }.filter { rank(it) > 0 && !active.contains(it, true) }
            .take(5).joinToString(separator = "\n", prefix = "\n")
        val lines = words.split(Regex("""[.!?;\n]+""")).map { it.trim() }.filter { it.isNotBlank() }
        val secret = lines.firstOrNull { line ->
            val verb = give.find(line)
            verb != null && sensitive.find(line, verb.range.last + 1) != null &&
                !line.contains("promo code", true) && !line.contains("discount code", true)
        }
        val payment = lines.firstOrNull(transfer::containsMatchIn)
        val sales = sale.containsMatchIn(words)
        val timed = deadline.find(words)?.value
        val harm = threat.find(words)?.value
        val links = anchors.filter { rank(it.second) > 0 }.distinctBy { it.first }.take(3)
        val targets = if (links.isNotEmpty()) links.map { destination(it.first,it.second) } else
            web.findAll(active).filter { m ->
                val prefix = active.substring(maxOf(0,m.range.first-110),m.range.first).substringAfterLast('\n')
                click.containsMatchIn(prefix) && !footer.containsMatchIn(prefix)
            }.take(3).map { destination(it.value.trimEnd('.',',',')'),"") }.toList()
        val channel = secret ?: payment ?: words
        val via = messenger.find(channel)?.value
        val method = when {
            words.contains("share your screen",true) -> "Through screen sharing"
            via != null && give.containsMatchIn(channel) -> "Through $via"
            reply.containsMatchIn(channel) -> if (sms) "By replying to the text" else "By replying to the email"
            payment != null && payment.contains("gift card",true) -> "With gift cards"
            payment != null && bank.containsMatchIn(payment) -> "By bank transfer"
            qr.containsMatchIn(words) -> "By scanning a QR code"
            targets.isNotEmpty() -> if (sms) "Through a link in the text" else "Through a link in the email"
            call.containsMatchIn(words) -> "By phone"
            attachment.containsMatchIn(words) -> "Through an attachment"
            else -> ""
        }
        val instruction = when {
            secret != null -> when (val item = sensitive.find(secret, give.find(secret)!!.range.last + 1)!!.value.lowercase()) {
                "pin", "otp" -> "Provide your ${item.uppercase()}."
                else -> "Provide your $item."
            }
            words.contains("share your screen",true) -> "Share your screen."
            install.containsMatchIn(words) -> "Install software or grant access to a device."
            payment != null -> "Make a payment or move funds."
            login.containsMatchIn(words) -> "Sign in or confirm account information."
            call.containsMatchIn(words) -> "Call the number in the message."
            qr.containsMatchIn(words) -> "Scan a QR code."
            attachment.containsMatchIn(words) -> "Open the attached file."
            sales -> "Consider the advertised offer."
            targets.isNotEmpty() -> "Follow a link."
            reply.containsMatchIn(channel) -> "Reply to the sender."
            else -> ""
        }
        val action = if (instruction.isEmpty()) NO_REQUEST
            else "The sender asks you to " + instruction.replaceFirstChar { it.lowercaseChar() }
        val purpose = when {
            secret != null || login.containsMatchIn(words) -> "Account or identity request"
            payment != null -> "Payment request"
            sales -> "Advertisement or promotion"
            receipt.containsMatchIn(words) -> "Receipt or notification"
            else -> if (sms) "Other text message" else "Other email"
        }
        val reason = when {
            harm != null -> "The sender warns of " + when {
                harm.contains("suspend",true) || harm.contains("suspension",true) -> "suspension."
                harm.contains("arrest",true) -> "arrest."
                harm.contains("penalty",true) -> "a penalty."
                else -> "possible loss of access."
            }
            words.contains("avoid suspension",true) -> "The sender says this will prevent suspension."
            words.contains("confirm your identity",true) -> "The sender says this will confirm your identity."
            words.contains("unusual activity",true) || words.contains("suspicious activity",true) -> "The sender reports unusual activity."
            sales && secret == null && payment == null -> "The sender is promoting an offer."
            words.contains("restore access",true) -> "The sender says this will restore access."
            words.contains("track your",true) -> "The sender offers shipment tracking."
            words.contains("invoice",true) && targets.isNotEmpty() -> "The sender offers access to an invoice."
            words.contains("document",true) && targets.isNotEmpty() -> "The sender offers access to a document."
            words.contains("reset your password",true) -> "The sender offers a password reset."
            words.contains("claim your",true) && words.contains("prize",true) -> "The sender claims a prize is available."
            else -> ""
        }
        val pressure = when {
            harm != null -> "Threat of a consequence" + (timed?.let { " · " + display(it) } ?: "")
            timed != null && sales && secret == null && payment == null && !login.containsMatchIn(words) -> "Sales deadline · " + display(timed)
            timed != null -> "Time limit or urgency · " + display(timed)
            else -> ""
        }
        if (!sms && secret == null && payment == null && harm == null && timed == null &&
            !install.containsMatchIn(words) && !qr.containsMatchIn(words) && !attachment.containsMatchIn(words) &&
            RegistrationAdvice.matches(raw + " " + anchors.joinToString(" ") { it.second })) {
            return Reading("Registration notice", RegistrationAdvice.ACTION, method,
                "The sender offers a way to close an account you did not create.", "", targets)
        }
        return Reading(purpose,action,method,reason,pressure,targets)
    }
}
