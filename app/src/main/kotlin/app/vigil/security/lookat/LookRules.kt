package app.vigil.security.lookat

/*
 * "Look at this": what Vigil says about a picture, decided from what the on-phone readers and the existing rules found.
 * Pure Kotlin, so every word the screen can show about safety is tested on its own.
 */

/** There is deliberately no "safe" level: finding nothing is not proof of anything. */
enum class LookLevel { NOTHING_READ, NOTHING_FOUND, CAUTION, DANGER }

enum class CodeKind { WEB, PHONE, TEXT_MESSAGE, EMAIL, WIFI, CRYPTO, PAY_APP, SECRET, PASSKEY, CONTACT, APP, PLAIN }

/**
 * A QR code or barcode, sorted by what scanning it with a phone camera would do.
 * [shown] is what may be put on screen (never a password or a sign-in secret); [target] is what the rules should check.
 */
data class LookCode(val kind: CodeKind, val shown: String, val target: String)

object LookCodes {
    private val PAY_HOSTS = listOf("venmo.com", "cash.app", "paypal.me", "paypal.com/paypalme", "enroll.zellepay.com")
    private val CRYPTO = listOf("bitcoin:", "ethereum:", "litecoin:", "bitcoincash:", "lightning:", "dogecoin:", "solana:", "tron:", "monero:")

    fun read(raw: String): LookCode {
        val s = raw.trim()
        val low = s.lowercase()
        fun after(prefix: String) = s.substring(prefix.length)
        return when {
            low.startsWith("otpauth") -> LookCode(CodeKind.SECRET, "", "")
            low.startsWith("fido:") -> LookCode(CodeKind.PASSKEY, "", "")
            low.startsWith("wifi:") -> wifiName(s).let { LookCode(CodeKind.WIFI, it, if (Regex("(?i)[:;]T:(nopass|WEP)?;").containsMatchIn(s) || !Regex("(?i)[:;]T:").containsMatchIn(s)) "open" else "") }
            CRYPTO.any { low.startsWith(it) } -> LookCode(CodeKind.CRYPTO, s.take(120), s)
            low.startsWith("upi:") || low.startsWith("000201") -> LookCode(CodeKind.PAY_APP, if (low.startsWith("000201")) "" else s.take(120), "")
            PAY_HOSTS.any { onHost(low, it) } -> LookCode(CodeKind.PAY_APP, s.take(200), s)
            low.startsWith("http://") || low.startsWith("https://") || low.startsWith("www.") -> LookCode(CodeKind.WEB, s.take(300), s)
            low.startsWith("tel:") -> LookCode(CodeKind.PHONE, after("tel:").take(40), after("tel:"))
            low.startsWith("smsto:") || low.startsWith("sms:") -> {
                val rest = s.substringAfter(':')
                LookCode(CodeKind.TEXT_MESSAGE, rest.take(200), rest.substringAfter(':', rest.substringAfter("body=", "")))
            }
            low.startsWith("mailto:") || low.startsWith("matmsg:") -> LookCode(CodeKind.EMAIL, s.substringAfter(':').take(200), s)
            low.startsWith("begin:vcard") || low.startsWith("mecard:") -> LookCode(CodeKind.CONTACT, s.take(200), s)
            low.startsWith("intent:") || low.startsWith("market:") || low.startsWith("android-app:") -> LookCode(CodeKind.APP, s.take(200), s)
            // Any other "something://" opens some app on the phone.
            Regex("^[a-z][a-z0-9+.-]*://").containsMatchIn(low) -> LookCode(CodeKind.APP, s.take(200), s)
            else -> LookCode(CodeKind.PLAIN, s.take(300), s)
        }
    }

    private fun onHost(low: String, host: String): Boolean {
        val rest = low.substringAfter("://").removePrefix("www.")
        return rest == host || rest.startsWith("$host/") || rest.startsWith("$host?")
    }

    private fun wifiName(s: String): String = Regex("(?i)(?:^wifi:|;)S:((?:\\\\.|[^;\\\\])*)").find(s)?.groupValues?.get(1)?.replace(Regex("\\\\(.)"), "$1")?.take(64).orEmpty()
}

/** One thing that was found: what it is, why it matters, and the piece of the picture it is about. */
data class LookFinding(val level: LookLevel, val title: String, val why: String, val quote: String = "")

/** What the existing rules answered, in plain values. [level] CAUTION or DANGER raises the verdict; NOTHING_FOUND is only a note. */
data class RuleHit(val level: LookLevel, val title: String, val why: String, val quote: String = "", val todo: String = "")

/** Where a line of [LookReport.text] stands in the picture: letters [start] to [end], and its frame as parts of the width and height. */
data class LookLine(val start: Int, val end: Int, val left: Float, val top: Float, val right: Float, val bottom: Float)

data class LookReport(
    val level: LookLevel,
    val headline: String,
    val findings: List<LookFinding>,
    val todo: List<String>,
    val codes: List<LookCode>,
    /** The words read from the picture. Held in memory for this screen only. */
    val text: String,
    /** Checks that did not run. Shown, so that silence is never taken for a pass. */
    val notChecked: List<String>,
    val proof: app.vigil.security.proof.CaseFile? = null,
    /** The lines the warning is about. */
    val marked: List<LookLine> = emptyList(),
)

object LookRules {
    const val HEAD_DANGER = "Stop. This shows signs of a scam."
    const val HEAD_CAUTION = "Be careful. Check this before you do what it asks."
    const val HEAD_NOTHING = "No warning signs found. That does not mean it is safe."
    const val HEAD_UNREAD = "ShieldLark could not read any words or codes here, so nothing was checked."
    const val HEAD_UNCHECKED = "Not everything could be checked. Do not treat this as safe."

    const val TODO_DANGER = "Do not pay, call, reply or open anything from it."
    const val TODO_VERIFY = "If it names a company or agency, contact them with a number or website you already have, not one printed here."
    const val TODO_REPORT = "You can report a scam at reportfraud.ftc.gov."
    const val TODO_PARKING = "A scam sticker can be placed over the real parking code. Pay at the machine or in the city's official parking app instead."
    const val TODO_BILL = "Check a bill against your own account or an old bill before you pay, especially if the account number or address changed."
    const val TODO_RECEIPT = "A picture is never proof of payment. Look for the money in your own account."
    const val TODO_QR = "ShieldLark did not open the code. Open a code only if you know who put it there."
    const val TODO_RETAKE = "Try again closer, flat, in good light, with the words filling the picture."

    private val PARKING = Regex("(?i)\\b(?:parking|park here|meter|pay to park|zone\\s*#?\\s*\\d+|estacionamiento|parqu[ií]metro)\\b")
    private val BILL = Regex("(?i)\\b(?:amount due|balance due|past due|invoice|statement date|due date|total due|payment due|factura|monto a pagar|fecha de vencimiento)\\b")

    fun report(text: String, codes: List<LookCode>, hits: List<RuleHit>, receipt: Boolean, notChecked: List<String>): LookReport {
        val words = text.trim()
        val all = hits + codes.mapNotNull { codeHit(it) } + listOfNotNull(compareDestination(words,codes))
        val worst = all.maxOfOrNull { it.level.ordinal }?.let { LookLevel.entries[it] } ?: LookLevel.NOTHING_FOUND
        val level = when {
            worst >= LookLevel.CAUTION -> worst
            words.isEmpty() && codes.isEmpty() -> LookLevel.NOTHING_READ
            else -> LookLevel.NOTHING_FOUND
        }
        val headline = when (level) {
            LookLevel.DANGER -> HEAD_DANGER
            LookLevel.CAUTION -> HEAD_CAUTION
            LookLevel.NOTHING_READ -> HEAD_UNREAD
            LookLevel.NOTHING_FOUND -> if (notChecked.isEmpty()) HEAD_NOTHING else HEAD_UNCHECKED
        }
        val todo = LinkedHashSet<String>()
        if (level == LookLevel.DANGER) todo += TODO_DANGER
        if (level == LookLevel.NOTHING_READ) todo += TODO_RETAKE
        all.sortedByDescending { it.level.ordinal }.forEach { if (it.todo.isNotBlank()) todo += it.todo }
        if (level != LookLevel.NOTHING_READ) todo += TODO_VERIFY
        if (codes.any { it.kind == CodeKind.WEB || it.kind == CodeKind.PAY_APP } && PARKING.containsMatchIn(words)) todo += TODO_PARKING
        if (BILL.containsMatchIn(words)) todo += TODO_BILL
        if (receipt) todo += TODO_RECEIPT
        if (codes.isNotEmpty()) todo += TODO_QR
        if (level == LookLevel.DANGER) todo += TODO_REPORT
        val findings = all.sortedByDescending { it.level.ordinal }.map { LookFinding(it.level, it.title, it.why, it.quote) }.distinct()
        return LookReport(level, headline, findings, todo.toList(), codes, words, notChecked)
    }

    /** What the kind of code means by itself. Web links are judged by the link rules, so they are not repeated here. */
    private val printed = Regex("""(?i)\b(?:scan (?:this |the )?(?:qr )?code (?:to (?:visit|open|pay at)|for)|pay (?:online )?at|official (?:site|website)|sign in at|visit)\s*:?\s*(?:https?://)?((?:[a-z0-9-]+\.)+[a-z]{2,24})\b""")

    internal fun compareDestination(words: String, codes: List<LookCode>): RuleHit? {
        val web = codes.singleOrNull { it.kind == CodeKind.WEB || it.kind == CodeKind.PAY_APP } ?: return null
        val printedSite = printed.findAll(words.take(12000)).map { it.groupValues[1].lowercase() }.distinct().singleOrNull() ?: return null
        val target = runCatching { java.net.URI(web.target).host?.lowercase() }.getOrNull() ?: return null
        if (app.vigil.security.ml.UrlFeaturizer.registeredDomain(target) ==
            app.vigil.security.ml.UrlFeaturizer.registeredDomain(printedSite)) return null
        return RuleHit(LookLevel.CAUTION, "The printed site and code differ",
            "I read $printedSite in the picture, but the code points to $target. This could be a payment provider or a reading error.",
            todo = "Confirm the site independently before opening the code.")
    }

    private fun codeHit(c: LookCode): RuleHit? = when (c.kind) {
        CodeKind.CRYPTO -> RuleHit(LookLevel.CAUTION, "This code asks for cryptocurrency", "A crypto payment cannot be reversed. Government offices, utilities and parking meters are not paid this way.", c.shown)
        CodeKind.PAY_APP -> RuleHit(LookLevel.NOTHING_FOUND, "This code sends money", "Check the name your payment app shows before you send. Money sent this way is hard to get back.", c.shown)
        CodeKind.SECRET -> RuleHit(LookLevel.NOTHING_FOUND, "This is a sign-in setup code", "Anyone who photographs it can make your sign-in codes. Scan it only in your password vault and do not share the picture.")
        CodeKind.PASSKEY -> RuleHit(LookLevel.CAUTION, "This code signs another device in with your passkey", "If someone sent it to you, scanning it could let them into your account. Only scan one from a screen in front of you that you started yourself.")
        CodeKind.APP -> RuleHit(LookLevel.CAUTION, "This code opens or installs an app", "Get apps by searching your app store yourself, not from a code on a letter or sticker.", c.shown)
        CodeKind.TEXT_MESSAGE -> RuleHit(LookLevel.NOTHING_FOUND, "This code writes a text message for you", "Look at the number and the words before you send it. Some numbers charge money.", c.shown)
        CodeKind.PHONE -> RuleHit(LookLevel.NOTHING_FOUND, "This code calls a number", "Do not trust a number only because it is printed. Compare it with one you already have.", c.shown)
        CodeKind.WIFI -> if (c.target == "open") RuleHit(LookLevel.NOTHING_FOUND, "This Wi-Fi network has weak or no protection", "Other people nearby may be able to see what you do on it.", c.shown) else null
        else -> null
    }
}
