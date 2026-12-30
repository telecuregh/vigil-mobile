package app.vigil.security.autofill

/** What a box on another app's screen is for. TEXT is a plain text box whose purpose is not stated. */
enum class FieldType {
    USERNAME, EMAIL, PASSWORD, NEW_PASSWORD, OTP, CARD_NUMBER, CARD_EXPIRY, CARD_EXP_MONTH, CARD_EXP_YEAR, CARD_CVV, CARD_NAME, TEXT, UNKNOWN;
    val isPassword get() = this == PASSWORD || this == NEW_PASSWORD
    val isCard get() = this == CARD_NUMBER || this == CARD_EXPIRY || this == CARD_EXP_MONTH || this == CARD_EXP_YEAR || this == CARD_CVV || this == CARD_NAME
}

/** Everything an app or page says about one box. [htmlType] is null for a box that is not part of a web page. */
data class FieldSignals(
    val hints: List<String> = emptyList(),
    val idEntry: String = "",
    val htmlType: String? = null,
    val htmlName: String = "",
    val htmlId: String = "",
    val inputType: Int = 0,
)

/** Works out what a box is for. The numbers are those of android.text.InputType, repeated so this file needs no Android classes. */
object FieldClassifier {
    private const val CLASS_MASK = 0x0f
    private const val VARIATION_MASK = 0xff0
    private const val CLASS_TEXT = 1
    private const val CLASS_NUMBER = 2

    /**
     * The variation is a value, not a set of bits: an ordinary web text box (0xA0) shares a bit with a password box (0x80),
     * so it has to be compared whole.
     */
    fun isPasswordInput(inputType: Int): Boolean = when (inputType and CLASS_MASK) {
        CLASS_TEXT -> (inputType and VARIATION_MASK).let { it == 0x80 || it == 0xe0 }   // password, web password
        CLASS_NUMBER -> (inputType and VARIATION_MASK) == 0x10                          // a PIN
        else -> false
    }

    /** Text the person can see while typing, but marked by the app as a password ("show password" is on). */
    private fun isVisiblePasswordInput(inputType: Int) = (inputType and CLASS_MASK) == CLASS_TEXT && (inputType and VARIATION_MASK) == 0x90

    private fun isEmailInput(inputType: Int) = (inputType and CLASS_MASK) == CLASS_TEXT && (inputType and VARIATION_MASK).let { it == 0x20 || it == 0xd0 }

    private val HINTS = mapOf(
        "username" to FieldType.USERNAME, "newusername" to FieldType.USERNAME,
        "password" to FieldType.PASSWORD, "currentpassword" to FieldType.PASSWORD, "newpassword" to FieldType.NEW_PASSWORD,
        "email" to FieldType.EMAIL, "emailaddress" to FieldType.EMAIL,
        "onetimecode" to FieldType.OTP, "smsotpcode" to FieldType.OTP, "emailotpcode" to FieldType.OTP, "2faappotpcode" to FieldType.OTP,
        "ccnumber" to FieldType.CARD_NUMBER, "creditcardnumber" to FieldType.CARD_NUMBER,
        "ccexp" to FieldType.CARD_EXPIRY, "creditcardexpirationdate" to FieldType.CARD_EXPIRY,
        "ccexpmonth" to FieldType.CARD_EXP_MONTH, "creditcardexpirationmonth" to FieldType.CARD_EXP_MONTH,
        "ccexpyear" to FieldType.CARD_EXP_YEAR, "creditcardexpirationyear" to FieldType.CARD_EXP_YEAR,
        "cccsc" to FieldType.CARD_CVV, "creditcardsecuritycode" to FieldType.CARD_CVV,
        "ccname" to FieldType.CARD_NAME, "creditcardholdername" to FieldType.CARD_NAME,
    )

    /** Both Android's hint names ("emailAddress") and the web's autocomplete words ("cc-number"). */
    fun fromHints(hints: List<String>): FieldType? = hints.firstNotNullOfOrNull { h -> HINTS[h.lowercase().filter { it.isLetterOrDigit() }] }

    fun classify(s: FieldSignals): FieldType {
        val html = s.htmlType?.lowercase()?.trim()
        // Search boxes, buttons, tick boxes and hidden values are never a place for a login.
        if (html != null && html !in TYPEABLE) return FieldType.UNKNOWN
        fromHints(s.hints)?.let { return it }
        if (html == null && s.inputType == 0) return FieldType.UNKNOWN   // a label or button of an app, not a text box

        val name = listOf(s.idEntry, s.htmlName, s.htmlId).joinToString(" ") { p -> p.lowercase().filter { it.isLetterOrDigit() } }
        fun has(vararg words: String) = words.any { it in name }
        val secret = if (!html.isNullOrEmpty() && html != "password") false else html == "password" || isPasswordInput(s.inputType)

        if (has("cvv", "cvc", "securitycode", "cardcode", "cccsc")) return FieldType.CARD_CVV
        if (has("otp", "onetime", "verificationcode", "verifycode", "2fa", "mfa", "authcode")) return FieldType.OTP
        if (secret) return if (has("newpass", "confirmpass", "createpass", "repeatpass", "passwordconfirm", "newpwd", "confirmpwd")) FieldType.NEW_PASSWORD else FieldType.PASSWORD
        if (has("cardnumber", "cardnum", "ccnum", "creditcardno", "cardno")) return FieldType.CARD_NUMBER
        if (has("cardholder", "nameoncard", "ccname", "cardname")) return FieldType.CARD_NAME
        if (has("expmonth", "expirymonth", "expirationmonth")) return FieldType.CARD_EXP_MONTH
        if (has("expyear", "expiryyear", "expirationyear")) return FieldType.CARD_EXP_YEAR
        if (has("cardexp", "ccexp", "expirydate", "expirationdate", "expdate")) return FieldType.CARD_EXPIRY
        if (html == null && isVisiblePasswordInput(s.inputType) && has("password", "passwd", "pwd")) return FieldType.PASSWORD
        if (html == "email" || isEmailInput(s.inputType) || has("email")) return FieldType.EMAIL
        if (has("username", "userid", "loginid", "loginname", "accountname", "memberid") || name.split(' ').any { it == "user" || it == "login" }) return FieldType.USERNAME
        return if (html != null || (s.inputType and CLASS_MASK) == CLASS_TEXT) FieldType.TEXT else FieldType.UNKNOWN
    }

    private val TYPEABLE = setOf("", "text", "email", "password", "tel", "number", "select-one", "month")

    /**
     * The box that takes the user name: one that says so, then an email box, then the last plain text box right before the
     * password (many apps name nothing). Null when the screen has none. [types] is in screen order.
     */
    fun usernameIndex(types: List<FieldType>): Int? {
        types.indexOf(FieldType.USERNAME).takeIf { it >= 0 }?.let { return it }
        types.indexOf(FieldType.EMAIL).takeIf { it >= 0 }?.let { return it }
        val pw = types.indexOfFirst { it.isPassword }
        if (pw <= 0) return null
        return types.subList(0, pw).indexOfLast { it == FieldType.TEXT }.takeIf { it >= 0 }
    }

    /**
     * Which of the typed passwords is the one to save. On a "change password" screen that is the new one: the box marked
     * new, else the value typed twice, else the last one.
     */
    fun passwordToSave(typed: List<Pair<FieldType, String>>): String? {
        val values = typed.filter { it.first.isPassword && it.second.isNotEmpty() && !isMasked(it.second) }
        values.firstOrNull { it.first == FieldType.NEW_PASSWORD }?.let { return it.second }
        return values.groupBy { it.second }.entries.firstOrNull { it.value.size > 1 }?.key ?: values.lastOrNull()?.second
    }

    /** Some apps report dots or stars instead of the text; saving those would replace a real password with nothing. */
    fun isMasked(value: String): Boolean = value.isNotEmpty() && value.all { it == '•' || it == '*' || it == '●' || it == '\u2217' }
}

/** A saved card's expiry, which people write in many ways, turned into what a form asks for. */
object CardExpiry {
    fun parse(text: String): Pair<Int, Int>? {
        val parts = text.trim().split(Regex("[^0-9]+")).filter { it.isNotEmpty() }
        val (m, y) = when {
            parts.size == 2 && parts[0].length == 4 -> parts[1] to parts[0]
            parts.size == 2 -> parts[0] to parts[1]
            parts.size == 1 && (parts[0].length == 4 || parts[0].length == 6) -> parts[0].take(2) to parts[0].drop(2)
            else -> return null
        }
        val month = m.toIntOrNull()?.takeIf { it in 1..12 } ?: return null
        val year = when (y.length) { 2 -> 2000 + y.toInt(); 4 -> y.toInt(); else -> return null }
        return month to year
    }

    fun forField(type: FieldType, stored: String): String? {
        val (m, y) = parse(stored) ?: return stored.trim().takeIf { type == FieldType.CARD_EXPIRY && it.isNotEmpty() }
        return when (type) {
            FieldType.CARD_EXPIRY -> "%02d/%02d".format(java.util.Locale.US, m, y % 100)
            FieldType.CARD_EXP_MONTH -> "%02d".format(java.util.Locale.US, m)
            FieldType.CARD_EXP_YEAR -> y.toString()
            else -> null
        }
    }

    /** The entry of a drop-down list that stands for [value] ("04", "4", "04 - April"; "2029", "29"), or -1. */
    fun optionIndex(type: FieldType, value: String, options: List<String>): Int {
        val want = value.toIntOrNull() ?: return -1
        return options.indexOfFirst { o ->
            val n = Regex("[0-9]+").find(o)?.value?.toIntOrNull()
            n == want || (type == FieldType.CARD_EXP_YEAR && n != null && n < 100 && n == want % 100)
        }
    }
}
