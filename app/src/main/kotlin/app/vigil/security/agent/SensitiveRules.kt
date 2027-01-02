package app.vigil.security.agent

/** One thing on the screen as the driver read it. [parent] is its index in the same list, -1 for none. Plain data, so the rules are testable. */
data class UiNode(
    val id: Int,
    val parent: Int = -1,
    val label: String = "",
    val viewId: String = "",
    val hint: String = "",
    val role: String = "text",
    val clickable: Boolean = false,
    val editable: Boolean = false,
    val scrollable: Boolean = false,
    val checked: Boolean? = null,
    val password: Boolean = false,
)

data class UiScreen(val pkg: String, val app: String, val nodes: List<UiNode>, val title: String = "", val otherPackages: List<String> = emptyList())

/**
 * Which screens the assistant may not read or act on: money, password and authenticator apps, anything asking for a
 * password, code or card, and the Android pages that guard the phone. Unsure counts as sensitive.
 */
object SensitiveRules {
    enum class Why { MONEY_OR_SECRET_APP, SECRET_FIELD, SECURITY_PAGE }

    /** Package names of common US money, password and sign-in apps. Hand-written; the words below catch others. */
    val KNOWN = setOf(
        "com.chase.sig.android", "com.wf.wellsfargomobile", "com.infonow.bofa", "com.citi.citimobile", "com.konylabs.capitalone",
        "com.americanexpress.android.acctsvcs.us", "com.discoverfinancial.mobile", "com.pnc.ecommerce.mobile", "com.usbank.mobilebanking",
        "com.truist.mobile", "com.ally.MobileBanking", "com.usaa.mobile.android.usaa", "com.navyfederal.android", "com.onedebit.chime", "com.sofi.mobile",
        "com.paypal.android.p2pmobile", "com.venmo", "com.squareup.cash", "com.zellepay.zelle", "com.schwab.mobile", "com.fidelity.android",
        "com.robinhood.android", "com.coinbase.android", "com.binance.dev", "com.binance.us", "com.vanguard", "io.metamask",
        "com.google.android.apps.walletnfcrel", "com.google.android.apps.nbu.paisa.user", "com.samsung.android.spay", "com.samsung.android.samsungpass",
        "com.samsung.android.samsungpassautofill", "com.google.android.apps.authenticator2", "com.authy.authy", "com.azure.authenticator",
        "com.duosecurity.duomobile", "com.okta.android.auth", "com.lastpass.lpandroid", "com.x8bit.bitwarden", "com.onepassword.android",
        "com.agilebits.onepassword", "com.dashlane", "com.callpod.android_apps.keeper", "proton.android.pass", "keepass2android.keepass2android",
    )
    private val PKG_PARTS = listOf("bank", "wallet", "authenticator", "password", "keepass", "creditunion")
    private val APP_WORDS = Regex("\\b(bank|banking|banco|bancorp|credit union|wallet|billetera|authenticator|passwords?|password manager|contraseñas|pay|crypto|brokerage|keychain|momo|western union|remitly|klarna|affirm|webull|acorns)\\b|bank\\b")

    private val SECRET = Regex("\\b(passwords?|passcode|passphrase|pin|otp|one[- ]time|2fa|verification code|security code|auth(entication)? code|cvv|cvc|card number|credit card|debit card|expiry|expiration date|routing number|account number|social security|ssn|seed phrase|recovery phrase|private key|contraseña|clave|código de (verificación|seguridad)|número de (tarjeta|cuenta))\\b")
    private val SECRET_HEADING = Regex("\\b(enter|confirm|type|ingresa|introduce)\\b.{0,30}\\b(password|passcode|pin|code|cvv|contraseña|código)\\b")

    private val SETTINGS_LIKE = setOf("com.android.settings", "com.samsung.accessibility", "com.google.android.accessibility.suite", "com.samsung.android.lool",
        "com.google.android.permissioncontroller", "com.android.permissioncontroller", "com.google.android.packageinstaller", "com.android.packageinstaller",
        "com.samsung.android.packageinstaller", "com.samsung.android.permissioncontroller", "com.android.vending", "com.google.android.gms",
        "com.samsung.android.settings", "com.samsung.android.biometrics.app.setting", "com.samsung.android.app.settings.bixby")
    private val SECURITY_HEADING = Regex("\\b(accessibility|device admin|device administrators?|admin apps?|notification access|notification read|screen lock|lock screen|security|biometrics|fingerprints?|face unlock|passwords?|passkeys?|play protect|install unknown apps|unknown sources|special (app )?access|developer options|factory (data )?reset|erase all|auto blocker|accesibilidad|administrador(es)? de (dispositivos?|la)|acceso a notificaciones|bloqueo de pantalla|seguridad|opciones de desarrollador|restablecer)\\b")
    private val GRANT_ANYWHERE = Regex("full control of your (device|phone)|activate (this )?device admin|control total de tu (dispositivo|teléfono)")
    private val MONEY_HOST = Regex("(^|\\.)([a-z0-9-]*bank[a-z0-9-]*|chase|wellsfargo|capitalone|citi|citibank|paypal|venmo|schwab|fidelity|vanguard|coinbase|binance|robinhood|americanexpress|discover|usaa|navyfederal|zellepay|sofi|chime)\\.[a-z.]{2,}$|(^|\\.)(wallet|pay|accounts|login|signin|passwords)\\.")
    private val BROWSERS = setOf("com.android.chrome", "com.chrome.beta", "com.sec.android.app.sbrowser", "com.brave.browser", "com.microsoft.emmx", "org.mozilla.firefox")
    private val SAVED_PASSWORDS = Regex("^(google )?(password manager|passwords|saved passwords|passwords (and|&) (passkeys|autofill)|contraseñas|gestor de contraseñas)$")
    private val URL_BARS = listOf("url_bar", "location_bar_edit_text", "url_field", "omnibartextinput", "mozac_browser_toolbar_url_view", "url_bar_title")

    fun isMoneyOrSecretApp(pkg: String, app: String, userSensitive: Set<String>): Boolean {
        if (pkg in KNOWN || pkg in userSensitive) return true
        val parts = pkg.lowercase().split('.')
        if (parts.any { p -> p == "pay" || PKG_PARTS.any { it in p } }) return true
        return APP_WORDS.containsMatchIn(app.lowercase())
    }

    /** Text that is a heading of the page, not a row or button of it. */
    fun headings(s: UiScreen): List<String> =
        (listOf(s.title) + s.nodes.filter { !it.editable && !insideClickable(s.nodes, it) && it.label.isNotBlank() }.take(6).map { it.label })
            .filter { it.isNotBlank() && it.length <= 80 }.map { it.lowercase() }

    private fun insideClickable(all: List<UiNode>, n: UiNode): Boolean {
        var cur: UiNode? = n; var depth = 0
        while (cur != null && depth++ < 40) { if (cur.clickable) return true; cur = all.getOrNull(cur.parent) }
        return false
    }

    fun host(url: String): String = url.trim().lowercase().substringAfter("://").substringBefore('/').substringBefore('?').substringAfterLast('@').substringBefore(':')

    fun why(s: UiScreen, ownPkg: String, userSensitive: Set<String> = emptySet()): Why? {
        if (s.pkg != ownPkg && (isMoneyOrSecretApp(s.pkg, s.app, userSensitive) || s.otherPackages.any { it != ownPkg && (it in KNOWN || it in userSensitive) })) return Why.MONEY_OR_SECRET_APP
        for (n in s.nodes) {
            if (n.password) return Why.SECRET_FIELD
            // A long text in a box is something being written, not the box's name.
            if (n.editable && SECRET.containsMatchIn("${n.label.takeIf { it.length <= 40 }.orEmpty()} ${n.hint} ${n.viewId.substringAfter('/').replace('_', ' ')}".lowercase())) return Why.SECRET_FIELD
            if (URL_BARS.any { n.viewId.lowercase().endsWith("/$it") } && MONEY_HOST.containsMatchIn(host(n.label))) return Why.MONEY_OR_SECRET_APP
        }
        val heads = headings(s)
        // A page that asks for a code with its own keypad has no text field, only the words.
        if (heads.any { SECRET_HEADING.containsMatchIn(it) }) return Why.SECRET_FIELD
        // A browser's own saved-passwords page.
        if (s.pkg in BROWSERS && heads.any { SAVED_PASSWORDS.containsMatchIn(it) }) return Why.SECRET_FIELD
        if (s.nodes.any { GRANT_ANYWHERE.containsMatchIn(it.label.lowercase()) }) return Why.SECURITY_PAGE
        if (s.pkg in SETTINGS_LIKE) {
            if (heads.any { SECURITY_HEADING.containsMatchIn(it) }) return Why.SECURITY_PAGE
            // Vigil's own app-info, permission or uninstall page: stopping it there would turn its protections off.
            if (s.nodes.any { it.label.trim().let { label -> label.equals("ShieldLark", true) || label.equals("Vigil", true) } }) return Why.SECURITY_PAGE
        }
        return null
    }

    fun message(why: Why) = when (why) {
        Why.MONEY_OR_SECRET_APP -> "This is a banking, payment or password screen. ShieldLark does not read it or act there."
        Why.SECRET_FIELD -> "This screen asks for a password, code or card number. ShieldLark does not read it or act there."
        Why.SECURITY_PAGE -> "This page guards your phone's security. Only you can change it."
    }

    private val CODE_WORD = Regex("\\b(code|otp|pin|código|clave)\\b", RegexOption.IGNORE_CASE)
    private val CODE_DIGITS = Regex("(?<![\\d])(\\d[\\d -]{2,8}\\d)(?![\\d])")
    private val CARD = Regex("(?<!\\d)(?:\\d[ -]?){13,19}(?!\\d)")

    /** One-time codes and card numbers shown in messages or mail are blanked before anything else sees the text. */
    fun redact(text: String): String {
        val noCards = CARD.replace(text) { "•••• " }
        return if (CODE_WORD.containsMatchIn(noCards)) CODE_DIGITS.replace(noCards, "••••") else noCards
    }
}
