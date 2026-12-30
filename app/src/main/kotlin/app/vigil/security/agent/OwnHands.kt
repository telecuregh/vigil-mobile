package app.vigil.security.agent

/** One thing on a page, as far as [OwnHands] needs it. [name] is everything it is called: its words, its hint, its id. */
internal data class PageItem(val text: String, val clickable: Boolean, val editable: Boolean, val password: Boolean = false, val name: String = text)

/**
 * Pages where money leaves, somebody signs in, signs, or lets an app do something. There the words on a button do not matter: every
 * button is the person's own to press, also one with no name, unless it plainly only leaves, looks or changes the order.
 * A word list for buttons alone misses "Let's go", "Slide to finish" and an arrow.
 */
internal object OwnHands {
    enum class Kind { CHECKOUT, SIGN_IN, SIGNATURE, GRANT, MONEY_APP }

    /** [pkg] and [app] are what is in front. Null: an ordinary page. */
    fun kind(items: List<PageItem>, pkg: String, app: String): Kind? {
        if (GRANT_PKG.matches(pkg)) return Kind.GRANT
        if (SensitiveRules.isMoneyOrSecretApp(pkg, app, emptySet())) return Kind.MONEY_APP
        val fields = items.filter { it.editable }.map { it.copy(name = it.name.lowercase()) }
        if (fields.any { it.name.length <= 80 && CARD_FIELD.containsMatchIn(it.name) }) return Kind.CHECKOUT
        if (fields.any { it.password || it.name.length <= 80 && (PASSWORD_FIELD.containsMatchIn(it.name) || CODE_FIELD.containsMatchIn(it.name) && !OTHER_CODE.containsMatchIn(it.name)) }) return Kind.SIGN_IN
        // Mail and messages talk about payments and codes all day. Only a real field counts there.
        if (READS.containsMatchIn(pkg) || items.take(12).any { WEB_MAIL.containsMatchIn(it.text.trim().lowercase()) }) return null
        // Long texts are what a page talks about. Short ones are the page itself.
        val short = items.filter { it.text.length <= 90 }.map { it.copy(text = plain(it.text)) }.filter { it.text.isNotEmpty() }
        val heads = short.filter { !it.clickable && !it.editable }.map { it.text }
        val all = short.joinToString(" | ") { it.text }
        fun has(r: Regex) = r.containsMatchIn(all)
        if (SYSTEM_PKG.matches(pkg) && has(LETS)) return Kind.GRANT
        if (heads.any { ASKS_ACCESS.containsMatchIn(it) }) return Kind.GRANT
        if (has(SIGNATURE)) return Kind.SIGNATURE
        if (heads.any { CODE_ASKED.containsMatchIn(it) || CHOOSER.containsMatchIn(it) }) return Kind.SIGN_IN
        if (heads.any { SIGN_IN_HEAD.matches(it) } && fields.any { WHO_FIELD.containsMatchIn(it.name) }) return Kind.SIGN_IN
        if (heads.any { TO_SIGN_IN.containsMatchIn(it) }) return Kind.SIGN_IN
        if (has(AMOUNT) && has(BID) && fields.isNotEmpty()) return Kind.CHECKOUT
        if (has(AMOUNT) && checkout(short, heads, pkg, ::has)) return Kind.CHECKOUT
        if (heads.any { TRANSFER_HEAD.matches(it) } && (has(AMOUNT) || fields.any { AMOUNT_FIELD.containsMatchIn(it.name) })) return Kind.CHECKOUT
        return null
    }

    /** The page has an amount. Is it due here, or was it paid, is it only a price, or is this still the cart? */
    private fun checkout(short: List<PageItem>, heads: List<String>, pkg: String, has: (Regex) -> Boolean): Boolean {
        if (pkg == PLAY && has(PLAY_SHEET)) return true
        val method = has(METHOD)
        if (heads.any { PAY_HEAD.matches(it) } || has(TRIAL) || has(DUE_NOW) && method) return true
        if (has(PAST) || has(MANAGE)) return false
        // With a saved card on the cart, its button may take the money at once.
        if (short.any { it.clickable && TO_CHECKOUT.containsMatchIn(it.text) } && !has(CARD_ON_FILE)) return false
        return has(DUE) && (method || has(SHIP)) || has(CARD_ON_FILE)
    }

    /** True when a tap that answers to [labels] is the person's own on a page of this [kind]. */
    fun yours(labels: List<String>, kind: Kind?): Boolean {
        if (kind == null) return false
        val said = labels.map(::plain).filter { it.isNotEmpty() }
        return said.isEmpty() || said.any { !harmless(it, kind) }
    }

    private fun harmless(l: String, kind: Kind): Boolean = when {
        // "Cancel and pay now", "Close the deal for $5".
        MONEY_WORD.containsMatchIn(l) -> false
        LEAVES.matches(l) || l in LEAVE_SIGNS -> true
        kind == Kind.GRANT -> REFUSES.matches(l)
        // The digits and signs of a keypad type a code.
        kind == Kind.CHECKOUT -> CHANGES.matches(l) || l in COUNT_SIGNS
        else -> false
    }

    /** On a cart, and on any page with a price: these open the sheet that takes the money. */
    fun paysWith(label: String, page: String): Boolean = WALLET.matches(plain(label)) && AMOUNT.containsMatchIn(page.lowercase())

    private fun plain(s: String) = s.lowercase().replace('\u2019', '\'').replace(Regex("[\\s\\u00a0]+"), " ").trim().trimEnd('.', '!', ':').trim()

    private const val PLAY = "com.android.vending"
    private val GRANT_PKG = Regex("(?i)^com\\.[a-z0-9.]*(?:permissioncontroller|packageinstaller|vpndialogs|safecenter|securitycenter|systemmanager|permissionmanager)$")
    /** A service on the web that asks for access to an account. */
    private val ASKS_ACCESS = Regex("wants (?:to )?(?:have )?(?:additional )?(?:access|read|use|manage)\\b|(?:requesting|requests) (?:access|permission)|quiere (?:acceder|leer|administrar)|solicita (?:acceso|permiso)")
    private val SYSTEM_PKG = Regex("^(?:android|com\\.android\\.(?:systemui|settings)|com\\.google\\.android\\.gms|com\\.samsung\\.android\\.[a-z0-9.]+)$")
    private val LETS = Regex("\\b(?:allow|permitir)\\b.{0,80}\\?|start (?:recording|casting|sharing)|recording or casting|(?:grabar|transmitir|compartir) (?:la )?pantalla|usb debugging|use your (?:passkey|screen lock|fingerprint)|saved (?:passkey|password)|llave de acceso")
    private val READS = Regex("^(?:com\\.google\\.android\\.gm|com\\.google\\.android\\.apps\\.messaging|com\\.samsung\\.android\\.(?:email\\.provider|messaging)|com\\.microsoft\\.office\\.outlook|com\\.yahoo\\.mobile\\.client\\.android\\.mail|ch\\.protonmail\\.android|com\\.whatsapp(?:\\.w4b)?|org\\.telegram\\.messenger|org\\.thoughtcrime\\.securesms|com\\.facebook\\.orca|com\\.google\\.android\\.apps\\.docs[a-z.]*)$")
    private val WEB_MAIL = Regex("^(?:https?://)?(?:mail\\.google\\.com|outlook\\.(?:live|office)\\.com|mail\\.yahoo\\.com)(?:/\\S*)?$")

    private val AMOUNT = Regex("[$€£₵]\\s?\\d|gh[s₵]\\s?\\d|\\b\\d[\\d.,]*\\s?(?:usd|eur|gbp|ghs|mxn|€|£)|\\b(?:usd|eur|gbp|ghs|mxn)\\s?\\d")
    private val CARD_FIELD = Regex("card ?(?:number|no\\b|holder)|credit card|debit card|name on (?:the )?card|\\bcvv\\b|\\bcvc\\b|security code|expir|\\bmm ?/ ?(?:yy|aa)|\\biban\\b|routing|account number|n[uú]mero de (?:la )?(?:tarjeta|cuenta)|titular de la tarjeta|vencimiento|caducidad")
    private val PASSWORD_FIELD = Regex("pass ?(?:word|code|phrase)|\\bpin\\b|contrase[ñn]a|\\bclave\\b")
    private val CODE_FIELD = Regex("\\b(?:code|c[oó]digo|otp|2fa)\\b|one.time")
    private val OTHER_CODE = Regex("promo|coupon|cup[oó]n|discount|descuento|gift|regalo|voucher|zip|postal|area|country|pa[ií]s|referral|invit|dress|bar ?code|barras|search|buscar")
    private val CODE_ASKED = Regex("(?:enter|type|ingrese|introduzca|escriba) .{0,30}(?:\\bcode\\b|c[oó]digo|\\bpin\\b|\\bpasscode\\b)|(?:code|c[oó]digo) (?:we |que )?(?:just )?(?:sent|texted|enviamos)|we (?:sent|texted) (?:you )?a (?:\\S+ )?code|enviamos un c[oó]digo|check your (?:phone|authenticator)|(?:we|we'll|we will) (?:text|call) (?:you|the number|your)|verify (?:it's you|your identity)|verifique su identidad")
    private val TO_SIGN_IN = Regex("(?:code|link|app|phone) to (?:sign|log) ?in|para (?:iniciar sesi[oó]n|ingresar)")
    private val CHOOSER = Regex("^(?:choose|select|pick) an account|^to continue to |^(?:elija|elige|seleccione|selecciona) una cuenta|^welcome back, |use your (?:google|apple|microsoft) account")
    private val SIGN_IN_HEAD = Regex("(?:sign|log) ?(?:in|on)\\b.{0,40}|login|welcome back|.{0,20}create (?:your |an )?account|iniciar? sesi[oó]n.{0,30}|inicie sesi[oó]n.{0,30}|bienvenido de nuevo|acceder|ingres(?:ar|e|a)(?: (?:con|a) .{0,30})?|(?:crear|cree) (?:su |una )?cuenta")
    private val WHO_FIELD = Regex("e-?mail|phone|user ?name|\\buser\\b|mobile|correo|tel[eé]fono|usuario|celular")
    private val SIGNATURE = Regex("(?:draw|type|add|write) your (?:signature|initials)|\\bsign (?:here|below|above|in the box|with your finger)|signature (?:required|pad|of )|your signature|(?:electronic|digital) signature|clear signature|adopt (?:and|your)|(?:dibuje|escriba|a[ñn]ada|agregue) su firma|firme (?:aqu[ií]|abajo|en el recuadro|con el dedo)|su firma|firma (?:electr[oó]nica|digital|requerida)|borrar firma|bound by this (?:contract|agreement)|by signing\\b|al firmar\\b")

    private val PAY_HEAD = Regex("(?:secure |express |guest )?check ?out|(?:secure )?payment(?: details| method| information)?|(?:review|confirm)(?: and| &)? (?:your )?(?:order|pay|payment|purchase|booking|details)(?: and pay)?|place your order|(?:make a |one.time |monthly )?(?:donate|donation|gift)|(?:pay|payment for) (?:bill|invoice|your bill).{0,20}|" +
        "pago(?: seguro)?|(?:datos|m[eé]todo|informaci[oó]n) de pago|(?:finalizar|confirmar|revisar|revise|confirme) (?:la |el |su )?(?:compra|pedido|pago|reserva)|(?:haga una |hacer una )?(?:donaci[oó]n|donar)|pagar (?:factura|su factura)")
    private val DUE = Regex("\\b(?:order |grand |trip |new |cart |estimated )?total\\b|amount (?:due|to pay)|(?:balance|due) (?:due|today|now)|you'll pay|you pay|pay today|to pay|importe|monto|a pagar|por pagar|usted paga")
    private val DUE_NOW = Regex("(?:balance|amount|payment|total) due|due (?:today|now)|(?:monto|importe|saldo) (?:pendiente|por pagar)|vence hoy")
    /** Free now, money later. */
    private val TRIAL = Regex("(?:then|after(?: that|wards)?|luego|despu[eé]s) (?:just |only |solo )?[$€£₵] ?\\d")
    private val BID = Regex("your (?:max(?:imum)?(?: bid)?|bid)\\b|(?:current|minimum|next) bid|bid now|su oferta|oferta (?:actual|m[ií]nima)")
    private val METHOD = Regex("pay(?:ing)? with|payment method|paid by|billing address|google pay|g ?pay\\b|apple pay|paypal|cash on delivery|klarna|afterpay|mobile money|momo\\b|gift card balance|m[eé]todo de pago|forma de pago|pagar? con|contra ?(?:entrega|reembolso)|direcci[oó]n de facturaci[oó]n|efectivo|(?:credit|debit) (?:card|or debit)|card on file|(?:visa|mastercard|amex|american express|discover|card|debit|tarjeta|d[eé]bito)\\b.{0,20}\\b(?!(?:19|20)\\d\\d\\b)\\d{4}\\b|[•*·]{2,} ?\\d{4}")
    /** A year after the name of a card is not its last digits. */
    private val CARD_ON_FILE = Regex("(?:visa|mastercard|amex|american express|discover|card|tarjeta)\\b.{0,20}\\b(?!(?:19|20)\\d\\d\\b)\\d{4}\\b|[•*·]{2,} ?\\d{4}")
    private val SHIP = Regex("ship(?:ping)? (?:to|address)|deliver(?:y|ing)? (?:to|address|details)|direcci[oó]n de (?:env[ií]o|entrega)|(?:enviar|entregar|env[ií]o|entrega) (?:a|en)\\b")
    /** Paid already: an order's own page, a receipt. */
    private val PAST = Regex("order (?:number|no\\b|#|details|history|placed|again)|\\bdelivered\\b|track (?:package|order|parcel)|buy (?:it )?again|\\breceipt\\b|\\binvoice #|paid on|payment history|recent (?:transactions|activity)|(?:n[uú]mero|detalles|historial) (?:de|del) (?:pedido|pago)|\\bentregado\\b|rastrear|seguir (?:el )?(?:pedido|paquete)|\\brecibo\\b|comprar de nuevo|pagado el")
    /** A plan's own page, where it is looked at or ended. */
    private val MANAGE = Regex("next (?:billing|payment|charge)|renews? (?:on|automatically)|(?:manage|your|current) (?:plan|subscription|membership)|cancel (?:plan|subscription|membership)|pr[oó]ximo (?:pago|cobro)|se renueva|(?:administrar|su) (?:plan|suscripci[oó]n)|cancelar (?:plan|suscripci[oó]n)")
    /** The cart, one page before: its way on is not a payment yet. */
    private val TO_CHECKOUT = Regex("^(?:proceed to |go to |continue to |secure |view cart and )?check ?out\\b|^(?:proceder al|ir al?|continuar al|tramitar(?: el)?) (?:pago|pagar|pedido|la caja)")
    private val PLAY_SHEET = Regex("1.tap|(?:by )?tapping|google play balance|saldo de google play|payment method|m[eé]todo de pago|add (?:a )?(?:credit|debit|payment)|(?:agregar|a[ñn]adir) (?:una )?tarjeta|starting today|a partir de hoy|(?:visa|mastercard|amex|paypal).{0,20}\\d{4}|one-time purchase|compra [uú]nica")
    private val TRANSFER_HEAD = Regex("(?:send|transfer|request|wire) (?:money|funds|cash)|(?:money |bank |wire )?transfer|(?:enviar|transferir|mandar) dinero|transferencia(?: bancaria)?|(?:buy|send) crypto")
    private val AMOUNT_FIELD = Regex("amount|monto|importe|cantidad|valor|0[.,]00")

    /** Leaves the page or only shows something. The whole label must say so. */
    private val LEAVES = Regex("(?:go )?back(?: to [\\w ]{1,30})?|cancel|close(?: (?:dialog|sheet|tab|window|page|menu|button))?|dismiss|exit|home|not now|no,? thanks|maybe later|skip|(?:next|previous) (?:page|topic|article|story)|(?:see|show|view|open) (?:on )?(?:the )?(?:all )?(?:map|photos|pictures)|directions|compare|print|share|download (?:pdf|invoice|receipt)|(?:why|what|how|where) .{1,40}\\?|return to [\\w ]{1,30}|(?:continue|keep) shopping|(?:open |show )?(?:navigation )?menu|navigate up|more options|options|search(?: [\\w ]{1,30})?|scroll (?:up|down)|help(?: center)?|contact(?: us)?|support|about(?: us)?|terms(?: of (?:service|use|sale))?|(?:terms (?:and|&) conditions)|privacy(?: policy| notice)?|accessibility|language|english|espa[ñn]ol|(?:learn|read|show|see|view) (?:more|less|details|all|items)|details|refresh|reload|zoom (?:in|out)|" +
        "atr[aá]s|volver(?: (?:al?|a la) [\\p{L} ]{1,30})?|regresar|cancelar|cerrar|salir|inicio|ahora no|no,? gracias|omitir|(?:p[aá]gina|tema) (?:siguiente|anterior)|ver (?:el |las )?(?:mapa|fotos)|c[oó]mo llegar|comparar|imprimir|descargar (?:pdf|factura|recibo)|(?:por qu[eé]|qu[eé]|c[oó]mo) .{1,40}\\?|m[aá]s tarde|seguir comprando|men[uú]|abrir men[uú]|m[aá]s opciones|buscar|ayuda|contacto|t[eé]rminos(?: y condiciones| de uso)?|(?:pol[ií]tica de )?privacidad|accesibilidad|idioma|ver (?:m[aá]s|menos|detalles|todo)|m[aá]s informaci[oó]n|detalles|actualizar")
    private val LEAVE_SIGNS = setOf("×", "✕", "✖", "x", "←", "‹", "<", "☰", "⋮", "🔍")
    /** Changes what is in the order, or ends a plan. Ending one is asked about elsewhere. */
    private val CHANGES = Regex("(?:edit|change|modify)(?: (?!plan|payment)[\\w ]{1,30})?|(?:remove|delete)(?: .{1,60})?|save for later|(?:increase|decrease|update|change) quantity.{0,40}|(?:quantity|qty)\\b.{0,12}|\\d{1,2}|(?:add|apply) (?:a |my )?(?:note|promo code|coupon|discount|gift message)|(?:agregar|aplicar) (?:un |el )?(?:cup[oó]n|c[oó]digo promocional|descuento)|(?:show|hide|view) (?:order )?(?:summary|details)|order summary|" +
        "(?:cancel|end|stop|pause) .{0,20}(?:subscription|membership|plan|trial|renewal)|(?:editar|cambiar|modificar)(?: (?!plan|pago|m[eé]todo)[\\p{L} ]{1,30})?|(?:quitar|eliminar|borrar)(?: .{1,60})?|guardar para (?:despu[eé]s|m[aá]s tarde)|(?:aumentar|disminuir|reducir) (?:la )?cantidad.{0,40}|cantidad\\b.{0,12}|(?:ver|mostrar|ocultar) (?:el )?resumen|resumen del pedido|cancelar (?:la |mi |su )?(?:suscripci[oó]n|membres[ií]a|plan)")
    private val COUNT_SIGNS = setOf("+", "-", "−", "–")
    private val REFUSES = Regex("(?:don'?t|do not) (?:allow|install|update).{0,30}|deny|decline|reject|refuse|block|no|(?:no permitir|no instalar).{0,30}|denegar|rechazar|bloquear")
    private val MONEY_WORD = Regex("\\b(?:pay(?!ment method)|buy|purchase|order now|place|send|confirm|agree|accept|submit|authori[sz]e|pagar|comprar|enviar|confirmar|acept(?:ar|o)|autorizar)\\b|[$€£₵]\\s?\\d")
    private val WALLET = Regex("(?:check ?out (?:with )?|continue with |buy with |pagar con )?(?:paypal|google ?pay|g ?pay|apple ?pay|shop ?pay|amazon ?pay|samsung ?pay|venmo|cash app(?: pay)?|klarna|afterpay|mercado pago)(?: (?:checkout|express|button|check ?out))?")
}
