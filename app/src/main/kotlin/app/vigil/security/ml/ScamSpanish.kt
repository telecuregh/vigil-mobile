package app.vigil.security.ml

import app.vigil.security.core.Severity

/**
 * Scams written in Spanish, or in Spanish mixed with English, as they are reported in the United States, Mexico, the Caribbean,
 * Central and South America and Spain: the FTC, FCC, IRS, Social Security and FBI in Spanish, Condusef, CFE, INCIBE and the Bogotá
 * city government describe the scripts these rules read.
 *
 * Every rule needs several signs in the same stretch of text: what the sender claims, what the reader must do, and how (a link
 * that isn't the company's, a payment that can't be undone, a code, secrecy). One word, one amount or one threat never counts.
 *
 * Text is read without accents, with chat shorthand written out ("q" = que, "x zelle" = por zelle), so spelling doesn't matter.
 * [spanish] must say the text is Spanish first, so messages in other languages are never touched by these rules.
 */
internal object ScamSpanish {
    // ---------------------------------------------------------------- reading the text
    private val MARKS = Regex("""\p{M}+""")
    private val LINKS = Regex("""(?:https?://|www\.)\S+|(?<![\w@.])[a-z0-9-]++(?:\.[a-z0-9-]++)++/\S*""")
    private val SHORTHAND = listOf(
        Regex("""\b[qk]\b""") to "que", Regex("""\b(?:xq|pq|porq|xk)\b""") to "porque", Regex("""\bx(?= (?:[a-z$]|la\b))(?<![\d] x)""") to "por",
        Regex("""\bxfa(?:vor)?\b|\bporfavor\b""") to "por favor", Regex("""\bpa(?= [a-z])""") to "para", Regex("""\bd(?= [a-z])""") to "de",
        Regex("""\btoy\b""") to "estoy", Regex("""\baunq\b""") to "aunque", Regex("""\bt(?= [a-z])""") to "te",
    )

    /** Lowercase text without accents, links or inverted marks, one space between words. Line breaks are kept. */
    fun fold(p: String): String {
        var t = bare(p)
        for ((rx, to) in SHORTHAND) t = rx.replace(t, to)
        return t
    }
    private fun bare(p: String): String {
        var t = p.lowercase()
        // Every supported link has a slash or a www. prefix. Skip the domain search entirely
        // for ordinary prose and long runs of hyphenated words. Dots and slashes delimit
        // labels unambiguously, so the matcher never needs to backtrack into a label.
        if ('/' in t || "www." in t) t = LINKS.replace(t, " enlaceweb ")
        t = MARKS.replace(java.text.Normalizer.normalize(t, java.text.Normalizer.Form.NFD), "")
        return t.replace('¿', ' ').replace('¡', ' ').replace(Regex("[ \\t]+"), " ")
    }

    private val WORD = Regex("""[a-z]+""")
    /** Words Spanish uses all the time and English, Portuguese, Italian and French do not. */
    private val STRICT = setOf("el", "los", "las", "una", "del", "usted", "su", "sus", "tu", "tus", "que", "para", "por", "con", "esta", "este", "pero", "le", "les",
        "hoy", "aqui", "ahora", "hola", "mi", "es", "se", "lo", "ya", "te", "yo", "soy", "estoy", "tiene", "tienes", "necesito", "puedes", "fue", "sido",
        "dinero", "dolares", "dia", "dias", "gana", "ganar", "trabajo", "facil", "paquete", "pagar", "pago", "nuevo", "nueva", "gracias", "favor", "pague", "paga", "llame", "cuenta", "numero", "en", "y", "al")
    private val LOOSE = setOf("de", "la", "un", "si", "o", "ha", "no", "sin", "desde", "hasta", "como", "son", "todo", "ano", "cobro", "envio", "evite", "somos", "detecto")
    /** Ordinary words of the neighboring languages that Spanish does not have. */
    private val OTHER = setOf("nao", "voce", "uma", "seu", "sua", "meu", "minha", "pra", "em", "sao", "foi", "ao", "isso", "obrigado", "il", "gli", "della", "di", "che",
        "tuo", "sono", "per", "les", "des", "vous", "votre", "est", "et", "du", "je", "pour", "une", "mon", "moi", "voici", "besoin", "avec", "ang", "ng", "mga", "ko", "sa", "na", "mo", "po", "yung", "iyong", "um", "voces", "dos", "nos", "the", "your", "you", "is", "and", "to")
    private val PLACES = Regex("""\b(?:los angeles|los alamos|las vegas|las cruces|el paso|el salvador|la quinta|san jose|del mar|del rio|del taco|el pollo loco|para athletes?)\b""")

    /** Whole words only: the "t" of a disguised English "t0" is not a word. */
    private val WHOLE_WORD = Regex("""(?<![\p{L}\p{N}_@$!|'])[a-z]+(?![\p{L}\p{N}_@$|'])""")
    /** True when [p] reads as Spanish: at least two different everyday Spanish words, and more of them than of a neighboring language's. */
    fun spanish(p: String): Boolean {
        val words = WHOLE_WORD.findAll(PLACES.replace(bare(p), " ")).map { it.value }.toHashSet()
        val es = words.count { it in STRICT }
        val other = words.count { it in OTHER }
        // A short notice ("Cobro digital de casetas: evite infracción por $98") may have only one of them, beside other small Spanish words.
        return es >= 2 && es > other || other == 0 && words.any { it in STRICT && it.length >= 3 } && words.count { it in LOOSE } >= 1
    }

    private const val G = """(?:[^.\n!?]|\.\d)"""
    /** Scam texts are short. In a long email the same words turn up far apart and mean nothing together, so it is read in pieces. */
    private const val WINDOW = 600
    private fun pieces(f: String): List<String> {
        if (f.length <= WINDOW) return listOf(f)
        val out = ArrayList<String>(); var i = 0
        while (i < f.length) { out += f.substring(i, minOf(f.length, i + WINDOW)); if (i + WINDOW >= f.length) break; i += WINDOW / 2 }
        return out
    }

    // ---------------------------------------------------------------- the wording as a whole
    private const val N_HASH = 1 shl 15
    private val DIGITS = Regex("""\d[\d.,]*""")
    private val TOKEN = Regex("""[a-z]+|0""")
    /** Words, word pairs and 3 to 5 letter pieces of each word, hashed. MIRROR of ml/train_spanish.py::features. Keep in sync. */
    internal fun features(f: String): Map<Int, Float> {
        val words = TOKEN.findAll(DIGITS.replace(f, " 0 ")).map { it.value }.toList()
        val set = HashSet<String>()
        for (w in words) {
            set += "w:$w"
            val p = "_${w}_"
            for (n in 3..5) for (i in 0..p.length - n) set += "c:" + p.substring(i, i + n)
        }
        for (i in 0 until words.size - 1) set += "b:${words[i]}_${words[i + 1]}"
        val v = (1.0 / kotlin.math.sqrt(maxOf(1, set.size).toDouble())).toFloat()
        val out = HashMap<Int, Float>()
        for (x in set) { val i = ((TextFeaturizer.fnv1a32(x).toLong() and 0xFFFFFFFFL) % N_HASH).toInt(); out[i] = (out[i] ?: 0f) + v }
        return out
    }
    /** How much the wording resembles known Spanish scam scripts, 0 to 1 (0 without the model). A sign, never proof: see [read]. */
    internal fun wording(f: String): Float = Models.spanish(null)?.scoreSparse(features(f)) ?: 0f

    // ---------------------------------------------------------------- money, contact
    private const val UNIT = """pesos|dolares|dolar|euros?|soles|usd|mxn|cop|eur|usdt|quetzales|lempiras|colones|bolivares|guaranies|bolivianos|varos|bucks"""
    private const val NUMWORD = """(?:un|dos|tres|cuatro|cinco|seis|siete|ocho|nueve|diez|doce|quince|veinte|treinta|cuarenta|cincuenta|sesenta|setenta|ochenta|noventa|cien|ciento|doscientos|trescientos|cuatrocientos|quinientos|seiscientos|setecientos|ochocientos|novecientos|mil|millon|millones)"""
    private const val AMT = """(?:(?:rd|us|mx|r)?[$€]\s?\d[\d.,]*|\bs/\s?\.?\d[\d.,]*|\bq\d[\d.,]*|\b\d[\d.,]*\s?(?:€|(?:mil|millones|k)\b|(?:$UNIT)\b)|\b$NUMWORD(?: (?:y )?$NUMWORD){0,4} (?:$UNIT)\b)"""
    private val AMOUNT = Regex(AMT)
    /** Ways to pay that can't be undone. */
    private const val METHOD = """zelle|zell|cash ?app|venmo|western union|moneygram|bitcoins?|btc|usdt|cripto\w*|crypto\w*|ath movil|yape|yapear|plin|nequi|daviplata|bizum|oxxo|giro|binance|paypal|money ?pak|tarjetas? prepagadas?|tarjetas? (?:de )?(?:regalo|google|apple|steam|amazon|itunes)|gift ?cards?"""
    private val METHOD_RX = Regex("""\b(?:$METHOD)\b""")
    /** "Pay", "deposit", "send", said to the reader. */
    private const val PAY = """pag(?:ue|a|ues|ar|as|uen|ando)(?:la|lo|los)?|pay|consign(?:e|a|ar|ando)(?:me)?|gir(?:e|a|ar)(?:me)?|abon(?:e|a|ar|ando)|deposit(?:e|a|es|ar|ando)(?:me|nos|lo|le)?|liquid(?:e|a|ar)|cubr(?:a|e|ir)|transfi(?:era|ere)(?:me|nos|lo)?|transferir(?:me)?|mand(?:e|a|as|es|ar)(?:me|nos|lo|los|le)?|envi(?:e|a|as|es|ar)(?:me|nos|lo|le)?|recarg(?:ue|a|ando)|coopere|compr(?:e|a)(?:me)?"""
    private val PAY_AMT = Regex("""\b(?:$PAY)\b$G{0,45}?$AMT|\b(?:necesit[oa]s?|ocupo|tiene que pagar|debe (?:pagar|cancelar|cubrir)|cancele|falta[n]?|queremos|nos debes|nos transfiere|son|fianza|cuota|multa|tasa|tarifa|seguro|poliza|anticipo)\b$G{0,30}?$AMT|\b(?:nos|me) (?:transfiere|deposita|paga|consigna|manda)[s]?\b$G{0,12}\d{3,}|\b(?:pag(?:ue|a|ar)|deposit(?:e|a|ar))\b$G{0,30}\bpor (?:$METHOD)\b|\b(?:mand|envi)(?:el|al|en|e|a)\w*\b$G{0,12}\bpor (?:$METHOD)\b|\b(?:deposita|mandas|manda|deposite|consigna|transfiere)\b$G{0,12}\b\d{2,}(?: mil)?\b""")
    private val CALL_NUM = Regex("""\b(?:llam(?:e|a|ar|enos|anos)|marqu?(?:e|a|ar)|comuni(?:quese|cate|carse)|contact(?:e|a|ar)|call)\b[^\n]{0,60}?(?<![\d$])((?:\+?\d{1,3}[ .-]?)?\(?\d{2,3}\)?(?:[ .-]?\d{2,4}){2,4})(?!\d)""")
    /** Written the North American way: 1-888-555-0142, (202) 555-0187. */
    private val US_FORM = Regex("""(?<!\d)(?:\+?1[ .-]?)?\(?[2-9]\d{2}\)?[ .-]\d{3}[ .-]\d{4}(?!\d)""")
    private val FREE_LINE = Regex("""^(?:900|901|902|800|0800|01800|018000)\d+$""")

    private class Msg(val f: String, val urls: List<UrlVerdict>) {
        val amount = AMOUNT.containsMatchIn(f)
        val method = METHOD_RX.containsMatchIn(f)
        val payAmt = PAY_AMT.containsMatchIn(f)
        private val calledRaw = CALL_NUM.findAll(f).map { it.groupValues[1] }.toList()
        /** Numbers the reader is told to call. */
        val called: List<String> = calledRaw.map { it.filter(Char::isDigit) }.filter { it.length in 8..13 }
        /** A North American number that isn't one of the published support lines. */
        val calledUs = calledRaw.any { US_FORM.containsMatchIn(it) && ScamReasoner.unofficialPhones(it).isNotEmpty() }
        val calledMobile = called.any { ScamWorld.mobile(it) }
        /** Neither a free line (900, 800, 01 800) nor a published one. */
        val calledUnknown = called.any { !FREE_LINE.matches(it) && (calledUs || !US_FORM.containsMatchIn(it)) }
        val off = urls.filter { !ScamWorld.allowlisted(it) && !ScamReasoner.isGovHost(it.host) }
        val bad: UrlVerdict? = off.firstOrNull { suspect(it, f) }
        val wording by lazy { wording(f) }
        /** The link carries the sender's own name with something added ("yape-verifica.live" in a text from Yape). */
        val namesake = off.any { namesake(it, f) }
        fun has(r: Regex) = r.containsMatchIn(f)
    }

    /** Free forms and shop pages that schools, churches and small shops use too: never suspicious by themselves. */
    private val FORMS = setOf("forms.gle", "docs.google.com", "drive.google.com", "jotform.com", "typeform.com", "square.site", "myshopify.com", "linktr.ee")
    private val CHEAP = setOf("online", "site", "live", "help", "click", "xyz", "icu", "cyou", "store", "shop", "space", "website", "fun", "club", "link", "buzz", "support", "digital", "today", "world", "pro", "su", "cc")
    /** A link built to look like someone else's: flagged by the link check, a throwaway ending, or a name from the message with a word added ("seur-reprogramar.com"). */
    private fun suspect(u: UrlVerdict, f: String): Boolean {
        val h = u.host.lowercase().removePrefix("www.")
        if (FORMS.any { h == it || h.endsWith(".$it") }) return u.severity >= Severity.HIGH
        if (u.severity >= Severity.MEDIUM || ScamWorld.riskyLink(u) || ScamReasoner.risky(u)) return true
        if (h.substringAfterLast('.') in CHEAP) return true
        val parts = UrlFeaturizer.registeredDomain(h).substringBefore('.').split('-').filter { it.isNotEmpty() }
        if (parts.size < 2) return false
        val words = WORD.findAll(f).map { it.value }.toHashSet()
        return parts.any { it.length >= 3 && it in words } && parts.any { it !in words }
    }

    private val OPENING = Regex("""^\W*([a-z0-9+&. ]{3,40}?)(?::|,| le (?:informa|avisa|notifica|comunica)\b| informa\b)""")
    private fun namesake(u: UrlVerdict, f: String): Boolean {
        val name = OPENING.find(f)?.groupValues?.get(1)?.let { n -> WORD.findAll(n).map { it.value }.filter { it.length >= 3 }.toSet() } ?: return false
        val parts = u.host.lowercase().removePrefix("www.").split('-', '.').filter { it.isNotEmpty() }
        val label = UrlFeaturizer.registeredDomain(u.host.lowercase()).substringBefore('.')
        return '-' in label && parts.any { x -> name.any { it == x || it.length >= 5 && x.startsWith(it) } } && label.split('-').any { it.length >= 3 && it !in name }
    }

    // ---------------------------------------------------------------- asked for money, however it is worded
    private val REQUEST = Regex("""\b(?:mand|envi|deposit|transf|consig|consign|gir[ae]|pag[aeu]|abon|cancel|cubr|pon(?:es|ga|e|gan)?\b|mete[sn]?\b|entra[s]? con|prest|devuelv|regres|compr|apart|don[ae]\b|liquid|deje|dejar|aport|coopera|inversion inicial|necesito|ocupo|me pide|me falta|cuota|fianza|trato|son\b|costo|cobr[ao]|cuesta|adelant|recarg|activ|arregl|yap|zell)\w*\b$G{0,45}?(?:$AMT|\b\d{2,}|\b$NUMWORD\b)|\b(?:pago|dinero|lo que pued\w+|deposito\w*|transferencia|anticipo)\b$G{0,25}\bpor (?:$METHOD|transferencia)\b|\b(?:junte|saque|retire|lleve)\b$G{0,30}\b(?:efectivo|joyas|dinero)\b""")
    /** The money leaves in a way that can't be undone, or to a person instead of a company. */
    private val NO_RETURN = Regex("""\b(?:$METHOD|usdt|efectivo|cajero|billetera|a (?:esta|este|mi|otra) (?:cuenta|numero|nequi|yape|tarjeta|clabe)|cuenta de(?:l| la| un)|tarjetas?|recargas?|saldo|deposito|transferencia|al (?:gestor|agente|senor|inspector|supervisor|licenciado|ejecutivo|medico|contador|locutor|proveedor|chofer)|a la (?:secretaria|doctora|licenciada)|con el (?:licenciado|contador)|a este proveedor|spei|por (?:adelantado|delante)|la mitad|de entrada|(?:deposito|pago) de garantia|de garantia por|conmigo|a mi\b)\b""")
    private val HURRY = Regex("""\bhoy\b|\bahorita\b|\burg\w+|\bantes de\b|\ben \d+ (?:min\w*|horas?|semanas?|dias?)\b|\bde inmediato\b|\btienes? hasta\b|\bultim[oa]s?\b|\bya mismo\b|\bya[.!,]|\bya$|\bquedan\b|\besta (?:tarde|noche)\b|\bmanana\b""")
    /** A code, a password or numbers from a card or a screen, asked for in any words. */
    private val WANTS_SECRET = Regex("""\b(?:pas|dict|dig|dime|mand|envi|confirm|respond|deme|dar|da\b|diciendo|lea|escrib|ingres|regist|con)\w*\b$G{0,60}\b(?:clave|codigo|token|digitos|numerito|unos numeros|que numero te salio|numero completo|plastico|seguro social|usuario|foto de ambos lados|ine por los dos lados|su tarjeta)\b""")
    /** The sender is the one paying, or it is a note about money already sent. */
    private val SENDER_PAYS = Regex("""\b(?:lo|la|los|las) hago\b|\b(?:les|te|le) pago\b|\blo pago yo\b|\b(?:te|le|les|usted|ya|ya te|ya le|ud) (?:mand|envi|deposit|transfer|transfi|gir)(?:e|o|i|imos|amos|aron|aste)\b|\brecibiste\b|\brecibio\b|\bquedo aplicad\w\b""")
    /** Talk about scams in general. Only the wording check stops here, so a scammer who adds "tenga cuidado" gains nothing. */
    private val TALK = Regex("""\b(?:llaman?|llamaron|escriben|escribieron|hablaron) (?:diciendo|de) que\b|\ba (?:mi|un|una) (?:vecin|suegr|cunad|ti|amig|senor|companer)\w*\b|\bpiden (?:un|pagar|dinero|depositos)\b|\btengan? (?:mucho )?cuidado\b|\bdenuncie\b|\bcirculan?\b|\bestafador\w*\b|\bfalsos?\b|\bconsejos?\b""")
    // A similarity score alone is never a request. Require a directed action as
    // well as the existing amount or credential match, with local negation.
    private val PAY_ACTION = Regex("""\b(?:mand[ae]|envi[ae]|deposit[ae]|transfier[ae]|consign[ae]|gir[ae]|pag(?:a|ue)|abon[ae]|compr[ae]|retir[ae]|sa(?:ca|que)|llev[ae]|prest[ae]|aport[ae]|recarg[au]e?|devuelv[ae]|regres[ae]|junt[ae]|don[ae])(?:me|nos|le|lo|la|s|n|melo|selo)?\b""")
    private val DISCLOSE_ACTION = Regex("""\b(?:pas[ae]|dict[ae]|diga|di|mand[ae]|envi[ae]|confirm[ae]|respond[ae]|de|da|lea|escrib[ae])(?:me|nos|le|melo|selo)\b|\b(?:envia|envie|manda|mande|responde|responda|dicte|confirma|confirme)\b""")
    // Bind a negative to the requested verb, allowing intervening pronouns
    // and modals. A conditional about an earlier transaction can be followed
    // by an affirmative demand for card details.
    private val NEGATED_ACTION = Regex("""\b(?:no|nunca|ni|jamas)(?:\s+(?:se|me|le|les|nos|lo|la|los|las|debes?|deberias?|deben|debera[s]?|vayas?|tienes?|hay|que|a)){0,4}\s*$""")
    private fun affirmative(text: String, start: Int): Boolean =
        !NEGATED_ACTION.containsMatchIn(text.substring(maxOf(0, start - 48), start))

    private fun requested(text: String, pattern: Regex, action: Regex): Boolean =
        pattern.findAll(text).any { match ->
            action.findAll(match.value).any { affirmative(text, match.range.first + it.range.first) }
        }

    private const val T_WORDING = "Reads like known scam scripts in Spanish and asks you for money in a way you can't take back. Stop and check with the real person or company on a number you already have."
    private const val T_WORDING_CODE = "Reads like known scam scripts in Spanish and asks for a code, password or card numbers. Don't share them; contact the real company on a number you already have."
    private const val T_WORDING_CHECK = "Parts of this read like known scam scripts in Spanish. Check who is really writing before you pay, tap or answer."
    /** How closely the wording must match before it counts beside other signs, and before it is worth a look by itself. */
    private const val ALIKE = 0.55f
    private const val VERY_ALIKE = 0.78f
    private const val WORTH_A_LOOK = 0.78f

    // ---------------------------------------------------------------- warnings and stories about scams
    /** News, a neighbor or an office warning about a scam, or telling what happened to someone. */
    private val STORY = Regex("""\b(?:advierte[n]?|alerta[n]?|avis[ao]n?)\b$G{0,30}\b(?:estafas?|fraudes?|campana|enganos?|falsos)\b|\bmodalidad de (?:fraude|estafa|robo)\b|\bse lo piden\b|\b(?:se hacen? pasar|haciendose pasar|hacerse pasar|suplantan)\b|\bes (?:mentira|falso|una estafa|un fraude)\b|\b(?:evitar|prevenir|contra) (?:las? |los |el )?(?:estafas|fraudes)\b|\ble[s]? dijeron que\b|\bno (?:caiga[ns]?|caigas)\b|\bno (?:abran?|abras|pulses?|den|lo des|les? crean?)\b|\bme llamo un\b|\bun tipo diciendo\b|\bcuidado con (?:los|las|esos|quienes)\b|\ble robaron\b|\bdetenid[oa]s? (?:un|una|dos|tres) (?:hombre|mujer|persona)|\bsegun la (?:policia|fiscalia)\b""")
    /** What real banks and offices write: we never ask for this. */
    private val POLICY = Regex("""\b(?:nunca|jamas|ningun|ninguna|nadie)\b$G{0,45}\b(?:pedira\w*|pedirsel\w*|pide[n]?|pida[n]?|pediremos|exigira\w*|solicitara\w*|solicita\w*|llamara\w*|comparta[s]?)\b|\bno necesita (?:darnos|darles|compartir)\b""")
    /** The part of [POLICY] that says how a real office asks for money: never this way. */
    private val NEVER_ASKS = Regex("""\b(?:nunca|jamas|ningun|ninguna|no) (?:\w+ ){0,3}?(?:pedira\w*|pide[n]?|pida[n]?|pediremos|exigira\w*|exige[n]?|solicitara\w*|solicita[n]?|cobra[n]?|acepta[n]?|amenaza\w*)\b""")
    /** A warning or a story about a scam rather than a scam. Used by [ScamWorld] too. */
    fun warns(p: String): Boolean { val f = fold(p); return STORY.containsMatchIn(f) && spanish(p) }

    /** "La clave del wifi", "el código del portón": passwords people at home and at work do ask each other for. */
    private val HOUSEHOLD = Regex("""\b(?:c[oó]digo|clave|contrase[nñ]a|pin|password)\s+(?:de\s+la\s+|del\s+|de\s+(?:tu\s+|mi\s+|el\s+|los\s+|las\s+)?|para\s+(?:el\s+|la\s+)?)(?:wi-?fi|internet|port[oó]n|puerta|alarma|casa|edificio|entrada|garaje|garage|cochera|reja|oficina|candado|locker|caja fuerte|netflix|disney\+?|spotify|hbo|max|youtube|roku|zoom|tele|tv|impresora|descuento)\b""")
    private val HOUSE_FIRST = Regex("""\b(?:clave|contrase[nñ]a)\s+(?:del?\s+)?wi-?fi\b""")
    private val CODE_ANY = Regex("""\b(?:c[oó]digos?|claves?|contrase[nñ]as?|pin|nip|otp|d[ií]gitos)\b""")
    private val CODE_ARRIVED = Regex("""\b(?:sms|banco|tarjeta|whats ?app|verificaci[oó]n|d[ií]gitos|cuenta)\b""")
    /** True when the only code or password talked about is a household one. A code that arrived by text or belongs to a bank or chat account never is. */
    fun householdCode(p: String): Boolean {
        if (!HOUSEHOLD.containsMatchIn(p) || CODE_ARRIVED.containsMatchIn(p)) return false
        val rest = HOUSE_FIRST.replace(HOUSEHOLD.replace(p, " "), " ")
        // "Cuál es la clave del wifi? Dame la contraseña": the second word is the same password said again.
        return !Regex("""\b(?:c[oó]digos?|pin|nip|otp|d[ií]gitos)\b""").containsMatchIn(rest) && CODE_ANY.findAll(rest).count() <= 1
    }

    // ---------------------------------------------------------------- 1. codes, card and ID details
    private const val CODE = """(?:codigos?|codes?|nip|pin|cvv|token|clave (?:dinamica|temporal|sms)|(?:\d|tres|seis|cuatro) (?:digitos|numeros|cifras)|numero de (?:\d|seis) (?:digitos|cifras)|digitos|numeritos?|clave que (?:recib|le lleg|te lleg)\w*)"""
    private const val HAND = """(?:envia|manda|pasa|reenvia|comparte|comparti|reenvie|envie|mande|pase|comparta|di|diga|dicta|dicte|de|da|indique|proporcione|confirme|dig|lea)(?:me|nos)(?:l[oa]s?)?|(?:envia|manda|pasa|reenvia|reenvie|envie|mande|pase|comparta|comparte|responda|respond[ea]|conteste|escriba) (?:con )?(?:el|los|ese|este|su|tu|a este)|me l[oa]s? (?:pued[ea]s?|podrias?|podes) \w+|me l[oa]s? (?:pasas?|mandas?|reenvias?|dices?|compartes?|envias?)|me confirme|di(?:nos|ganos)|(?:que )?me (?:de|lea|lee|diga|dicte|confirme|pase|pasas)|necesit(?:o|amos) (?:el|los|su|tu)|(?:debe|tiene que) (?:dictar|dar|decir|enviar)\w*|(?:reenvia|manda|envia|comparte)l[oa]|reenviel[oa]|(?:deci|dicta|regala|regale|facilit[ae]|pasa|suministre)me(?:l[oa]s?)?|me (?:regalas?|das?|dices?|pasas?|mandas?|reenvias?|compartes?|facilitas?) (?:el|ese|los)|respond\w+ con|send me|text me"""
    private val CODE_ASK = Regex("""\b(?:$HAND)\b[^\n]{0,45}?\b$CODE\b|\b$CODE\b[^\n]{0,90}?\b(?:$HAND)\b""")
    private val CODE_NO = Regex("""\b(?:no|nunca|ni|jamas)\b[^.\n]{0,16}$""")
    /** Why the code matters: it arrived by text, someone "used your number", or it guards an account, a card or a prize. */
    private val CODE_WHY = Regex("""\b(?:te|le) (?:acaba de |acaban de |va a |van a |iba a )?(?:lleg\w+|mand[eo]|envi[eo]|enviamos|entro|aparec\w+)\b|\b(?:numerito|digitos|codigo|clave) que (?:le|te) \w+\b|\bque (?:recibio|recibiste|le enviamos|te enviamos)\b|\bcodigo de (?:verificacion|seguridad|google|whatsapp|facebook|instagram|confirmacion)\b|\bpuse (?:tu|su) numero\b|\b(?:envio|mande) un codigo a (?:tu|su) numero\b|\bcancelar (?:el|la|un) (?:cargo|compra|transferencia|operacion)\b|\bcodigos para (?:activar|reclamar)\b|\bcode que te\b|\b(?:digitos|numeros|codigo) (?:de atras |que aparecen? )?(?:de|en) (?:la|su|tu) (?:tarjeta|app)\b|\b(?:que|clave que) recibas\b|\bme lee el codigo\b""")
    private const val T_CODE = "Asks you to send a code or PIN. A code you receive is only for you; whoever asks for it is trying to get into your account."

    private val DETAILS = Regex("""\b(?:respond\w+|contest\w+|confirm\w+|digame|dime|diga|envi\w+|mand\w+|paseme|pasame|deme|indique\w*|ingres[ea]|pon(?:ga)?|proporcion\w+|necesit\w+|tenga list[oa]|valid\w+)\b$G{0,60}\b(?:numeros? de (?:su |tu |la )?(?:tarjeta|medicare|seguro social|cedula)|(?:los )?numeros de (?:su|tu) tarjeta|(?:los )?datos de (?:su|tu) tarjeta|cvv|nip de (?:su|tu) tarjeta|su pin|(?:usuario|numero de cuenta) y (?:su |la )?(?:contrasena|clave)|clave de (?:su|tu) (?:tarjeta|cuenta|banco)|(?:su|tu) clave y|(?:su|tu) numero de (?:tarjeta|medicare|seguro social))\b""")
    private val DETAILS_WHO = Regex("""\b(?:medicare|banco|banca|cargo|tarjeta|beneficios|cuenta|reactivar\w*|anular\w*|giro|entrevista|vacante|seguro social|nequi|snap|ebt)\b""")
    private const val T_DETAILS = "Asks for card, account or ID details by message or phone. Real banks and agencies already have them and don't ask this way."
    private val SSN = Regex("""\b(?:envi\w+|mand\w+|confirm\w+|digame|enviando|deme|proporcion\w+)\b$G{0,30}\b(?:numero de seguro social|social security|ssn|(?:cuenta|tarjeta) y (?:tu |su )?social)\b""")

    // ---------------------------------------------------------------- 2. remote access, gift cards, safe account, cash pick-up
    private val REMOTE = Regex("""\b(?:instal\w+|descarg\w+|baj[ea]\w*|abr[ae])\b$G{0,30}\b(?:any ?desk|team ?viewer|rust ?desk|quick ?support|air ?droid|supremo)\b""")
    private val SCREEN = Regex("""\bcompart[aei]\w* (?:su|tu|la) pantalla\b""")
    private val SCREEN_WHY = Regex("""\b(?:banco|reembols\w+|devolver\w*|soporte|cobramos|cargo|tecnico)\b""")
    private const val CARD = """(?:(?:tarjetas?|cards?) (?:de )?(?:regalo|recarga|prepagadas?|google(?: play)?|apple|steam|amazon|itunes|xbox)|gift ?cards?|money ?pak|google play cards?)"""
    private val CARD_BUY = Regex("""\b(?:compr\w+|consig\w+|pag\w+|mand\w+|envi\w+|necesit\w+|ayudar con|raspa|don[ae]r?)\b$G{0,50}\b$CARD\b""")
    private val CARD_WHY = Regex("""\b(?:codigos?|me pas\w+ las claves|donacion|raspa\w*|(?:foto|fotos|numeros)\b$G{0,20}\b(?:atras|codigos?|reverso)|numeros de atras|foto de atras|multa|impuestos|arrest\w+|deportad\w+|policia|reunion|junta|no puedo hablar|poder hablar|no l[eo] (?:digas?|comentes?)|damnificados|cruz roja|desbloquear\w*|desconectar|cortar\w*|pago vencido|camion en camino|luz)\b""")
    private const val T_CARD = "Asks you to pay with gift cards or vouchers. No real agency, company or bank takes payment that way."
    private val SAFE = Regex("""\b(?:transfi\w+|mov\w+|muev\w+|pas[ea]\w*|deposit\w+|retir\w+)\b$G{0,50}\bcuenta (?:segura|protegida|de seguridad|de resguardo|blindada)\b|\b(?:mand|transfier|envi)\w*\b$G{0,30}\bzelle a su propio numero\b""")
    private const val T_SAFE = "Tells you to move money to a \"safe account\". Real banks, police and agencies never do this."
    private val CASH = Regex("""\b(?:oficial|mensajero|agente|chofer|alguien|motorizado)\b$G{0,20}\bpas(?:a|ara)\b$G{0,20}\b(?:recog\w+|por (?:el|su|tu) (?:efectivo|dinero))|\bretir[ea]\b$G{0,12}\btodo (?:su|tu|el) dinero\b""")
    private const val T_CASH = "Asks you to hand over cash, gold or crypto through a courier or a Bitcoin ATM. Real agencies and companies never do this."

    // ---------------------------------------------------------------- 3. government, immigration
    private const val AGENCY = """irs|sat|seguro social|seguridad social|medicare|medicaid|uscis|ice|inmigracion|migracion|aduanas?|dgt|hacienda|agencia tributaria|aeat|dian|sunat|afip|arca|sii|juzgado|corte|tribunal|fiscalia|procuraduria|policia|departamento del tesoro|dmv|consulado|embajada|inspeccion de trabajo|tribunal superior|corte suprema|interpol|social security|tesoreria|secretaria de \w+|proteccion fronteriza|migra|registro civil|ministerio|bienestar|snap|fbi|gobierno|proceso"""
    /** The sender speaks as the office: it opens with the office's name, or "le habla", "soy del". */
    private val AS_AGENCY = Regex("""^\W*(?:$G{0,25}\b)?(?:$AGENCY)\b|\b(?:soy|somos|habl\w+|llam(?:o|amos|a)|escrib\w+)\b$G{0,45}\b(?:$AGENCY)\b|\b(?:usted|su|tu|le|te)\b$G{0,60}\b(?:orden de (?:arresto|captura|aprehension|deportacion|embargo)|proceso de cobro|subsidio federal)\b|\btiene (?:una )?orden de (?:arresto|captura|deportacion)\b""")
    private val AGENCY_RX = Regex("""\b(?:$AGENCY)\b""")
    private val GOV_THREAT = Regex("""\borden(?:es)? de (?:arresto|captura|aprehension|deportacion|embargo|detencion)\b|\b(?:lo|la|te|le) van a (?:arrestar|deportar|detener|embargar)\b|\b(?:sera|seras|ser) (?:procesad\w|arrestad\w|deportad\w|embargad\w|detenid\w)\b|\bembarg\w+\b|\bir a la carcel\b|\bpolicia ira\b|\b(?:demanda|denuncia|cargos) en (?:su|tu) contra\b|\b(?:nombre|usted) aparece en una (?:denuncia|investigacion|lista)\b|\bcrimen\w* a (?:su|tu) nombre\b|\bcongelar\w* (?:su|tu)s? cuentas?\b|\bir(?:an|emos) por (?:usted|ti)\b|\bcitacion por incumplimiento\b|\binconsistencias en su\b|\bclausura\b|\b(?:su|tu) nombre salio en el sistema\b|\bactividad criminal\b|\blavado de dinero\b|\bdrogas?\b|\b(?:accion|ejecucion) (?:legal|judicial)\b|\bcobro coactivo\b|\binvestigacion contra\b|\bnumero (?:de seguro social )?(?:ha sido|fue|sera|esta) (?:suspendid|usad|bloquead)\w+|\bte llega la migra\b|\b(?:beneficios|parole|caso|estatus|asilo)\b$G{0,25}\b(?:cancelad\w+|rechazad\w+|revocad\w+)\b|\btenemos a (?:su|tu) \w+ detenid\w\b|\bproceso\b$G{0,20}\b(?:penal|legal)\b""")
    private val GOV_PAY = Regex("""\b(?:pag(?:ue|a|ar)|abone|deposite|regularice|liquide|envie|mande|transfiera|tiene que pagar|adeudo|deuda|multa|reembolso|devolucion|debe)\b""")
    private val GOV_LINK_ACT = Regex("""\b(?:pag\w+|abon\w+|regular\w+|reclam\w+|solicit\w+|acced\w+|descarg\w+|registr\w+|confirm\w+|verifi\w+|consult\w+|renov\w+|renuev\w+|revis\w+|llen[ea]\w*|complet\w+|ingres\w+)\b""")
    /** "They are going to arrest you", said by the office itself: no real one writes that. */
    private val GOV_ARREST = Regex("""\b(?:lo|la|te) van a (?:arrestar|deportar|detener)\b|\bser[aa]s? (?:arrestad\w|deportad\w|detenid\w)\b|\bagentes ir\w+\b|\bpolicia ira\b""")
    /** Hurry, answer me, tell nobody: what a real office never adds to a notice. */
    private val GOV_HURRY = Regex("""\bpresione (?:\d|uno|dos)\b|\bresponda en \d+ horas\b|\bcoopera?e?\b|\bno (?:hable|comente)\w*\b$G{0,20}\bnadie\b|\bno le diga a nadie\b""")
    /** Someone talking about the office, not the office talking: "dice que el IRS le mandó una carta", "ya pagué la multa". */
    private val RELAY = Regex("""\b(?:dice[n]?|dijo|dijeron|me dijeron|fui a|ya (?:pague|pagaste|llego)|me llego|nos deben|nos debe|voy a pagar|la voy a|tuve que pagar|me cobraron|me quiere cobrar|perdi mi|mi (?:papa|mama|esposo|esposa|contador|abogado))\b|\b(?:jaja\w*)\b""")
    private const val T_GOV = "Says it's from a government office, police or the courts and demands money or threatens you. They don't do that by text or chat."
    private const val T_GOV_LINK = "Says it's from a government office about a payment, fine, refund or case, but the link isn't an official government site. Agencies don't collect payments through links in texts."

    private val PAPERS = Regex("""\b(?:permiso de trabajo|green card|residencia|papeles|la migra|visas?|tps|asilo|parole|estatus|legaliz\w+|uscis|ice|deportacion|inmigrantes|migracion|inmigracion)\b""")
    private val PAPERS_PROMISE = Regex("""\bgaranti\w+\b|\ben (?:\d+|un|una|dos) (?:dias?|mes(?:es)?|semanas?)\b|\bpor adelantado\b|\bno espere cita\b|\bsin (?:cita|examen|entrevista)\b|\bsin salir del pais\b|\basegurar su entrevista\b|\blo puedo sacar\b|\bapartar (?:tu|su) lugar\b|\bcerrar (?:el|su) caso\b|\breactivar\w*\b""")
    private val PAPERS_INSIDE = Regex("""\bcontactos? (?:en|dentro)\b|\bconocido en (?:la|el) (?:embajada|consulado|migracion|inmigracion|uscis)\b|\bgente (?:a?dentro|en)\b|\bborramos? de la lista\b|\bconozco a alguien (?:en|a?dentro)\b""")
    private const val T_PAPERS = "Promises immigration papers or help with a case in exchange for money. Only a licensed attorney or an accredited representative can give immigration help, and real forms and payments are at uscis.gov."

    // ---------------------------------------------------------------- 4. parcels, accounts, tolls, power
    private val PARCEL = Regex("""\b(?:paquetes?|paketes?|envios?|encomiendas?|pedidos?|package|entrega|repartidor|correspondencia|guia)\b""")
    private val PARCEL_PROBLEM = Regex("""\bno (?:se )?(?:pudo|pudimos|puede|ha podido|hemos podido|logramos|logro|fue posible)\b$G{0,25}\b(?:entreg|despach|complet)\w+|\bvarad[oa]\b|\bnovedad en la direccion\b|\bno tenemos su\b|\balmacenaje\b|\bentrega (?:fallida|no realizada|suspendida)\b|\b(?:retenid|detenid|devuelt|suspendid)[oa]s?\b|\bse devuelve\b|\bdevolucion\b|\bdireccion\b$G{0,20}\b(?:incomplet|errad|incorrect|erron|invalid|equivocad)\w+|\bproblema en la direccion\b|\bfalta (?:del?|el) numero\b|\bintentos? fallid\w+|\ben espera\b|\bpendiente de (?:pago|entrega)\b|\bfalta pagar\b|\bverifique su direccion\b""")
    private val LINK_ACT = Regex("""\b(?:pag\w+|abon\w+|cubr\w+|actuali\w+|verifi\w+|confirm\w+|corri\w+|reprogram\w+|regulari\w+|liber\w+|entr[ae]|clic|click|complet\w+|ingres\w+|acced\w+|valid\w+|desbloque\w+|activ\w+|renuev\w+|renov\w+|cancel\w+|reclam\w+|apel\w+|pon|registr\w+|solicit\w+|evit\w+|liquid\w+|sincroni\w+|llen[ea]\w*|revis\w+|agend\w+|descarg\w+|revers\w+|cancele|coloque|escriba|acepte|aqui)\b""")
    private val CUSTOMS_DEPOSIT = Regex("""\b(?:deposit\w+|transfi\w+|mand\w+|gire)\b$G{0,40}\b(?:cuenta|oxxo|whatsapp|zelle|western union)\b""")

    private val ACCOUNT = Regex("""\b(?:cuentas?|tarjetas?|claves?|acceso|account|banca|netflix|instagram|facebook|pagina|icloud|perfil|pago|suscripcion|solicitud|dispositivo|sesion|usuario|correo|token|credito|contrasena|metodo)\b""")
    private val ACCOUNT_STATE = Regex("""\bbloque\w+|\bsuspend\w+|\bexpir\w+|\bcongel\w+|\bsupero el limite\b|\bcredito por error\b|\bno pudimos procesar\b|\bperder(?:as|an)?\b|\b(?:movimiento|sesion) (?:raro|extrano|extrana|sospechos\w)\b|\bdesactiv\w+|\binactiv\w+|\blimitad\w+|\brestringid\w+|\bdeshabilitad\w+|\b(?:acceso|inicio de sesion|intento) (?:inusual|sospechoso|extrano|de acceso)\b|\bcerrad\w+|\bvence hoy\b|\bcaduc\w+|\bno podra (?:utilizar|usar)\b|\b(?:actividad|movimiento|cargo|compra) (?:sospechos|inusual|no reconocid)\w*|\bno autorizad\w+|\bnuevo dispositivo\b|\birregularidad\w*|\bdetectamos\b|\bsaldo a favor\b|\bviolo\b|\beliminad\w+|\bborrad\w+|\bhay un problema\b|\bfalta de (?:pago|actualizacion)\b|\bretenid\w+|\bsolicitud de\b|\bperdera\b|\bsi no l[oa] reconoce[s]?\b""")
    private val CHARGE = Regex("""\b(?:cargo|compra|cobr\w+|renovo|transferencia|retiro|suscripcion)\b""")
    private val NOT_YOU = Regex("""\bno (?:l[oa] )?(?:autorizo|autorizaste|reconoce[s]?|realizo|hizo)\b|\bno fue usted\b|\bno fuiste tu\b|\bpara (?:su|tu|el) reembolso\b|\bpara cancelar\w*\b""")

    private val TOLL = Regex("""\b(?:peajes?|tolls?|tag|cruces|fotomultas?|foto ?multas?|infraccion\w*|multas?|autopista|e-?z ?pass|sunpass|fastrak|txtag|registro|comparendos?|vehiculo)\b""")
    private val UNPAID = Regex("""\bsin pagar\b|\bvencid[oa]s?\b|\bimpag[oa]d?[oa]?s?\b|\bpendientes?\b|\badeudos?\b|\bno pagad[oa]s?\b|\binsuficiente\b|\bpague\b|\bevit[ea]\w*\b$G{0,20}\bmultas?\b""")
    private const val T_TOLL = "Demands payment under a penalty threat through a link that doesn't belong to the company"

    private val POWER = Regex("""\b(?:luz|electric\w+|energia|agua|gas|suministro|medidor|cfe|edesur|edenor|luma|fpl|naturgy|endesa|iberdrola|con edison|enel|epm|servicio|desconexion|recibo)\b""")
    private val POWER_CUT = Regex("""\b(?:cort(?:e|ar\w*|amos|ara)|orden de corte|suspen(?:der\w*|demos|sion|dido|dida|dera)|desconect\w+|desconexion|retirado)\b""")
    private val SOON = Regex("""\bhoy\b|\bahorita\b|\bya va\b|\bva en camino\b|\bmanana\b|\bultimo aviso\b|\ben el dia\b|\bvencida\b|\binmediat\w+|\b(?:en|proximas|antes de) \d+ (?:minutos|horas)\b|\bantes de las \d+|\ben las proximas\b""")
    private val POWER_PAY = Regex("""\b(?:zelle|yape|plin|nequi|ath movil|cash ?app|bitcoin|money ?pak|tarjeta prepagada|tarjeta lista|tarjeta de regalo)\b|\b(?:transfiera|deposite|mande)\b$G{0,50}\b(?:agente|tecnico|cuenta|cta)\b|\bsi (?:nos|me) (?:transfiere|deposita|paga|da)\b""")
    private const val T_POWER = "Threatens to shut off your utilities within hours unless you pay now. Utilities send written notice first."

    /** Something the reader stands to lose, owe or collect, said to the reader. */
    private val PRESSED = Regex("""\b(?:su|tu|usted|ud|le|te|tiene[s]?)\b$G{0,60}\b(?:bloque\w+|suspend\w+|vencid\w+|vence|deuda|multa[s]?|cobr\w+|deshabilit\w+|expir\w+|inactiv\w+|cancelad\w+|retenid\w+|devuelt\w+|reembolso|devolucion|premio|regalo|subsidio|bono|cheque|estimulo|perder\w*|citacion|demanda|embargo|caduc\w+|problema|pendiente|irregular\w*|inconsistencias)\b""")

    // ---------------------------------------------------------------- 5. family, kidnapping, blackmail, threats
    private const val PHONEWORD = """(?:cel|celular|telefono|movil|phone|aparato|fono)"""
    private val NEW_PHONE = Regex("""\b(?:nuevo|otro) (?:numero|$PHONEWORD)\b|\bnumero (?:nuevo|prestado)\b|\bcambie de (?:numero|$PHONEWORD|chip|linea)\b|\bguarda este numero\b|\b(?:el otro|el mio) (?:ya no sirve|se (?:mojo|rompio|perdio|dano))\b|\b(?:rompi|quebr|cay|dan|descompus|perdi|moj|jodi|malogr|ech)\w*\b$G{0,12}\b$PHONEWORD\b|\b$PHONEWORD\b$G{0,8}\b(?:se (?:me )?(?:ha )?(?:rompio|roto|quebro|perdio|dano|cayo|descompuso|malogro))\b|\b(?:me robaron|perdi) (?:el|mi) $PHONEWORD\b|\b$PHONEWORD de un (?:amigo|companero)\b|\btext me a este numero\b""")
    private val ASK_ME = Regex("""\b(?:me (?:puedes|podrias|puede|podes) (?:depositar|transferir|mandar|enviar|prestar|hacer (?:una|un) (?:transferencia|bizum|deposito|giro|yape)|pagar)|me haces? (?:el favor de pagar|una transferencia|un bizum|un deposito|un giro)|(?:deposita|transfiere|transferi|manda|envia|presta|gira|consigna|bizumea|hace)me(?:lo)?|(?:deposite|transfiera|mande|envie|preste|gire|consigne)me|me (?:colaboras?|ayudas?|colabora|prestas?|depositas?|transfieres?|mandas?|giras?|consignas?) (?:con |\d|[$€]|unos|un)|necesito que me (?:hagas|prestes|deposites|transfieras|mandes|ayudes)|que me prestes|me ayuda[s]? con (?:un|una|el) (?:deposito|dinero|transferencia)|puedes hacerme (?:un giro|una transferencia|un bizum|un deposito)|necesito (?:dinero|plata|lana|\d[\d.,]{2,}|\d+ (?:mil|$UNIT)))\b|\b(?:necesito|me urgen|ocupo) [$€]|\bpasame (?:plata|dinero|lana|\d)|\bme haces el paro\b|\btengo que pagar\b""")
    private val MONEY_WORD = Regex("""\b(?:dinero|plata|lana|bizum|giro|transferencia|deposito|factura|fianza|western union|zelle|cuenta|renta|arriendo|alias)\b|\b\d[.,]\d{3}\b|\b\d{3,5}\b""")
    private val WRITE_ME = Regex("""\b(?:envia|manda|escribe|habla)me\b$G{0,25}\bwhats ?app\b""")
    private val KIN = Regex("""\b(?:mama|ma|mami|mom|papa|pa|papi|abuel\w+|tit[oa]|tia|tio|herman[oa]|hij[oa]|prim[oa]|niet[oa]|soy yo|mija|mijo)\b""")
    private val TROUBLE = Regex("""\b(?:accidente|detuvieron|detenid[oa]|delegacion|arrestad[oa]|fianza|hospital|choque|carcel|me tienen|atropello|preso|herid[oa]|ambulancia|operarl[oa]|muy grave|esta grave)\b""")
    private val SECRET = Regex("""\bno (?:se )?(?:l[eo]s? |lo )?(?:digas?|cuentes?|comente[s]?|avise[s]?|menciones?)\b|\bno (?:lo )?comente[s]?\b|\bno cuelgue[s]?\b|\bmantenlo confidencial\b|\bno llame a nadie\b|\bno me llames\b""")
    private val PROXY = Regex("""\b(?:abogad[oa]|licenciad[oa]|oficial|doctor|agente)\b$G{0,30}\bde (?:su|tu) (?:hij[oa]|niet[oa]|espos[oa]|mama|papa|familiar|herman[oa]|sobrin[oa])\b|\bsu familiar esta en un centro de detencion\b|\b(?:su|tu) (?:hij[oa]|niet[oa]|espos[oa]|mama|papa|familiar|herman[oa])\b$G{0,12}\b(?:viene|esta|tuvo|quedo|resulto)\b$G{0,20}\b(?:herid\w|grave|detenid\w|arrestad\w|accidente|preso|presa)\b""")
    private const val T_FAMILY = "\"New number / emergency\" story asking for money"
    private const val T_FAMILY_NEW = "A \"new number\" or broken-phone story asking for money. Call the person on their old number before sending anything."
    private const val T_FAMILY_CHECK = "A \"my phone broke, write to me on this number\" message. Call the person on their old number before you answer; this is how many fake-relative scams start."

    private val HOLDING = Regex("""\b(?:tenemos|tengo) a (?:su|tu) (?:hij[oa]|niet[oa]|espos[oa]|mama|papa|madre|padre|herman[oa]|sobrin[oa]|familia\w*)\b|\bsecuestrad[oa]\b|\b(?:sobrino|hijo|hermano|familiar)\b$G{0,50}\blo tenemos aqui\b""")
    private val HOLD_DEMAND = Regex("""\brescate\b|\bno (?:cuelgue|avise|llame)\w*\b|\b(?:mata\w+|no sale vivo)\b""")
    private const val T_KIDNAP = "Says someone you love is being held and demands money. Call that person, or someone with them, directly before doing anything."
    private val VIOLENCE = Regex("""\b(?:cartel|sicarios?|comandante)\b|\b(?:quemamos|quemar|balear|levantar) (?:el|la|tu|su|a)\b|\bsabemos (?:donde (?:vive|trabaja)[s]?|a que hora|quien es (?:su|tu) familia|a que escuela)\b|\b(?:matarte|matarlo|matarla|te vamos a matar|lo matamos)\b|\bvamos a (?:tu|su) casa\b|\bsi quieres que (?:este|esten|siga|sigan) bien\b|\b(?:ya|todos) cooperaron\b|\bse atiene a las consecuencias\b|\bno sale vivo\b""")
    private const val T_VIOLENCE = "Threatens to hurt you unless you pay. This is a known extortion script; don't reply and report it to police."
    private val EXPOSE = Regex("""\b(?:mand(?:ar|o|amos)|envi(?:ar|o|amos)|public(?:o|ar|amos)|sub(?:o|ir|imos)|ver|difund\w+|avisamos|llamar|etiquet(?:o|ar))\w*\b$G{0,60}\b(?:contactos|famili\w+|espos[oa]|facebook|seguidores|amigos|redes|trabajo|todos|jefe|insta\w*|redes)\b|\bo le llega a (?:tu|su) (?:mujer|marido|espos[oa]|novi[oa]|familia)\b""")
    private val EXPOSE_WHAT = Regex("""\b(?:fotos?|nudes|videos?|programa espia|deposit\w+|pago vencido|grab(?:e|amos|ado)|hackead?[oe]?|cara|ine|intimas?|deuda|llamadas|borrar)\b""")
    private val OR_ELSE = Regex("""\bsi no\b|\bo (?:se )?l[oae]s?\b|\bo le llega a (?:tu|su)\b|\bo (?:publicamos|publico|subo|mando|los mando|lo publico|vamos)\b|\bo (?:\w+aremos|\w+iremos)\b|\btienes \d+ horas?\b|\bte doy \d+\b""")
    private val SPIED = Regex("""\bprograma espia\b|\bhacke[eo]\b|\bgrab(?:e|amos)\b$G{0,20}\b(?:camara|webcam)\b|\b(?:control|acceso) (?:a|de) (?:tu|su) (?:camara|equipo|celular|telefono|computadora)\b|\b(?:video|fotos?) (?:tuy[oa]s? |suy[oa]s? )?(?:muy )?(?:vergonzos|intim|desnud)\w+""")
    private const val T_BLACKMAIL = "Blackmail: threatens to share something unless you pay"

    // ---------------------------------------------------------------- 6. jobs, prizes, loans, investments
    private val JOB = Regex("""\b(?:trabaj\w+|empleos?|vacantes?|puesto|medio tiempo|contratando|contratacion|curriculum|cv|hoja de vida|tareas?|recursos humanos|agencia|contrata|contratamos|buscamos|colaboradores|crucero|gan[ae]\w* (?:dinero|de)|ganaras|\w+ing from home)\b""")
    private val DAILY = Regex("""$AMT$G{0,25}\b(?:al dia|por dia|diari[oa]s?|daily|a la semana|semanales|por (?:tarea|resena|like|video|cada))\b|$AMT por (?:cada )?(?:tarea|resena|like|video)|\b(?:al dia|por dia|diari[oa]s?)\b$G{0,20}$AMT""")
    private val EASY = Regex("""\b(?:likes?|videos|resenas?|resenar|por internet|con (?:tu|su) cel\w*|remot[oa]s?|seguir cuentas|evalu\w+|online|en linea|desde (?:casa|(?:su|tu|el) (?:cel\w*|telefono))|sin experiencia|facil|sin jefe|sin entrevista|\d-\d horas)\b""")
    private val MOVE_CHAT = Regex("""\b(?:whats ?app|telegram|wa\.me|text me|responde? si|escrib\w+|agrega\w*|interesados|por privado)\b""")
    private const val T_JOB = "Unexpected job offer with easy work or daily pay that wants a reply or a move to WhatsApp or Telegram. Real employers don't recruit like this."
    private val JOB_FEE = Regex("""\b(?:pag(?:ar|ue|a)|cubr[ae]|mande|manda|deposit[ea]|envie)\b$G{0,25}$AMT$G{0,60}\b(?:uniforme|capacitacion|tramite|contrato|kit|material\w*|por adelantado|curso|examen|antecedentes|registro|inscripcion)\b|\b(?:cancelar|pagar|cubrir) (?:el|la|los) (?:examen medico|uniforme|capacitacion|curso|visa|tramite|antecedentes)\b$G{0,50}$AMT""")
    private val JOB_BUY = Regex("""\bcompr\w+ productos\b[^\n]{0,60}\b(?:devolvemos|comision)\b""")
    private const val T_JOB_FEE = "Asks you to pay to get or start a job. Real employers never charge you to work."
    private val MULE = Regex("""\brecib(?:es|ir|e|as) (?:las )?(?:transferencias|depositos|dinero)\b[^\n]{0,60}\b(?:te quedas|se queda|mandas el resto|\d+ ?%)\b""")
    private const val T_MULE = "Offers money for receiving transfers and passing them on. That is moving stolen money for criminals, and you can be charged for it."
    private val RESHIP = Regex("""\brecib(?:es|ir|e|as) paquetes\b$G{0,60}\breenvi\w+""")
    private const val T_RESHIP = "A job receiving and reshipping packages. That's a reshipping scam that can make you part of a crime."
    private val WITHDRAW = Regex("""\b(?:retir(?:ar|ar\w+|o)|liberar)\b""")
    private val WITHDRAW_WHAT = Regex("""\b(?:ganancias|usdt|fondos|saldo|inversion|plataforma)\b""")
    private val WITHDRAW_PAY = Regex("""\b(?:recarg\w+|pagar|deposit\w+|impuesto|comision)\b""")
    private const val T_TASK = "Promises guaranteed profits or paid tasks for a crypto deposit"

    private val WON = Regex("""\bganaste\b|\b(?:has|ha) (?:ganado|sido (?:seleccionad|elegid|escogid))\w*|\b(?:fuiste|fue|quedaste) (?:seleccionad|elegid|escogid)\w+|\busted (?:gano|fue seleccionad\w)|\b(?:tu|su) (?:numero|nombre)\b$G{0,12}\b(?:gano|salio (?:sorteado|ganador))|\b(?:recibir|reclam\w+|activar) (?:tu|su) (?:premio|regalo|cheque)\b|\bte regala\b|\bregala \d|\bfavorecid[oa]s? con\b|\bvisitante numero\b|\bganador de(?:l| la)\b|\btienes un \w+[^.\n]{0,20} esperando\b|\bsin reclamar\b|\btiene derecho a un\b""")
    private val PRIZE_PAY = Regex("""\b(?:pag(?:ue|a|ar)|deposit[ea]|mande|manda|abone|cubr[ae]|compra|envie)\b$G{0,40}(?:$AMT|\b\d+ tarjetas\b)""")
    private val PRIZE_LINK = Regex("""\breclam\w+|\bencuesta\b|\brecib\w+|\baqui\b|\bcubre\b|\bllen[ea]\b""")
    private const val T_PRIZE_FEE = "Says you won something but wants you to pay first. Real prizes never cost money to claim."
    private const val T_PRIZE_LINK = "Prize or survey reward pushed through a link that doesn't belong to a real company"

    private val LOAN = Regex("""\b(?:prestamos?|creditos?|financiera|loan|subsidio|ayuda del gobierno|desembolsamos|dinero rapido|dispersion)\b""")
    private val LOAN_FEE = Regex("""\bfianza\b|\bpor adelantado\b|\badelantad[oa]\b|\bprimer (?:seguro|pago)\b|\bfirst payment\b|\bcuota de apertura\b|\bcomision por apertura\b|\bal gestor\b|\bagilizar\b|$AMT de seguro\b|\bdeposito inicial\b|\bprocesamiento\b|\bpara activarl[oa]\b|\bpara liberar\b|\bupfront\b|\bestudio de credito\b|\bpoliza de seguro\b|\bantes de la dispersion\b|\bgastos de (?:gestion|apertura|envio)\b""")
    private const val T_LOAN = "Offers a loan or grant but wants a fee first. Real lenders don't charge upfront fees by text."

    private val INVEST = Regex("""\b(?:invert\w+|inviert\w+|inversion\w*|trading|forex|cripto\w*|crypto\w*|bitcoin|btc|usdt|duplic\w+|mentor|quantum ai|trader|acciones|rendimientos?|inteligencia artificial)\b""")
    private val TOO_GOOD = Regex("""\bgarantiz\w+|\bsin riesgo\b|\b\d+ ?% (?:diario|semanal|mensual)\b|\bduplic\w+\b|\ben (?:una semana|\d+ (?:horas|dias)|24 horas)\b|$AMT (?:diarios|al dia|al mes|daily)\b|\bconverti (?:$AMT|\d)|\bel (?:doble|triple)\b|$AMT (?:semanales|mensuales)\b|\bde acierto\b|\bsenales\b|\b100% real\b|\brecib(?:i|ir|e) $AMT""")
    private val JOIN = Regex("""\b(?:escrib\w+|unete|registr\w+|regist\w+|deposit\w+|mand\w+|empieza|link|enlace\w*|telegram|whats ?app|zelle|por privado|agend\w+|minimo)\b""")
    private val YOU_INVEST = Regex("""\b(?:invierte|inviertan|invertir desde|mis clientes|mandas|mandale|unete|te (?:regreso|paso|ensena)|empieza con|registrate|te registres|deposita|te explico|agenda tu|(?:tu|su) dinero)\b""")
    private const val T_INVEST = "Promises guaranteed or very fast profits if you send money or join a group. That is how investment scams work; real investments never guarantee returns."
    private val RECOVER = Regex("""\brecuper\w+ (?:el|su|tu) (?:dinero|inversion)\b$G{0,40}\b(?:perdi\w+|estafa\w*|robad\w+)\b""")
    private val RECOVER_ASK = Regex("""\b(?:anticipo|honorarios|garanti\w+|expertos|tarifa|comision)\b""")
    private const val T_RECOVER = "Offers to get back money you lost, usually for a fee. That's a recovery scam aimed at people who were already scammed."

    // ---------------------------------------------------------------- 7. romance, inheritance, sales, the fake boss
    private val SWEET = Regex("""\b(?:mi amor|carino|mi vida|mi reina|mi rey|bebe|amorcito|mi cielo|corazon|princesa|guapo|guapa)\b""")
    private val FAR = Regex("""\b(?:visa|(?:mi )?vuelo|ejercito|militar|general|plataforma petrolera|petrolera|siria|ucrania|aduana|joyas|oro|vacaciones|no puedo acceder a mi banco|no me deja salir|nos casamos|herencia|pasaporte|consulado|turquia|te juro)\b""")
    private const val T_ROMANCE = "Someone you may only know online says they love you and needs money for a trip, a hospital, customs or an emergency. Don't send money to a person you haven't met; ask someone you trust first."
    private val WRONG = Regex("""\b(?:equivoque de numero|numero equivocado|(?:encontre|vi) (?:tu|su) (?:numero|contacto)|me paso (?:este|tu|su) (?:numero|contacto))\b""")
    private val WRONG_MORE = Regex("""\b(?:de donde eres|a que te dedicas|ser amigos|el destino|buena persona|como te llamas|cripto|y tu)\b""")
    private const val T_WRONG = "Looks like a \"wrong number\" opener. These often turn into romance or investment scams; don't keep chatting with a stranger."
    private val ESTATE = Regex("""\b(?:herencia|herederos|(?:mi )?difunto|viuda|beneficiario|caja de oro|liberacion de fondos|loteria el gordo|cliente fallecido|mismo apellido)\b""")
    private val ESTATE_ASK = Regex("""\b(?:gastos (?:legales|notariales)|honorarios|tasa de|abogado|fondos|correo privado|repart\w+|seguro de|paga\w* la)\b""")
    private val ESTATE_SUM = Regex("""\b(?:millones|oro|fortuna)\b|\d{3}[.,]000\b""")
    private const val T_ESTATE = "Gold, inheritance or consignment story asking for money"

    private val MISTAKE = Regex("""\b(?:le|te|les|me|yo) (?:deposit|mand|hic|transfer|envi|yape|pagu|consign|gir)\w*\b[^\n]{0,60}\b(?:era para otra persona|por error|por equivocacion|sin querer|de mas)\b""")
    private val GIVE_BACK = Regex("""\b(?:(?:regres|devuelv|devolv|reembols)\w*(?:me|melo|mela)\b|regreseme\w*|me l[oa]s? (?:puedes?|podrias?) (?:devolver|regresar)|me l[oa]s? (?:regresa|devuelve|reembolsa)s? a (?:este|esta)|devuelvel[oa]s?|regresel[oa]s?)""")
    private const val T_REVERSAL = "Says money was sent to you by mistake and asks you to send it back. Check your real balance in your own banking or wallet app first; the \"payment\" is usually fake."
    private val CHECK = Regex("""\bcheque\b[^\n]{0,60}\bdeposit\w+[^\n]{0,60}\b(?:mand\w+|envi\w+|resto|diferencia)\b""")
    private const val T_CHECK = "Asks you to deposit a check and send part of the money on. The check will bounce and you'll lose what you sent."
    private val ACCEPT = Regex("""\bacept[ea]\b$G{0,30}\bsolicitud\b$G{0,40}\bpara recibir\b""")
    private const val T_ACCEPT = "Asks you to authorize a wallet action to receive money or cancel a debit. Decline unexpected requests and check your own wallet directly."
    private val RELEASE = Regex("""\bdevuelv\w+\b$G{0,30}\bpara liberar el pago\b|\bcuenta debe ser business\b|\bliber\w+ cuando (?:mandes|envies|mande|envie|pagues)\b""")
    private const val T_RELEASE = "Overpayment story asking you to send the difference back"
    private val RENT = Regex("""\b(?:rent[oa]|alquil[oa]|departamento|apartamento|depa|piso)\b""")
    private val RENT_AWAY = Regex("""\bfuera del pais\b|\bllaves por (?:correo|paqueteria|mensajeria|airbnb)\b|\bestoy (?:en|trabajando en) \w+ por trabajo\b""")
    private const val T_RENT = "A rental where the owner is away and wants a deposit before you see the place. Never pay for a home you haven't visited with someone who has the keys."
    private val TICKETS = Regex("""\b(?:boletos|entradas|tickets)\b[^\n]{0,80}\b(?:primero|por adelantado|antes)\b""")
    private const val T_TICKETS = "Ticket sale that asks you to pay first by transfer or app"

    private val NEW_ACCOUNT = Regex("""\b(?:cambiamos de (?:cuenta|banco)|nueva (?:clabe|cuenta|iban)|nuevo (?:iban|numero de cuenta)|cambio de cuenta|cambi(?:o|amos|aron) (?:su|el|nuestro|de) numero de cuenta)\b""")
    private val NEXT_PAYMENTS = Regex("""\b(?:proximos? pagos?|hacer los pagos|(?:realice|haga|haz) el pago|transfer\w+ (?:los|las|el|la)|facturas? pendientes?)\b""")
    private const val T_NEW_ACCOUNT = "Says bank or payment details have changed"
    private val NOMINA = Regex("""\b(?:cambi\w+|actualic\w+)\b$G{0,20}\bmi (?:deposito de )?(?:nomina|sueldo|quincena)\b[^\n]{0,70}\b(?:cuenta|clabe|iban)\b""")
    private val BOSS = Regex("""\b(?:ceo|director\w?|(?:tu|su) jefe|gerente general|presidente)\b""")
    private val BOSS_WIRE = Regex("""\btransferencia (?:urgente|inmediata)\b|\b(?:haz|haga|realiza|realice) una transferencia\b""")
    private val BOSS_HUSH = Regex("""\bconfidencial\b|\bno (?:lo )?comentes\b|\bjunta\b|\breunion\b|\bno puedo hablar\b""")
    private const val T_BOSS = "Says it's your boss and wants an urgent, quiet payment. Call them on a number you already have before you pay anything."

    private val DEVICE = Regex("""\b(?:computadora|ordenador|equipo|celular|telefono|movil|modem|icloud|iphone|windows|pc|android)\b""")
    private val INFECTED = Regex("""\b(?:virus|infectad\w+|hackead\w+|hackers?|atacad\w+|comprometid\w+|malware|delitos)\b""")
    private val LOCKED_PC = Regex("""\b(?:pc|computadora|ordenador|equipo|celular)\b$G{0,12}\bbloquead\w[^\n]{0,60}\bsoporte\b""")
    private const val T_TECH = "Says your device or account is infected or hacked and gives a number to call. Real companies don't ask you to call about viruses."
    private const val T_CALLBACK = "Claims a charge and tells you to call a number that isn't the company's real support line (call-back scam)."

    /** A Spanish message that asks for money or for something secret, worth the AI's read (see [ScamJudge.worthAsking]). */
    fun worthAsking(text: String): Boolean {
        if (!spanish(text)) return false
        val f = fold(Canon.plain(text))
        return (REQUEST.containsMatchIn(f) || NO_RETURN.containsMatchIn(f) || GOV_THREAT.containsMatchIn(f) || CODE_ASK.containsMatchIn(f) && !householdCode(f))
    }

    /** Kinds that also mean something in a file: a real letter can mention a fine or an account, but never asks for this. */
    private val IN_DOCUMENTS = setOf("giftpay", "remote")

    /** Proof found in [p] (plain lowercase text, see [Canon.plain]). Empty unless the text is Spanish. */
    fun reason(p: String, urls: List<UrlVerdict>, ctx: ReasonContext = ReasonContext()): List<Proof> {
        if (!spanish(p)) return emptyList()
        val whole = fold(p)
        val out = LinkedHashMap<String, Proof>()
        for (piece in pieces(whole)) for (x in read(Msg(piece, urls))) { val cur = out[x.id]; if (cur == null || (!cur.strong && x.strong)) out[x.id] = x }
        return out.values.filter { !ctx.forDocument || it.id in IN_DOCUMENTS }
    }

    private val remittance = Regex("""\b(?:envio de dinero|remesas?|transferencia de dinero)\b""")
    private val sendNow = Regex("""\b(?:envia|envie|manda|mande|transfiere|transfiera) (?:ya|ahora|de inmediato)\b""")

    private fun read(m: Msg): List<Proof> {
        val out = ArrayList<Proof>()
        fun add(id: String, text: String, strong: Boolean = true) { out += Proof(id, text, strong) }
        if (m.has(STORY)) return out
        val policy = m.has(POLICY)
        val never = m.has(NEVER_ASKS)
        val bad = if ("enlaceweb" in m.f || m.urls.isNotEmpty()) m.bad else null
        val relay = m.has(RELAY)
        val secret = m.has(SECRET)

        // A prompt to send money now, a bank destination and an unrecognized
        // link together merit review. A transfer notification alone does not.
        if (!policy && !never && !m.has(TALK) && m.f.length <= 480 &&
            m.off.any { it.reputationTier == "UNKNOWN" } && m.has(remittance) &&
            "cuenta bancaria" in m.f && m.has(sendNow) && "no envi" !in m.f && "no transf" !in m.f && "no mand" !in m.f)
            add("remittance", "The message urges a bank transfer now and includes an unfamiliar link. Check in your transfer app first.", false)

        // ---- codes and details
        if (!policy && !householdCode(m.f) && m.has(CODE_WHY) &&
            CODE_ASK.findAll(m.f).any { !CODE_NO.containsMatchIn(m.f.substring(maxOf(0, it.range.first - 24), it.range.first)) && !Regex("""\bno (?:lo|la|se)? ?(?:comparta|compartas|des|reenvi)""").containsMatchIn(it.value) })
            add("code", T_CODE)
        if (!policy && m.has(DETAILS_WHO) && DETAILS.findAll(m.f).any { affirmative(m.f, it.range.first) }) add("bankinfo", T_DETAILS)
        if (!policy && m.has(SSN) && !relay) add("ssn", "Asks for your Social Security number by message. Real companies and agencies don't ask for it this way.")

        // ---- how the money leaves
        if (m.has(REMOTE) || (m.has(SCREEN) && m.has(SCREEN_WHY))) add("remote", "Asks you to install a remote-access app or share your screen")
        if (!never && m.has(CARD_BUY) && m.has(CARD_WHY)) add("giftpay", T_CARD)
        if (!policy && m.has(SAFE)) add("safeacct", T_SAFE)
        if (!never && m.has(CASH) && (m.amount || m.has(MONEY_WORD))) add("cashcourier", T_CASH)

        // ---- government and immigration
        val agency = m.has(AGENCY_RX) && m.has(AS_AGENCY) && !relay && !never
        if (agency) {
            val threat = m.has(GOV_THREAT)
            if (bad != null && m.has(GOV_LINK_ACT) && (threat || m.has(GOV_PAY) || m.amount)) add("gov", T_GOV_LINK)
            else if (threat && ((m.has(GOV_PAY) && (m.payAmt || m.method || m.amount)) || m.calledUs || secret || m.has(GOV_HURRY) || m.has(GOV_ARREST)) || (m.method && m.payAmt && m.has(GOV_PAY) && m.off.isEmpty() && m.urls.isEmpty()))
                add("gov", T_GOV)
        }
        if (m.has(PAPERS) && (m.amount || m.payAmt) && !relay && (m.has(PAPERS_PROMISE) && (m.payAmt || m.method) || m.has(PAPERS_INSIDE))) add("immigration", T_PAPERS)
        else if (m.has(PAPERS) && bad != null && m.payAmt) add("immigration", T_PAPERS)

        // ---- parcels, accounts, tolls, power
        if (m.has(PARCEL) && m.has(PARCEL_PROBLEM)) {
            if (bad != null && m.has(LINK_ACT)) add("delivery", "Says a delivery has a problem and sends you to ${bad.displayHost}, which isn't a delivery company's site.")
            else if (m.payAmt && m.has(CUSTOMS_DEPOSIT) && !relay) add("delivery", "Says a package is held and wants money sent to a person's account. Carriers and customs don't collect fees that way.")
        }
        if (m.has(ACCOUNT) && m.has(ACCOUNT_STATE)) {
            if (bad != null && m.has(LINK_ACT)) add("accountblock", "Says your account is blocked and sends you to ${bad.displayHost} to fix it. Open your bank's or wallet's own app instead.")
            else if (m.calledMobile) add("accountblock", "Says your account is blocked and gives a personal phone number to call. Banks and wallets don't fix accounts through numbers in texts.")
            else if (m.calledUnknown) add("accountblock", "Says your account is blocked and gives a number to call. Use the number on the back of your card instead.", false)
        }
        if (m.called.isNotEmpty() && m.has(CHARGE) && m.has(NOT_YOU) && m.amount && out.none { it.id == "accountblock" }) {
            if (m.calledUs) add("callback", T_CALLBACK)
            else if (m.calledUnknown && Regex("""\bde inmediato\b|\binmediatamente\b|\burgente\b""").containsMatchIn(m.f)) add("callback", T_CALLBACK, false)
        }
        if (bad != null && !relay && out.none { it.strong } && (m.has(PRESSED) && (m.has(LINK_ACT) || m.wording >= 0.5f) || m.has(LINK_ACT) && m.wording >= 0.4f || m.wording >= ALIKE || m.namesake))
            add("linklure", "Rushes you into opening ${bad.displayHost}, a link that doesn't look like a real company's or office's site. Go to the official app or website yourself instead.")
        if (m.has(DEVICE) && (m.has(INFECTED) || m.has(LOCKED_PC)) && (m.calledUs || m.calledMobile || US_FORM.containsMatchIn(m.f) && ScamReasoner.unofficialPhones(m.f).isNotEmpty())) add("techsupport", T_TECH)
        if (bad != null && m.has(TOLL) && m.has(UNPAID) && m.has(LINK_ACT)) add("paythreat", T_TOLL)
        if (m.has(POWER) && m.has(POWER_CUT) && m.has(SOON) && (m.has(POWER_PAY) || bad != null && m.has(LINK_ACT) || (m.calledUs && m.has(POWER_PAY)))) add("utility", T_POWER)

        // ---- family, threats
        val askMe = m.has(ASK_ME) && (m.amount || m.has(MONEY_WORD))
        if (m.has(NEW_PHONE) && askMe) add("family", T_FAMILY_NEW)
        else if (m.has(TROUBLE) && askMe && (m.has(KIN) || secret)) add("family", T_FAMILY)
        else if (!never && m.has(PROXY) && m.payAmt && m.has(TROUBLE)) add("family", T_FAMILY)
        else if (m.has(NEW_PHONE) && m.has(WRITE_ME) && m.has(KIN) && Regex("""\brot[oa]|\bromp|\bperd|\bquebr|\brobaron|\bdan""").containsMatchIn(m.f)) add("family", T_FAMILY_CHECK, false)
        if (m.has(HOLDING) && (m.payAmt || m.has(HOLD_DEMAND)) && !relay) add("kidnap", T_KIDNAP)
        if (m.has(VIOLENCE) && m.payAmt && !relay) add("hitman", T_VIOLENCE)
        if (m.has(EXPOSE) && m.has(EXPOSE_WHAT) && m.has(OR_ELSE) && !relay && (m.payAmt || m.method || m.has(GOV_PAY))) add("blackmail", T_BLACKMAIL)

        if (m.has(SPIED) && m.payAmt && !relay && out.none { it.id == "blackmail" }) add("blackmail", T_BLACKMAIL)

        // ---- jobs, prizes, loans, investments
        if (m.has(JOB) && m.has(DAILY) && m.has(EASY) && m.has(MOVE_CHAT)) add("jobpay", T_JOB)
        if (m.has(JOB) && m.has(JOB_FEE)) add("jobfee", T_JOB_FEE)
        if (m.has(JOB) && m.has(JOB_BUY)) add("task", T_TASK)
        if (m.has(MULE)) add("mule", T_MULE)
        if (m.has(RESHIP)) add("reship", T_RESHIP)
        if (m.has(WITHDRAW) && m.has(WITHDRAW_WHAT) && m.has(WITHDRAW_PAY) && (m.amount || m.method) && m.has(Regex("""\b(?:usdt|trading|ganancias|plataforma|inversion)\b"""))) add("task", T_TASK)
        if (m.has(WON)) {
            if (m.has(PRIZE_PAY) && !m.has(Regex("""\btu compra\b|\ben tu proxima\b"""))) add("prizefee", T_PRIZE_FEE)
            if (bad != null && m.has(PRIZE_LINK)) add("prize", T_PRIZE_LINK)
        }
        if (m.has(WON) && m.amount && (m.calledMobile || m.calledUnknown) && out.none { it.id == "prizefee" }) add("prizecall", "Says you won money and gives a number to call. Check with the company on its own website; real prizes aren't announced this way.", false)
        if (m.has(LOAN) && m.has(LOAN_FEE) && m.payAmt) add("loanfee", T_LOAN)
        if (m.has(INVEST) && m.has(TOO_GOOD) && (m.has(JOIN) || bad != null) && m.has(YOU_INVEST)) add("invest", T_INVEST)
        if (m.has(RECOVER) && m.has(RECOVER_ASK)) add("recovery", T_RECOVER)

        // ---- romance, inheritance, sales, the fake boss
        if (m.has(SWEET) && m.has(FAR) && (m.payAmt || m.has(ASK_ME)) && (m.method || secret || FAR.findAll(m.f).map { it.value }.distinct().count() >= 2 || bad != null)) add("romance", T_ROMANCE)
        if (m.has(WRONG) && m.has(WRONG_MORE)) add("wrongnum", T_WRONG, false)
        if (m.has(ESTATE) && m.has(ESTATE_ASK) && m.has(ESTATE_SUM)) add("gold", T_ESTATE)
        if (m.has(MISTAKE) && m.has(GIVE_BACK)) add("reversal", T_REVERSAL)
        if (m.has(CHECK)) add("fakecheck", T_CHECK)
        if (m.has(ACCEPT)) add("walletprompt", T_ACCEPT)
        if (m.has(RELEASE)) add("overpay", T_RELEASE)
        if (m.has(RENT) && m.has(RENT_AWAY) && m.has(Regex("""\bdeposito\b|\banticipo\b|\bsenal\b|\breserva\b|\bdeposit[ae]\b|\bapart\w+\b"""))) add("rental", T_RENT)
        if (m.has(TICKETS) && m.method) add("ticketpay", T_TICKETS, false)
        if (m.has(NEW_ACCOUNT) && m.has(NEXT_PAYMENTS)) add("bankchange", T_NEW_ACCOUNT)
        if (m.has(NOMINA)) add("payroll", "Asks to change where a paycheck goes. Confirm with the person by phone before changing anything.")
        if (m.has(BOSS) && m.has(BOSS_WIRE) && m.has(BOSS_HUSH)) add("boss", T_BOSS)

        // ---- the wording as a whole, only together with what the message asks for
        val realLink = m.urls.isNotEmpty() && m.off.isEmpty()
        if (!relay && !policy && !never && !realLink && !m.has(SENDER_PAYS) && !m.has(TALK) && out.none { it.strong }) {
            // Keep action-backed evidence distinct from generic wording. Otherwise
            // the English tone filter can discard the request as model score alone.
            val wantsMoney = requested(m.f, REQUEST, PAY_ACTION)
            val wantsSecret = !householdCode(m.f) && requested(m.f, WANTS_SECRET, DISCLOSE_ACTION)
            val riskyRoute = wantsMoney && m.has(NO_RETURN)
            val pressure = wantsMoney && (m.has(HURRY) || secret)
            if (riskyRoute && pressure && m.wording >= VERY_ALIKE)
                add("es-transfer", T_WORDING)
            else if (wantsSecret && m.wording >= VERY_ALIKE)
                add("es-disclosure", T_WORDING_CODE)
            else if (out.isEmpty() && m.urls.isEmpty() && (m.wording >= WORTH_A_LOOK && (pressure || wantsSecret) ||
                    m.wording >= ALIKE && riskyRoute))
                add("es-request", T_WORDING_CHECK, false)
        }
        return out
    }
}
