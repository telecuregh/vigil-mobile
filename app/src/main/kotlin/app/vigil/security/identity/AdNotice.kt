package app.vigil.security.identity

import okhttp3.HttpUrl.Companion.toHttpUrlOrNull
import org.jsoup.nodes.Document

/** The text of a notice is evidence about a policy, never a reading of an account switch. */
internal object AdNotice {
    enum class Risk(val title: String) {
        UNKNOWN("Notice unavailable"), NONE("No clear ad or sale wording found"),
        SHARING("Notice mentions sharing data"), ADS("Notice mentions targeted ads"),
        AD_SHARING("Notice mentions sharing for ads"), SALE_CHOICE("Notice offers a data sale opt-out"),
        SALE("Notice mentions selling data"),
        DEFAULT_ADS("Notice describes ads on by default"),
        DEFAULT_SHARE("Notice describes sharing on by default"), DEFAULT_SALE("Notice describes sale on by default")
    }
    // Match the object of the verb. A product sale elsewhere in a disclosure isn't a data sale.
    private const val DATA = """(?:(?:your |my |our )?personal (?:information|data)|(?:your|my) (?:data|information|activity|identifiers)|advertising identifiers)"""
    private const val ADS = """(?:personali[sz]ed ads|personali[sz]ed advertising|targeted (?:ads|advertising)|interest[- ]based ads|ad personali[sz]ation|cross[- ]context behavio[u]?ral advertising)"""
    private const val ACTOR = """(?:we|our (?:company|partners)) (?:may |sometimes |also |do |can |will |have )?"""
    private const val RECIPIENT = """(?: (?:to|with) (?:third parties|advertisers|advertising partners|our partners))?"""
    private val sale = Regex("""\b(?:$ACTOR(?:sell|sold) $DATA|$DATA (?:is|are|may be) sold)\b""")
    private val sharing = Regex("""\b(?:$ACTOR(?:share|shared|sell or share) $DATA|$DATA (?:is|are|may be) shared)\b""")
    private val ads = Regex("""\b$ADS\b""")
    private val adRecipient = Regex("""\b(?:with (?:our )?(?:advertisers|advertising partners|ad networks)|for advertising(?: purposes)?)\b""")
    private val negated = Regex("""\b(?:not|never|no|don't|doesn't|won't|off|disabled|deactivated|only if|only with|unless|opt[ -]out of|whether|if you|consent required|for example|opted out|automatically excluded|without your consent|nunca|jamás|desactivad[oa]s?|deshabilitad[oa]s?|solo si|sólo si|si usted|si tú|por ejemplo)\b""")
    private val separate = Regex("""[;!?]|\b(?:but|however|whereas|although)\b""")

    // A default needs a single, positive subject and an explicit ON state in the same clause.
    // A joint “sale or sharing” switch cannot establish which practice is enabled.
    private const val ON = """(?:switched on|turned on|on|active|enabled|selected|allowed)"""
    private const val LINK = """(?: (?:is|are) | *[:–—-] *| )"""
    private const val SALE_CONTROL = """(?:(?:allow |enable )?(?:the )?(?:sale of|selling) $DATA|(?:allow us to )?sell $DATA|personal data sale)"""
    private const val SHARE_CONTROL = """(?:(?:the )?sharing (?:of )?$DATA|data sharing for advertising)"""
    private fun defaultControl(subject: String) = Regex(
        """(?:by default,? $subject$LINK$ON|$subject(?:$LINK$ON (?:by default|\(default\))| defaults? to $ON)|you are (?:automatically (?:enrolled in|opted in ?to)|opted in by default to) $subject)"""
    )
    private val saleControl = defaultControl(SALE_CONTROL)
    private val shareControl = defaultControl(SHARE_CONTROL)
    private val adControlOn = defaultControl("""(?:the )?$ADS(?: (?:setting|option|feature))?""")
    private fun defaultPractice(active: String, passive: String): Regex {
        val practice = """(?:we $active $DATA|$DATA (?:is|are) $passive)"""
        return Regex("""(?:by default,? $practice$RECIPIENT|$practice$RECIPIENT by default|$practice by default$RECIPIENT)""")
    }
    private val saleOn = defaultPractice("sell", "sold")
    private val shareOn = defaultPractice("share", "shared")

    private const val DATOS = """(?:(?:tus|sus|mis|los) )?(?:datos personales|información personal)"""
    private const val POR_DEFECTO = """(?:por defecto|de forma predeterminada|por omisión)"""
    private const val VENTA = """(?:vendemos $DATOS|se venden $DATOS|$DATOS se venden)"""
    private const val VENTA_ACTIVA = """(?:la )?venta de $DATOS(?: está | *: *)(?:activada|habilitada|permitida)"""
    private val ventaActiva = Regex("""(?:$POR_DEFECTO,? (?:$VENTA|$VENTA_ACTIVA)|(?:$VENTA|$VENTA_ACTIVA) $POR_DEFECTO)""")
    private val venta = Regex("""\b(?:(?:podemos vender|vendemos) $DATOS|$DATOS se venden|se venden $DATOS)\b""")
    private val comparte = Regex("""\b(?:compartimos|podemos compartir) $DATOS\b""")
    private val publicidad = Regex("""\b(?:publicidad (?:personalizada|dirigida)|anuncios personalizados|con anunciantes)\b""")
    private val opcionVenta = Regex("""^(?:puedes?|usted puede|tienes? derecho a) (?:oponerte a|oponerse a|rechazar|impedir) la venta de $DATOS\b""")
    private val spaces = Regex("""[\s\p{Z}]+""")
    private val saleChoice = Regex("""^(?:you (?:may|can|have (?:the|a) right to) )?opt[ -]out of (?:having $DATA sold|(?:the )?sale(?: (?:or|and) sharing)? of $DATA)\b""")
    private val nextDefault = Regex("""(?i)^this (?:setting|option|feature) is (?:turned on|on|enabled|active) by default(?:[.!]?$|,? but you can (?:turn|disable|opt))""")
    private val adControl = Regex("""(?i)^(?:you can (?:control|choose) whether (?:your (?:personal )?data is used|we use your (?:personal )?data) to personali[sz]e ads|(?:the )?(?:personali[sz]ed ads|ad personali[sz]ation|targeted advertising)(?: (?:setting|option|feature))? (?:allows|uses|lets|controls))\b""")
    private val changeInstructions = Regex(""",? (?:but you can (?:turn|disable|opt)|unless you opt out)\b""")
    private val ambiguousContext = Regex("""\b(?:notifications?|location|analytics|emails?|sale|sell|selling|sharing|off|disabled|not|never|only if)\b""")
    private val quotes = Regex("[“”\"]")
    private fun normalized(input: String) =
        input.lowercase().replace('’','\'').replace(quotes,"").replace(spaces," ").trim()

    // Keep both sentences as evidence. Never attach an unrelated switch to a nearby ad mention.
    fun defaultContext(previous: String, current: String): Boolean {
        if (previous.length !in 1..300 || current.length !in 1..300 || !current.startsWith("this ",true)) return false
        val prior = normalized(previous)
        return nextDefault.containsMatchIn(normalized(current)) && adControl.containsMatchIn(prior) &&
            !separate.containsMatchIn(prior) && !ambiguousContext.containsMatchIn(prior)
    }
    private val optOut = Regex("""(?i)^(?:do not sell(?: or share)?(?: my (?:data|personal (?:information|data)))?|your privacy choices|privacy choices|manage privacy settings|opt out of targeted advertising|ad preferences|manage ad preferences)$""")

    fun classify(sentence: String): Risk {
        val normalized = normalized(sentence)
        val parts = normalized.split(". ",limit=2)
        if (parts.size == 2 && defaultContext(parts[0],parts[1])) return Risk.DEFAULT_ADS
        if (normalized.isBlank() || '?' in normalized || '¿' in normalized) return Risk.NONE
        if (saleChoice.containsMatchIn(normalized) || opcionVenta.containsMatchIn(normalized))
            return Risk.SALE_CHOICE
        val s = changeInstructions.find(normalized)?.let { normalized.take(it.range.first) }
            ?.trimEnd() ?: normalized.trimEnd('.', '!')
        if (negated.containsMatchIn(s)) return Risk.NONE
        if (s.length <= 320) {
            when {
                saleOn.matches(s) || saleControl.matches(s) || ventaActiva.matches(s) -> return Risk.DEFAULT_SALE
                shareOn.matches(s) || shareControl.matches(s) -> return Risk.DEFAULT_SHARE
                adControlOn.matches(s) -> return Risk.DEFAULT_ADS
            }
        }
        val disclosure = sharing.containsMatchIn(s) || comparte.containsMatchIn(s)
        val advertising = ads.containsMatchIn(s) || publicidad.containsMatchIn(s)
        return when {
            sale.containsMatchIn(s) || venta.containsMatchIn(s) -> Risk.SALE
            disclosure && (advertising || adRecipient.containsMatchIn(s)) -> Risk.AD_SHARING
            advertising -> Risk.ADS
            disclosure -> Risk.SHARING
            else -> Risk.NONE
        }
    }

    fun strongest(hits: List<AppNotice.Finding>): Pair<Risk,String> =
        hits.asSequence().map { classify(it.wording) to it.wording }
            .filter { it.first > Risk.NONE }.maxByOrNull { it.first } ?: (Risk.NONE to "")

    /** Keep sale evidence visible even when a separate ad default ranks higher in the full notice. */
    fun sales(hits: List<AppNotice.Finding>): Pair<Risk, String>? =
        hits.asSequence().map { classify(it.wording) to it.wording }
            .filter { it.first == Risk.DEFAULT_SALE || it.first == Risk.SALE || it.first == Risk.SALE_CHOICE }
            .maxByOrNull { it.first }

    /** Only fixed provider URLs or same-origin public links found in the official notice. */
    fun provider(pkg: String): String? = when {
        pkg == AppNotice.TLIFE -> "https://www.t-mobile.com/privacy-center/dashboard"
        pkg == "com.vzw.hss.myverizon" -> "https://www.verizon.com/privacy/your-privacy-choices"
        AdSignals.googleAccount(pkg) -> "https://myadcenter.google.com/"
        else -> null
    }
    fun choice(document: Document, source: String): String? {
        val from = source.toHttpUrlOrNull() ?: return null
        if (!from.isHttps || from.port != 443) return null
        for (link in document.select("a[href]").take(400)) {
            if (!optOut.matches(link.text().trim())) continue
            val to = from.resolve(link.attr("href")) ?: continue
            if (to.isHttps && to.host == from.host && to.port == from.port && to.username.isEmpty() &&
                to.password.isEmpty() && to.query == null && to.toString().length <= 400 &&
                to != from && to.encodedPath != "/" && to.fragment != "" &&
                !Regex("""(?i)/(?:logout|delete|unsubscribe|confirm|submit|redirect|revoke)(?:/|$)""").containsMatchIn(to.encodedPath))
                return to.toString()
        }
        return null
    }
}
