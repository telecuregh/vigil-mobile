package app.vigil.security.receipt

import app.vigil.security.ml.AfricaMoney
import java.util.Currency

/** Evidence in a message, never a provider acknowledgement. Keep amounts in the sender's notation. */
internal object ReceiptSignals {
    private const val NUMBER = """\p{Nd}{1,16}(?:[ .,'’\u00a0\u202f٬٫]\p{Nd}{1,3}){0,5}"""
    private val codes = Currency.getAvailableCurrencies().map { it.currencyCode }
        .filter { it.length == 3 && it != "XXX" && it != "XTS" }.sorted().joinToString("|")
    // ISO codes that are also ordinary words (TRY, ALL, etc.) must be uppercase.
    private val unit = """(?:$codes|(?i:usd|gbp|eur|cad|aud|sgd|inr|php|mxn|brl|pkr|bdt|vnd|idr|myr|npr|jpy|cny|aed|sar|thb|ngn|ghc|rs\.?|rp\.?|r[$]|vnđ|đồng|pesos?|rupees?)|[\p{Sc}元円원])"""
    val amount = Regex("""(?<![\p{L}\p{N}])(?:$unit\s{0,3}$NUMBER|$NUMBER\s{0,3}$unit)(?![\p{L}\p{N}])""")
    fun amountIn(text: String) = listOfNotNull(amount.find(text), AfricaMoney.amount.find(text))
        .minByOrNull { it.range.first }?.value

    private val inactive = Regex("""(?i)\b(?:(?:payment|transfer|transaction|status|deposit|pago|transferencia|estado|paiement|virement|pagamento)\s*(?:[:=-]|is|was|has been)?\s*(?:pending|failed|declined|reversed|cancelled|canceled|unsuccessful|not completed|not credited|on hold|processing|scheduled|pendiente|rechazad[oa]|cancelad[oa]|en attente|échoué|annulé|pendente|estornado)|no funds (?:were )?(?:sent|credited)|pending (?:payment|transfer))\b""")
    private val mock = Regex("""(?i)\b(?:(?:demo|sample|simulated|test|fake|fabricated|forged|dummy)\s+(?:payment\s+)?(?:receipt|transfer|transaction|confirmation|credit alert)|(?:receipt|payment|transfer|transaction)\s+(?:generator|simulator)|comprobante (?:falso|de prueba)|faux reçu)\b""")
    private val warning = Regex("""(?i)\b(?:never|do not|don['’]t|beware|avoid|watch out|no devuelvas|nunca|ne renvoyez pas)\s+(?:\w+\s+){0,4}(?:fake|refund|return|reverse|send|pay|approve|reimburse|transfer)\b""")

    // Additional fee, PIN and mistaken-transfer rules are costlier than the specific wallet checks.
    private val extraRequest = Regex("""(?:fee|pay first|frais|ada |taxa|رسوم|prize|refund|pin\b|ussd|code|mistake|accident|wrong|erro|erreur|engano|send back|return it|reverse it|rembourser|devol|wapas|वापस|kembalikan|ibalik|rudish|بالخطأ|退回|trả lại|верн|คืน)""")
    fun needsMoreChecks(normalized: String) = extraRequest.containsMatchIn(normalized)

    fun unsettled(text: String) = inactive.containsMatchIn(text)
    fun simulated(text: String) = mock.containsMatchIn(text) && !warning.containsMatchIn(text)
    fun caution(text: String) = warning.containsMatchIn(text)
}
