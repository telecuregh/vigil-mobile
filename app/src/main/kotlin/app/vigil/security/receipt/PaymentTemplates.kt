package app.vigil.security.receipt

import app.vigil.security.ml.AfricaMoney

/**
 * Payment provider templates with regex patterns for receipt field extraction
 * and validation. Each template defines the expected format for a specific
 * mobile money or digital payment provider.
 */
object PaymentTemplates {

    data class PaymentTemplate(
        val name: String,
        val aliases: List<String> = emptyList(),
        val amountPatterns: List<Regex>,
        val senderPatterns: List<Regex>,
        val receiverPatterns: List<Regex>,
        val referencePatterns: List<Regex>,
        val datePatterns: List<Regex>,
        val color: Long,    // ARGB color for UI
        val icon: String,   // emoji or icon name
        val currencySymbols: List<String> = emptyList(),
        val additionalValidators: List<FieldValidator> = emptyList(),
    )

    data class ReceiptField(
        val name: String,
        val value: String,
        val confidence: Float,
        val matchedPattern: String,
    )

    data class ValidationResult(
        val field: String,
        val isValid: Boolean,
        val confidence: Float,
        val message: String,
    )

    data class FieldValidator(
        val fieldName: String,
        val pattern: Regex,
        val description: String,
    )

    // ── Templates ──────────────────────────────────────────────────────────

    private val MTN_MOMO = PaymentTemplate(
        name = "MTN MoMo",
        aliases = listOf("MTN Mobile Money", "MoMo", "MTN"),
        amountPatterns = listOf(
            Regex("""GH[CcSs₵¢]\s*[\d,]+\.?\d{0,2}"""),
            Regex("""(?:Amount|Amt)[:\s]*(?:GH[CcSs₵¢]\s*)?[\d,]+\.?\d{0,2}""", RegexOption.IGNORE_CASE),
            Regex("""(?:UGX|RWF|XAF|XOF)\s*[\d,]+\.?\d{0,2}"""),
        ),
        senderPatterns = listOf(
            Regex("""(?:From|Sender|Paid by)[:\s]*(.+?)(?:\n|$)""", RegexOption.IGNORE_CASE),
            Regex("""(?:0[2357]\d{8})"""),
            Regex("""\+?233\d{9}"""),
        ),
        receiverPatterns = listOf(
            Regex("""(?:To|Recipient|Receiver|Paid to)[:\s]*(.+?)(?:\n|$)""", RegexOption.IGNORE_CASE),
            Regex("""(?:Merchant|Business)[:\s]*(.+?)(?:\n|$)""", RegexOption.IGNORE_CASE),
        ),
        referencePatterns = listOf(
            Regex("""(?:Trans(?:action)?\s*(?:ID|Ref))[:\s]*([A-Z0-9]{8,20})""", RegexOption.IGNORE_CASE),
            Regex("""(?:Ref(?:erence)?)[:\s]*(\d{10,16})""", RegexOption.IGNORE_CASE),
            Regex("""(?:Receipt\s*No)[:\s]*([A-Z0-9]+)""", RegexOption.IGNORE_CASE),
        ),
        datePatterns = listOf(
            Regex("""\d{2}/\d{2}/\d{4}\s+\d{2}:\d{2}"""),
            Regex("""\d{2}-\d{2}-\d{4}\s+\d{2}:\d{2}"""),
            Regex("""\d{4}-\d{2}-\d{2}T\d{2}:\d{2}"""),
        ),
        color = 0xFFFFCC00,
        icon = "mtn",
        currencySymbols = listOf("GHS", "GHC", "GH₵", "UGX", "RWF", "XAF", "XOF"),
    )

    private val VODAFONE_CASH = PaymentTemplate(
        name = "Vodafone Cash",
        aliases = listOf("Vodafone", "VCash"),
        amountPatterns = listOf(
            Regex("""GH[CcSs₵¢]\s*[\d,]+\.?\d{0,2}"""),
            Regex("""(?:Amount)[:\s]*(?:GH[CcSs₵¢]\s*)?[\d,]+\.?\d{0,2}""", RegexOption.IGNORE_CASE),
        ),
        senderPatterns = listOf(
            Regex("""(?:From|Sender)[:\s]*(.+?)(?:\n|$)""", RegexOption.IGNORE_CASE),
            Regex("""(?:050\d{7})"""),
        ),
        receiverPatterns = listOf(
            Regex("""(?:To|Recipient)[:\s]*(.+?)(?:\n|$)""", RegexOption.IGNORE_CASE),
        ),
        referencePatterns = listOf(
            Regex("""(?:Trans(?:action)?\s*ID)[:\s]*([A-Z0-9]{6,20})""", RegexOption.IGNORE_CASE),
            Regex("""(?:Reference)[:\s]*([A-Z0-9]+)""", RegexOption.IGNORE_CASE),
        ),
        datePatterns = listOf(
            Regex("""\d{2}/\d{2}/\d{4}\s+\d{2}:\d{2}"""),
            Regex("""\d{2}-[A-Za-z]{3}-\d{4}\s+\d{2}:\d{2}"""),
        ),
        color = 0xFFE60000,
        icon = "vodafone",
        currencySymbols = listOf("GHS", "GHC", "GH₵"),
    )

    private val AIRTELTIGO_MONEY = PaymentTemplate(
        name = "AirtelTigo Money",
        aliases = listOf("AirtelTigo", "Tigo Cash", "AT Money"),
        amountPatterns = listOf(
            Regex("""GH[CcSs₵¢]\s*[\d,]+\.?\d{0,2}"""),
            Regex("""(?:Amount)[:\s]*[\d,]+\.?\d{0,2}""", RegexOption.IGNORE_CASE),
        ),
        senderPatterns = listOf(
            Regex("""(?:From|Sender)[:\s]*(.+?)(?:\n|$)""", RegexOption.IGNORE_CASE),
            Regex("""(?:027\d{7}|057\d{7}|026\d{7}|056\d{7})"""),
        ),
        receiverPatterns = listOf(
            Regex("""(?:To|Recipient)[:\s]*(.+?)(?:\n|$)""", RegexOption.IGNORE_CASE),
        ),
        referencePatterns = listOf(
            Regex("""(?:Trans(?:action)?\s*ID)[:\s]*([A-Z0-9]{8,20})""", RegexOption.IGNORE_CASE),
        ),
        datePatterns = listOf(
            Regex("""\d{2}/\d{2}/\d{4}\s+\d{2}:\d{2}"""),
        ),
        color = 0xFF0033A0,
        icon = "airteltigo",
        currencySymbols = listOf("GHS", "GHC", "GH₵"),
    )

    private val ORANGE_MONEY = PaymentTemplate(
        name = "Orange Money",
        aliases = listOf("Orange", "OM"),
        amountPatterns = listOf(
            Regex("""(?:XOF|FCFA|CFA)\s*[\d,]+\.?\d{0,2}"""),
            Regex("""[\d,]+\.?\d{0,2}\s*(?:XOF|FCFA|CFA)"""),
            Regex("""(?:Montant|Amount)[:\s]*[\d,]+\.?\d{0,2}""", RegexOption.IGNORE_CASE),
        ),
        senderPatterns = listOf(
            Regex("""(?:De|From|Expediteur)[:\s]*(.+?)(?:\n|$)""", RegexOption.IGNORE_CASE),
            Regex("""\+?(?:225|221|223|237)\d{8,9}"""),
        ),
        receiverPatterns = listOf(
            Regex("""(?:A|To|Destinataire|Beneficiaire)[:\s]*(.+?)(?:\n|$)""", RegexOption.IGNORE_CASE),
        ),
        referencePatterns = listOf(
            Regex("""(?:Ref|Reference|Trans(?:action)?)[:\s]*([A-Z0-9]{6,20})""", RegexOption.IGNORE_CASE),
        ),
        datePatterns = listOf(
            Regex("""\d{2}/\d{2}/\d{4}\s+\d{2}:\d{2}"""),
            Regex("""\d{2}-\d{2}-\d{4}\s+a\s+\d{2}h\d{2}"""),
        ),
        color = 0xFFFF6600,
        icon = "orange",
        currencySymbols = listOf("XOF", "FCFA", "CFA"),
    )

    private val MPESA = PaymentTemplate(
        name = "M-Pesa",
        aliases = listOf("MPesa", "MPESA", "Safaricom"),
        amountPatterns = listOf(
            Regex("""Ksh[\s.]?[\d,]+\.?\d{0,2}"""),
            Regex("""KES\s*[\d,]+\.?\d{0,2}"""),
            Regex("""(?:Amount)[:\s]*(?:Ksh|KES)?\s*[\d,]+\.?\d{0,2}""", RegexOption.IGNORE_CASE),
            Regex("""TZS\s*[\d,]+\.?\d{0,2}"""),
        ),
        senderPatterns = listOf(
            Regex("""(?:From|Sender)[:\s]*(.+?)(?:\n|$)""", RegexOption.IGNORE_CASE),
            Regex("""(?:0[17]\d{8})"""),
            Regex("""\+?254\d{9}"""),
        ),
        receiverPatterns = listOf(
            Regex("""(?:To|Sent to|Recipient)[:\s]*(.+?)(?:\n|$)""", RegexOption.IGNORE_CASE),
            Regex("""(?:Paybill|Till)[:\s]*(\d{5,7})""", RegexOption.IGNORE_CASE),
        ),
        referencePatterns = listOf(
            Regex("""(?:[A-Z]{2,3}\d[A-Z0-9]{6,10})"""),  // M-Pesa codes like "SBJ1234ABC"
            Regex("""(?:Trans(?:action)?\s*(?:ID|Code))[:\s]*([A-Z0-9]{8,15})""", RegexOption.IGNORE_CASE),
        ),
        datePatterns = listOf(
            Regex("""\d{1,2}/\d{1,2}/\d{2,4}\s+(?:at\s+)?\d{1,2}:\d{2}\s*(?:AM|PM)?""", RegexOption.IGNORE_CASE),
        ),
        color = 0xFF4CA64C,
        icon = "mpesa",
        currencySymbols = listOf("KES", "Ksh", "TZS"),
    )

    private val CASH_APP = PaymentTemplate(
        name = "Cash App",
        aliases = listOf("CashApp", "Square Cash"),
        amountPatterns = listOf(
            Regex("""\$[\d,]+\.?\d{0,2}"""),
            Regex("""(?:Amount|Total)[:\s]*\$?[\d,]+\.?\d{0,2}""", RegexOption.IGNORE_CASE),
        ),
        senderPatterns = listOf(
            Regex("""(?:From|Sender|Paid by)[:\s]*(.+?)(?:\n|$)""", RegexOption.IGNORE_CASE),
            Regex("""\$[a-zA-Z][a-zA-Z0-9_]{0,19}"""),  // $cashtag
        ),
        receiverPatterns = listOf(
            Regex("""(?:To|Sent to|Recipient)[:\s]*(.+?)(?:\n|$)""", RegexOption.IGNORE_CASE),
            Regex("""\$[a-zA-Z][a-zA-Z0-9_]{0,19}"""),
        ),
        referencePatterns = listOf(
            Regex("""(?:Identifier|Web Receipt|Receipt)[:\s#]*([a-z0-9]{8,12})""", RegexOption.IGNORE_CASE),
            Regex("""#[a-z0-9]{8,12}"""),
        ),
        datePatterns = listOf(
            Regex("""(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+\d{1,2},?\s+\d{4}""", RegexOption.IGNORE_CASE),
            Regex("""\d{1,2}/\d{1,2}/\d{2,4}\s+\d{1,2}:\d{2}\s*(?:AM|PM)""", RegexOption.IGNORE_CASE),
        ),
        color = 0xFF00D632,
        icon = "cashapp",
        currencySymbols = listOf("$", "USD"),
    )

    private val ZELLE = PaymentTemplate(
        name = "Zelle",
        aliases = listOf("Zelle Pay"),
        amountPatterns = listOf(
            Regex("""\$[\d,]+\.?\d{0,2}"""),
            Regex("""(?:Amount|Payment)[:\s]*\$?[\d,]+\.?\d{0,2}""", RegexOption.IGNORE_CASE),
        ),
        senderPatterns = listOf(
            Regex("""(?:From|Sender|Sent by)[:\s]*(.+?)(?:\n|$)""", RegexOption.IGNORE_CASE),
        ),
        receiverPatterns = listOf(
            Regex("""(?:To|Sent to|Recipient)[:\s]*(.+?)(?:\n|$)""", RegexOption.IGNORE_CASE),
        ),
        referencePatterns = listOf(
            Regex("""(?:Confirmation|Transaction|Ref)\s*(?:#|Code|ID)?[:\s]*([A-Za-z0-9]{6,20})""", RegexOption.IGNORE_CASE),
        ),
        datePatterns = listOf(
            Regex("""(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+\d{1,2},?\s+\d{4}""", RegexOption.IGNORE_CASE),
            Regex("""\d{1,2}/\d{1,2}/\d{2,4}"""),
        ),
        color = 0xFF6D1ED4,
        icon = "zelle",
        currencySymbols = listOf("$", "USD"),
    )

    private val VENMO = PaymentTemplate(
        name = "Venmo",
        aliases = listOf(),
        amountPatterns = listOf(
            Regex("""\$[\d,]+\.?\d{0,2}"""),
            Regex("""(?:Amount|charged|paid)[:\s]*\$?[\d,]+\.?\d{0,2}""", RegexOption.IGNORE_CASE),
        ),
        senderPatterns = listOf(
            Regex("""(?:From|Sender|Paid by)[:\s]*(.+?)(?:\n|$)""", RegexOption.IGNORE_CASE),
            Regex("""@[a-zA-Z0-9_-]{1,30}"""),
        ),
        receiverPatterns = listOf(
            Regex("""(?:To|Sent to|Paid|Recipient)[:\s]*(.+?)(?:\n|$)""", RegexOption.IGNORE_CASE),
            Regex("""@[a-zA-Z0-9_-]{1,30}"""),
        ),
        referencePatterns = listOf(
            Regex("""(?:ID|Transaction)[:\s#]*(\d{10,20})""", RegexOption.IGNORE_CASE),
            Regex("""(?:Payment\s*ID)[:\s]*(\d+)""", RegexOption.IGNORE_CASE),
        ),
        datePatterns = listOf(
            Regex("""(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+\d{1,2},?\s+\d{4}""", RegexOption.IGNORE_CASE),
            Regex("""\d{1,2}/\d{1,2}/\d{2,4}\s+\d{1,2}:\d{2}\s*(?:AM|PM)?""", RegexOption.IGNORE_CASE),
        ),
        color = 0xFF3D95CE,
        icon = "venmo",
        currencySymbols = listOf("$", "USD"),
    )

    private val PAYPAL = PaymentTemplate(
        name = "PayPal",
        aliases = listOf("Pay Pal"),
        amountPatterns = listOf(
            Regex("""\$[\d,]+\.?\d{0,2}"""),
            Regex("""(?:EUR|GBP|USD|CAD|AUD)\s*[\d,]+\.?\d{0,2}"""),
            Regex("""[\d,]+\.?\d{0,2}\s*(?:EUR|GBP|USD|CAD|AUD)"""),
            Regex("""(?:Total|Amount|Payment)[:\s]*[\$€£]?[\d,]+\.?\d{0,2}""", RegexOption.IGNORE_CASE),
        ),
        senderPatterns = listOf(
            Regex("""(?:From|Sender|Paid by)[:\s]*(.+?)(?:\n|$)""", RegexOption.IGNORE_CASE),
            Regex("""[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}"""),
        ),
        receiverPatterns = listOf(
            Regex("""(?:To|Sent to|Recipient|Merchant)[:\s]*(.+?)(?:\n|$)""", RegexOption.IGNORE_CASE),
        ),
        referencePatterns = listOf(
            Regex("""(?:Transaction\s*ID)[:\s]*([A-Z0-9]{12,20})""", RegexOption.IGNORE_CASE),
            Regex("""(?:Invoice\s*ID)[:\s]*([A-Z0-9-]+)""", RegexOption.IGNORE_CASE),
            Regex("""(?:Receipt\s*No)[:\s]*([A-Z0-9-]+)""", RegexOption.IGNORE_CASE),
        ),
        datePatterns = listOf(
            Regex("""(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+\d{1,2},?\s+\d{4}""", RegexOption.IGNORE_CASE),
            Regex("""\d{1,2}\s+(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+\d{4}""", RegexOption.IGNORE_CASE),
        ),
        color = 0xFF003087,
        icon = "paypal",
        currencySymbols = listOf("$", "USD", "EUR", "GBP", "€", "£"),
    )

    private val APPLE_PAY = PaymentTemplate(
        name = "Apple Pay",
        aliases = listOf("Apple Cash", "ApplePay"),
        amountPatterns = listOf(
            Regex("""\$[\d,]+\.?\d{0,2}"""),
            Regex("""(?:Amount|Total|Payment)[:\s]*\$?[\d,]+\.?\d{0,2}""", RegexOption.IGNORE_CASE),
        ),
        senderPatterns = listOf(
            Regex("""(?:From|Sender)[:\s]*(.+?)(?:\n|$)""", RegexOption.IGNORE_CASE),
        ),
        receiverPatterns = listOf(
            Regex("""(?:To|Sent to|Recipient|Merchant)[:\s]*(.+?)(?:\n|$)""", RegexOption.IGNORE_CASE),
        ),
        referencePatterns = listOf(
            Regex("""(?:Transaction|Order|Receipt)\s*(?:#|ID)?[:\s]*([A-Z0-9-]{8,24})""", RegexOption.IGNORE_CASE),
        ),
        datePatterns = listOf(
            Regex("""(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+\d{1,2},?\s+\d{4}""", RegexOption.IGNORE_CASE),
        ),
        color = 0xFF000000,
        icon = "apple",
        currencySymbols = listOf("$", "USD"),
    )

    private val GOOGLE_PAY = PaymentTemplate(
        name = "Google Pay",
        aliases = listOf("GPay", "GooglePay"),
        amountPatterns = listOf(
            Regex("""\$[\d,]+\.?\d{0,2}"""),
            Regex("""(?:INR|Rs\.?)\s*[\d,]+\.?\d{0,2}"""),
            Regex("""(?:Amount|Total)[:\s]*[\$]?[\d,]+\.?\d{0,2}""", RegexOption.IGNORE_CASE),
        ),
        senderPatterns = listOf(
            Regex("""(?:From|Sender|Paid by)[:\s]*(.+?)(?:\n|$)""", RegexOption.IGNORE_CASE),
        ),
        receiverPatterns = listOf(
            Regex("""(?:To|Sent to|Paid to|Recipient)[:\s]*(.+?)(?:\n|$)""", RegexOption.IGNORE_CASE),
        ),
        referencePatterns = listOf(
            Regex("""(?:Transaction|UPI\s*(?:Ref|ID)|Order\s*ID)[:\s]*([A-Z0-9]{8,24})""", RegexOption.IGNORE_CASE),
            Regex("""(?:UPI)[:\s]*(\d{12})""", RegexOption.IGNORE_CASE),
        ),
        datePatterns = listOf(
            Regex("""(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+\d{1,2},?\s+\d{4}""", RegexOption.IGNORE_CASE),
            Regex("""\d{1,2}\s+(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+\d{4}""", RegexOption.IGNORE_CASE),
        ),
        color = 0xFF4285F4,
        icon = "google",
        currencySymbols = listOf("$", "USD", "INR", "Rs"),
    )

    private val WAVE = PaymentTemplate(
        name = "Wave",
        aliases = listOf("Wave Mobile Money"),
        amountPatterns = listOf(
            Regex("""(?:XOF|FCFA|CFA)\s*[\d,]+\.?\d{0,2}"""),
            Regex("""[\d,]+\.?\d{0,2}\s*(?:XOF|FCFA|CFA)"""),
            Regex("""(?:Montant|Amount)[:\s]*[\d,]+\.?\d{0,2}""", RegexOption.IGNORE_CASE),
        ),
        senderPatterns = listOf(
            Regex("""(?:De|From|Expediteur)[:\s]*(.+?)(?:\n|$)""", RegexOption.IGNORE_CASE),
            Regex("""\+?(?:221|225)\d{8,9}"""),
        ),
        receiverPatterns = listOf(
            Regex("""(?:A|To|Vers|Destinataire)[:\s]*(.+?)(?:\n|$)""", RegexOption.IGNORE_CASE),
        ),
        referencePatterns = listOf(
            Regex("""(?:Ref|Reference|ID\s*transaction)[:\s]*([A-Z0-9]{6,20})""", RegexOption.IGNORE_CASE),
        ),
        datePatterns = listOf(
            Regex("""\d{2}/\d{2}/\d{4}\s+\d{2}:\d{2}"""),
        ),
        color = 0xFF1B1464,
        icon = "wave",
        currencySymbols = listOf("XOF", "FCFA", "CFA"),
    )

    private val CHIPPER_CASH = PaymentTemplate(
        name = "Chipper Cash",
        aliases = listOf("Chipper"),
        amountPatterns = listOf(
            Regex("""(?:GHS|NGN|KES|UGX|TZS|ZAR|GBP|USD)\s*[\d,]+\.?\d{0,2}"""),
            Regex("""[\d,]+\.?\d{0,2}\s*(?:GHS|NGN|KES|UGX|TZS|ZAR)"""),
            Regex("""\$[\d,]+\.?\d{0,2}"""),
            Regex("""(?:Amount)[:\s]*[\d,]+\.?\d{0,2}""", RegexOption.IGNORE_CASE),
        ),
        senderPatterns = listOf(
            Regex("""(?:From|Sender)[:\s]*(.+?)(?:\n|$)""", RegexOption.IGNORE_CASE),
        ),
        receiverPatterns = listOf(
            Regex("""(?:To|Sent to|Recipient)[:\s]*(.+?)(?:\n|$)""", RegexOption.IGNORE_CASE),
        ),
        referencePatterns = listOf(
            Regex("""(?:Reference|Transaction\s*ID|Ref)[:\s]*([A-Z0-9]{6,20})""", RegexOption.IGNORE_CASE),
        ),
        datePatterns = listOf(
            Regex("""(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+\d{1,2},?\s+\d{4}""", RegexOption.IGNORE_CASE),
            Regex("""\d{2}/\d{2}/\d{4}\s+\d{2}:\d{2}"""),
        ),
        color = 0xFF6C3FD1,
        icon = "chipper",
        currencySymbols = listOf("GHS", "NGN", "KES", "UGX", "TZS", "ZAR", "USD"),
    )

    // ── All templates ──────────────────────────────────────────────────────

    // Generic labeled fields only. Provider APIs are never inferred from a receipt.
    private fun namedWallet(name:String, vararg aliases:String) = PaymentTemplate(
        name=name, aliases=aliases.toList(), amountPatterns=listOf(AfricaMoney.amount),
        senderPatterns=listOf(Regex("""(?i)(?:from|sender|expéditeur|remetente|kutoka|المرسل)\s*[: ]\s*[^\n]{1,64}""")),
        receiverPatterns=listOf(Regex("""(?i)(?:recipient|destinataire|destinatário|mpokeaji|المستلم)\s*[: ]\s*[^\n]{1,64}""")),
        referencePatterns=listOf(Regex("""(?i)(?:transaction id|transaction ref|reference|référence|referência|ref|رقم العملية)\s*[:# ]\s*[\p{L}\p{N}-]{6,32}""")),
        datePatterns=listOf(Regex("""\b\d{1,4}[-/]\d{1,2}[-/]\d{1,4}\b""")),
        color=0xFF25756C, icon="wallet"
    )

    val ALL_TEMPLATES: List<PaymentTemplate> = listOf(
        MTN_MOMO, VODAFONE_CASH, AIRTELTIGO_MONEY, ORANGE_MONEY, MPESA,
        CASH_APP, ZELLE, VENMO, PAYPAL, APPLE_PAY, GOOGLE_PAY,
        WAVE, CHIPPER_CASH,
        namedWallet("Airtel Money"), namedWallet("Telecel Cash"), namedWallet("Moov Money"),
        namedWallet("EcoCash"), namedWallet("Telebirr"), namedWallet("e-Mola","eMola"),
        namedWallet("M-Kesh","mKesh"), namedWallet("Mixx by Yas","Tigo Pesa"),
        namedWallet("EVC Plus"), namedWallet("ZAAD"), namedWallet("Sahal"),
        namedWallet("MVola"), namedWallet("MobiCash"), namedWallet("Fawry"),
        namedWallet("M-Paisa"), namedWallet("OPay"), namedWallet("PalmPay"),
        namedWallet("GCash"), namedWallet("Maya Wallet", "PayMaya"), namedWallet("bKash"),
        namedWallet("Nagad"), namedWallet("Easypaisa"), namedWallet("JazzCash"),
        namedWallet("PhonePe"), namedWallet("Paytm"), namedWallet("Khalti"), namedWallet("eSewa"),
        namedWallet("GoPay"), namedWallet("DANA Wallet"), namedWallet("ShopeePay"),
        namedWallet("Viettel Money"), namedWallet("ZaloPay"), namedWallet("TrueMoney"),
        namedWallet("Alipay"), namedWallet("WeChat Pay"), namedWallet("KakaoPay"),
        namedWallet("Mercado Pago", "MercadoPago"), namedWallet("Nequi"), namedWallet("Yape"),
        namedWallet("DaviPlata"), namedWallet("PicPay"),
        namedWallet("CBE Birr", "CBE-Birr"), namedWallet("eDahab"), namedWallet("Orange Cash"),
    ).map { it.copy(amountPatterns = listOf(AfricaMoney.amount, ReceiptSignals.amount) +
        it.amountPatterns.filterNot { pattern -> pattern == AfricaMoney.amount }) }

    // ── Matching ───────────────────────────────────────────────────────────

    /** Require a single named provider and transaction evidence. Amounts and IDs overlap across wallets. */
    fun matchTemplate(text: String): PaymentTemplate? {
        fun mentions(name: String) = Regex("""(?<![\p{L}\p{N}])${Regex.escape(name)}(?![\p{L}\p{N}])""",
            RegexOption.IGNORE_CASE).containsMatchIn(text)
        val provider = ALL_TEMPLATES.filter { template ->
            mentions(template.name) || template.aliases.any { alias ->
                alias !in setOf("MoMo", "OM", "Orange", "MTN", "Vodafone", "Safaricom", "Chipper") && mentions(alias)
            }
        }.singleOrNull() ?: return null
        return provider.takeIf {
            it.amountPatterns.any { pattern -> pattern.containsMatchIn(text) } ||
                it.referencePatterns.any { pattern -> pattern.containsMatchIn(text) }
        }
    }

    /**
     * Validate extracted fields against the expected patterns for a template.
     * Returns a validation result for each field type.
     */
    fun validateFields(text: String, template: PaymentTemplate): List<ValidationResult> {
        val results = mutableListOf<ValidationResult>()

        // Validate amount
        val amountMatch = ReceiptSignals.amountIn(text)
            ?: template.amountPatterns.firstNotNullOfOrNull { it.find(text)?.value }
        results.add(ValidationResult(
            field = "amount",
            isValid = amountMatch != null,
            confidence = if (amountMatch != null) 0.9f else 0f,
            message = if (amountMatch != null) "Amount found: $amountMatch" else "No valid amount found for ${template.name}"
        ))

        // Validate reference/transaction ID
        val refMatch = template.referencePatterns.firstNotNullOfOrNull { it.find(text) }
        results.add(ValidationResult(
            field = "reference",
            isValid = refMatch != null,
            confidence = if (refMatch != null) 0.85f else 0.3f,
            message = if (refMatch != null) "Reference found: ${refMatch.value}" else "No transaction reference found"
        ))

        // Validate date
        val dateMatch = template.datePatterns.firstNotNullOfOrNull { it.find(text) }
        results.add(ValidationResult(
            field = "date",
            isValid = dateMatch != null,
            confidence = if (dateMatch != null) 0.8f else 0.4f,
            message = if (dateMatch != null) "Date found: ${dateMatch.value}" else "No valid date found"
        ))

        // Validate sender
        val senderMatch = template.senderPatterns.firstNotNullOfOrNull { it.find(text) }
        results.add(ValidationResult(
            field = "sender",
            isValid = senderMatch != null,
            confidence = if (senderMatch != null) 0.75f else 0.5f,
            message = if (senderMatch != null) "Sender found: ${senderMatch.value.take(40)}" else "No sender information found"
        ))

        // Validate receiver
        val receiverMatch = template.receiverPatterns.firstNotNullOfOrNull { it.find(text) }
        results.add(ValidationResult(
            field = "receiver",
            isValid = receiverMatch != null,
            confidence = if (receiverMatch != null) 0.75f else 0.5f,
            message = if (receiverMatch != null) "Receiver found: ${receiverMatch.value.take(40)}" else "No receiver information found"
        ))

        // Run additional validators
        for (validator in template.additionalValidators) {
            val match = validator.pattern.find(text)
            results.add(ValidationResult(
                field = validator.fieldName,
                isValid = match != null,
                confidence = if (match != null) 0.8f else 0.4f,
                message = if (match != null) "${validator.description}: ${match.value}" else "Missing: ${validator.description}"
            ))
        }

        return results
    }
}
