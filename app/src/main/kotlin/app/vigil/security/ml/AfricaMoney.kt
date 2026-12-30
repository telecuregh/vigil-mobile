package app.vigil.security.ml

/** Currency clues for the 55 African Union members. Never infer location or a provider from currency. */
internal object AfricaMoney {
    val currencies = """
        DZ DZD  AO AOA  BJ XOF  BW BWP  BF XOF  BI BIF  CV CVE  CM XAF  CF XAF  TD XAF
        KM KMF  CG XAF  CD CDF  CI XOF  DJ DJF  EG EGP  GQ XAF  ER ERN  SZ SZL  ET ETB
        GA XAF  GM GMD  GH GHS  GN GNF  GW XOF  KE KES  LS LSL  LR LRD  LY LYD  MG MGA
        MW MWK  ML XOF  MR MRU  MU MUR  MA MAD  MZ MZN  NA NAD  NE XOF  NG NGN  RW RWF
        EH MAD  ST STN  SN XOF  SC SCR  SL SLE  SO SOS  ZA ZAR  SS SSP  SD SDG  TZ TZS
        TG XOF  TN TND  UG UGX  ZM ZMW  ZW ZWG
    """.trim().split(Regex("\\s+")).chunked(2).associate { it.first() to it.last() }

    private val units = (currencies.values + listOf("USD","FCFA","CFA","F CFA","KSh","USh","TSh",
        "Cedis","Naira","Birr","ZiG","Dinars","جنيه","درهم","دينار","₦","GH₵","GH¢","RWF","Frw","Ugx"))
        .distinct().sortedByDescending { it.length }.joinToString("|") { Regex.escape(it) }
    private const val number = """\p{Nd}{1,16}(?:[ .,'\u00a0\u202f٬٫]\p{Nd}{1,3}){0,5}"""
    val amount = Regex("""(?<![\p{L}\p{N}])(?:(?:$units)\s{0,3}$number|$number\s{0,3}(?:$units))(?![\p{L}\p{N}])""",RegexOption.IGNORE_CASE)
    fun hasAmount(text:String) = amount.containsMatchIn(text)
}
