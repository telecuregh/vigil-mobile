package app.vigil.security.payment

/** One small, realistic registry shared by the payee tests. Every value is built by the real code under test. */
internal class PayeeFixture(private val phones: PhoneNormalizer = PayeePhone.basic) {
    val key = ByteArray(32) { (it * 7 + 3).toByte() }
    val book = PayeeBook(key, phones)
    val t0 = 1_766_000_000_000L
    val now = t0 + 10 * DAY

    private fun dest(type: DestType, raw: String, service: String = "venmo") =
        requireNotNull(Destinations.parse(type, raw, phones, service)) { "bad fixture destination $raw" } to ""

    val mom = book.addPayee("Mom", Relationship.PARENT, listOf("+1 212 555 0147"),
        listOf(dest(DestType.PHONE_WALLET, "212-555-0147"), dest(DestType.CASHTAG, "\$MomSusan")), t0)
    val ama = book.addPayee("Ama Owusu", Relationship.CHILD, listOf("+233 24 412 3456"),
        listOf(dest(DestType.PHONE_WALLET, "+233 24 412 3456")), t0)
    val landlord = book.addPayee("David Miller", Relationship.LANDLORD, listOf("(718) 555-0123"),
        listOf(dest(DestType.BANK_ACCOUNT, "000123456789"), dest(DestType.HANDLE, "@david-miller-22", "venmo")), t0)
    val boss = book.addPayee("Priya Shah", Relationship.BOSS, listOf("+1 415 555 0162"), emptyList(), t0)
    val kofi = book.addPayee("Kofi Mensah", Relationship.FRIEND, listOf("0244 987 654"),
        listOf(dest(DestType.PHONE_WALLET, "0244987654")), t0)
    val tyler = book.addPayee("Tyler", Relationship.GRANDCHILD, listOf("+1 602 555 0188"),
        listOf(dest(DestType.HANDLE, "@tyler-j-03", "venmo")), t0)

    fun decide(message: String, sender: String, saved: Boolean = false, at: Long = now, history: List<PayAsk> = emptyList()) =
        PayeeRules.evaluate(message, sender, saved, book.payees(), at, history, book.matcher)

    companion object {
        const val HOUR = 3_600_000L
        const val DAY = 24 * HOUR
        const val MOM = "+12125550147"
        const val LANDLORD = "7185550123"
        const val BOSS = "+14155550162"
        const val KOFI = "0244987654"
        const val TYLER = "+16025550188"
        const val AMA = "+233244123456"
    }
}
