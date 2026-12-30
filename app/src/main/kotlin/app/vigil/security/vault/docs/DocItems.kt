package app.vigil.security.vault.docs

import app.vigil.security.vault.ItemType
import app.vigil.security.vault.VaultItem
import java.time.LocalDate
import java.time.temporal.ChronoUnit
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

/** What a vault item says about a document: its kind, its date, and the item a scan becomes. */
object DocItems {
    const val KIND = "doc_kind"
    const val EXPIRY = "expiry"
    /** Fields that hold a setting and not something a person would search for. */
    val SETTINGS = setOf(KIND, ReminderPlan.FIELD)

    private val WORDS = listOf(
        DocKind.PASSPORT to Regex("(?i)passport|pasaporte"),
        DocKind.LICENSE to Regex("(?i)\\bdriv(?:er|ing)\\S* +licen[sc]e|\\bDL\\b|licencia de (?:conducir|manejar)"),
        DocKind.INSURANCE to Regex("(?i)insurance (?:card|id)\\b|health insurance|\\bmedicare\\b|\\bmedicaid\\b|tarjeta del? seguro"),
        DocKind.CONTRACT to Regex("(?i)contract|\\blease\\b|agreement|contrato"),
        DocKind.ID to Regex("(?i)\\bID\\b|identity|identification|green card|resident|c[eé]dula|identificaci[oó]n"),
    )
    /**
     * What the person chose; without a choice (items from before this existed) what the title says, but only for an ID document. A note
     * called "Fishing license" is just a document: a reminder must not call it something it is not.
     */
    fun kind(item: VaultItem): DocKind = DocKind.of(item.fields[KIND]) ?: if (item.type == ItemType.CARD) DocKind.CARD
        else if (item.type != ItemType.IDENTITY) DocKind.OTHER else WORDS.firstOrNull { it.second.containsMatchIn(item.title) }?.first ?: DocKind.ID

    fun expiry(item: VaultItem): DocDates.Read = item.fields[EXPIRY].orEmpty().let { if (item.type == ItemType.CARD) DocDates.readCard(it) else DocDates.read(it) }
    /** Whether the item's screen talks about a date at all. */
    fun dated(item: VaultItem) = item.type == ItemType.IDENTITY || !item.fields[EXPIRY].isNullOrBlank()

    // ---- Outside the vault -------------------------------------------------------------------------------------------------

    fun outsideId(itemId: String, salt: ByteArray): String =
        Mac.getInstance("HmacSHA256").run { init(SecretKeySpec(salt, "HmacSHA256")); doFinal(itemId.toByteArray()) }.take(12).joinToString("") { "%02x".format(it) }

    /** Items whose date is unclear or unreadable, or that are switched off, are not there. */
    fun entries(items: List<VaultItem>, salt: ByteArray): List<ReminderPlan.Entry> = items.mapNotNull { i ->
        val due = expiry(i) as? DocDates.Read.On ?: return@mapNotNull null
        val kind = kind(i)
        val leads = ReminderPlan.leads(i.fields[ReminderPlan.FIELD], kind) ?: return@mapNotNull null
        ReminderPlan.Entry(outsideId(i.id, salt), kind.outside, due.date, leads)
    }

    // ---- "Expiring soon" in the vault --------------------------------------------------------------------------------------

    /** [days] left, or null when the date reads two ways and the person has to say which. */
    data class Soon(val item: VaultItem, val days: Long?)

    fun soon(items: List<VaultItem>, today: LocalDate): List<Soon> = items.filter { !it.decoy && it.fields[ReminderPlan.FIELD] != ReminderPlan.OFF }.mapNotNull { i ->
        when (val r = expiry(i)) {
            is DocDates.Read.Unclear -> Soon(i, null)
            is DocDates.Read.On -> {
                val from = if (kind(i) == DocKind.PASSPORT) r.date.minusMonths(9) else r.date.minusDays(60)
                Soon(i, ChronoUnit.DAYS.between(today, r.date)).takeIf { today >= from && today <= r.date.plusDays(60) }
            }
            DocDates.Read.None -> null
        }
    }.sortedWith(compareBy({ it.days == null }, { it.days }, { it.item.title }))

    // ---- Saving a scan ------------------------------------------------------------------------------------------------------

    /** The parts a scanned document's form shows, with their names, in order. */
    fun form(kind: DocKind): List<Pair<String, String>> = when (kind) {
        DocKind.CONTRACT, DocKind.OTHER -> listOf(EXPIRY to "End or expiry date (optional)")
        DocKind.INSURANCE -> listOf("full_name" to "Name on the card", "id_number" to "Member or policy number", "issuer" to "Insurance company", EXPIRY to "Expiry date (optional)")
        DocKind.CARD -> listOf(EXPIRY to "MM/YY")
        DocKind.PASSPORT -> listOf("full_name" to "Full name", "dob" to "Date of birth", "id_number" to "Passport number", "issuer" to "Issuing country", EXPIRY to "Expiry date")
        DocKind.LICENSE -> listOf("full_name" to "Full name", "dob" to "Date of birth", "address" to "Address", "id_number" to "License number", "issuer" to "Issuing state", EXPIRY to "Expiry date")
        DocKind.ID -> listOf("full_name" to "Full name", "dob" to "Date of birth", "address" to "Address", "id_number" to "ID number", "issuer" to "Issuing authority", EXPIRY to "Expiry date")
    }

    /** A contract is a note with a file; everything else is an ID document. [typed] may hold parts of a kind chosen before: they are left out. */
    fun build(kind: DocKind, title: String, typed: Map<String, String>, notes: String, file: String): VaultItem {
        val keep = form(kind).map { it.first }.toSet()
        val fields = typed.filter { (k, v) -> k in keep && v.isNotBlank() }.mapValues { (k, v) -> if (k == EXPIRY) DocDates.saved(v, null) else v.trim() }
        val type = if (kind == DocKind.CONTRACT || kind == DocKind.OTHER) ItemType.NOTE else ItemType.IDENTITY
        return VaultItem(type = type, title = title.trim().ifEmpty { kind.label }, fields = fields + (KIND to kind.key), notes = notes.trim(), attachments = listOf(file))
    }

    /** The scan goes to an item that is already there: only what the person typed is set, nothing is emptied. */
    fun addTo(item: VaultItem, typed: Map<String, String>, file: String): VaultItem = item.copy(attachments = item.attachments + file,
        fields = item.fields + typed.filter { it.value.isNotBlank() && it.value.trim() != item.fields[it.key] }.mapValues { (k, v) -> if (k == EXPIRY && item.type != ItemType.CARD) DocDates.saved(v, item.fields[k]) else v.trim() })

    /** Says what it is without saying whose: the name of a file can show up in more places than what is in it. */
    fun fileName(kind: DocKind, day: LocalDate, pdf: Boolean) = "${kind.key}-$day.${if (pdf) "pdf" else "jpg"}"
}
