package app.vigil.security.vault

import app.vigil.security.vault.docs.DocDates
import java.time.LocalDate
import java.time.temporal.ChronoUnit

/** The claim deadline uses the existing encrypted vault's expiry/reminder flow. */
internal object Claims {
    const val KEY = "claim_record"
    val statuses = listOf("Purchased", "Preparing claim", "Submitted", "Resolved", "Declined")
    val labels = linkedMapOf("merchant" to "Seller", "order_ref" to "Receipt or order reference",
        "serial" to "Serial number", "amount_paid" to "Price and currency", "claim_ref" to "Claim reference")
    val dates = linkedMapOf("purchased" to "Purchase date", "return_by" to "Return by",
        "warranty_end" to "Warranty ends", "expiry" to "Claim deadline for reminders")
    fun record(item: VaultItem) = item.type == ItemType.OTHER && item.fields[KEY] == "1"
    fun create() = VaultItem(type = ItemType.OTHER, title = "", fields = mapOf(KEY to "1", "claim_status" to statuses.first()))

    fun normalize(fields: MutableMap<String, String>): String? {
        val parsed = mutableMapOf<String, LocalDate>()
        for ((key, label) in dates) {
            val text = fields[key]?.takeIf { it.isNotBlank() } ?: continue
            val value = DocDates.read(text) as? DocDates.Read.On ?: return "Choose an exact date for $label."
            if (value.wholeMonth) return "Include the day for $label."
            parsed[key] = value.date
        }
        val purchase = parsed["purchased"]
        if (purchase != null && parsed.values.any { it < purchase }) return "A deadline cannot be before the purchase."
        parsed.forEach { (k,v) -> fields[k] = v.toString() }
        return null
    }

    fun summary(fields: Map<String,String>, today: LocalDate = LocalDate.now()): String {
        val status = fields["claim_status"].orEmpty().ifBlank { statuses.first() }
        val due = (DocDates.read(fields["expiry"].orEmpty()) as? DocDates.Read.On)?.date ?: return status
        val days = ChronoUnit.DAYS.between(today, due)
        val timing = when {
            days < 0 -> "Deadline passed"
            days == 0L -> "Due today"
            days == 1L -> "Due tomorrow"
            else -> "Due in $days days"
        }
        return if (status == "Resolved") status else "$status · $timing"
    }
}
