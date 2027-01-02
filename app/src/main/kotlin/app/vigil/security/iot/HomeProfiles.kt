package app.vigil.security.iot

import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.contentOrNull

private fun JsonObject.text(field: String) = (get(field) as? JsonPrimitive)?.contentOrNull.orEmpty()

// Partial/ambiguous results must not clear an earlier warning or imply a clean scan.
internal fun JsonObject.deviceRows(): Map<String, JsonObject> =
    (get("devices") as? JsonArray).orEmpty().filterIsInstance<JsonObject>()
        .groupBy { it.text("id") }.mapNotNull { (id, group) ->
            val row = group.singleOrNull() ?: return@mapNotNull null
            val flags = row["flags"] as? JsonArray ?: return@mapNotNull null
            if (id.isBlank() || flags.any { it !is JsonObject || it.text("issueType").isBlank() }) null
            else id to row
        }.toMap()

// These levels describe evidence already returned by the scan. Even published
// advisories may be approximate matches and may concern a built-in account.
internal enum class PasswordSignal(val risk: String? = null) {
    UNKNOWN, SETUP, REVIEW("Default credential risk"), ADVISORY("Possible device password advisory")
}

private val advisoryId = Regex("CVE-[0-9]{4}-[0-9]{4,}")
internal fun DiscoveredDevice.passwordSignal(row: JsonObject?): PasswordSignal {
    if (row == null) return PasswordSignal.UNKNOWN
    val flagged = (row["flags"] as? JsonArray).orEmpty().any {
        it is JsonObject && it.text("issueType") == "known_default_creds"
    }
    // The old "setup_mode" field can describe *any* nearby SSID. Do not
    // assume it is open or belongs to the user, even with a name match.
    if (!onNetwork) return if (flagged && fingerprints.any { it.matchType == "wifi_ssid_setup" })
        PasswordSignal.SETUP else PasswordSignal.UNKNOWN
    if ((row["defaultCredCves"] as? JsonArray).orEmpty().any {
            it is JsonObject && it.text("cve").matches(advisoryId)
        }) return PasswordSignal.ADVISORY
    // Legacy servers also return known_default for generic service hints.
    if (flagged || row.text("defaultPassword") == "known_default") return PasswordSignal.REVIEW
    return PasswordSignal.UNKNOWN
}

/** Use only successfully matched LAN rows. No address, network name, banner, BLE
 * identifier, description or server-supplied text belongs in saved device labels. */
internal fun homeProfiles(found: List<DiscoveredDevice>, response: JsonObject, guides: SetupCatalog? = null): List<HomeDevice> {
    val rows = response.deviceRows()
    return found.filter { it.onNetwork }.mapNotNull { device ->
        val result = rows[device.id] ?: return@mapNotNull null
        val model = homeText(device.model, 120)
        val maker = homeText(device.maker, 80)
        if (model.isBlank() || device.model.orEmpty().trim() != model || device.maker.orEmpty().trim() != maker)
            return@mapNotNull null
        val label = homeText(device.friendlyName).takeUnless {
            it.isBlank() || it == device.id || it.startsWith("uuid:", true) ||
                it.matches(Regex("[0-9a-fA-F:.]+"))
        } ?: listOf(maker, model).filter { it.isNotBlank() }.joinToString(" ")
        val version = homeText(device.firmware, 60).takeIf { it == device.firmware?.trim() }.orEmpty()
        val fw = result["firmware"] as? JsonObject
        val update = if (fw?.text("status") == "outdated" && version.isNotBlank()) homeText(fw.text("latest"),60) else ""
        val flags = (result["flags"] as? JsonArray)?.filterIsInstance<JsonObject>() ?: return@mapNotNull null
        val risks = (listOfNotNull(device.passwordSignal(result).risk) + flags.mapNotNull {
            when (it.text("issueType")) {
                "known_default_creds" -> null
                "known_exploited" -> "Model linked to an exploited flaw"
                "outdated_firmware" -> if (update.isEmpty()) "Firmware risk" else null
                else -> if (it.text("severity") in setOf("HIGH", "CRITICAL")) "Model warning" else null
            }
        }).distinct().sorted()
        HomeDevice(label, maker, model, version, 0, update, risks, guideId = guides?.match(device)?.name.orEmpty())
    }
}
