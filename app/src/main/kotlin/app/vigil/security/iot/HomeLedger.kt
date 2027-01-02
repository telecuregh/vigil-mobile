package app.vigil.security.iot

import java.security.MessageDigest
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.contentOrNull

// Advertisements are claims, not identities. Two services can belong to one appliance.
// Strip control/bidi characters before display. Never put remote labels into an AI prompt.
internal fun homeText(text: String?, limit: Int = 64) = text.orEmpty().take(256)
    .replace(Regex("[\\p{C}\\p{Z}]+"), " ").trim().take(limit).trim()

internal fun homeKey(vararg parts: String): String = MessageDigest.getInstance("SHA-256")
    .digest(parts.joinToString("\u0000").toByteArray()).joinToString("") { "%02x".format(it) }

internal fun wifiKey(ssid: String?, bssid: String?): String? {
    val name = ssid?.removeSurrounding("\"") ?: return null
    val ap = bssid?.lowercase() ?: return null
    if (name.isBlank() || name.equals("<unknown ssid>", true) || '\u0000' in name ||
        !ap.matches(Regex("[0-9a-f]{2}(:[0-9a-f]{2}){5}")) ||
        ap in setOf("02:00:00:00:00:00", "00:00:00:00:00:00") || ap.take(2).toInt(16) % 2 != 0) return null
    return homeKey(name, ap)
}

@Serializable
internal data class HomeSignal(val name: String, val kind: String, val first: Long, val last: Long, val confirmed: Boolean)

@Serializable
internal enum class PasswordChoice { FACTORY, CHANGED }

@Serializable
internal data class PasswordNote(val choice: PasswordChoice, val at: Long)

internal const val FACTORY_REVIEW = "Manufacturer lists a factory password"

@Serializable
internal data class HomeDevice(
    val name: String, val maker: String, val model: String, val version: String,
    val seen: Long, val update: String = "", val risks: List<String> = emptyList(),
    val passwordNote: PasswordNote? = null, val ambiguous: Boolean = false,
    val guideId: String = ""
) {
    val guide get() = SetupGuide.fromId(guideId)?.takeIf { it.brand == DeviceBrand.of(maker) }
    val factoryListed get() = guide?.setup == LoginSetup.FACTORY
    val reviewLabels get() = if (factoryListed)
        risks.filterNot { it == PasswordSignal.REVIEW.risk } + FACTORY_REVIEW else risks
    val passwordSignal get() = when {
        risks.any { it == PasswordSignal.ADVISORY.risk } -> PasswordSignal.ADVISORY
        risks.any { it == PasswordSignal.REVIEW.risk } -> PasswordSignal.REVIEW
        else -> PasswordSignal.UNKNOWN
    }
    val key get() = homeKey(name.lowercase(), maker.lowercase(), model.lowercase())
}

internal data class FirmwareEntry(val maker: String, val model: String, val version: String)

internal fun firmwareEntries(catalog: JsonObject): List<FirmwareEntry> =
    (catalog["firmware"] as? JsonArray).orEmpty().take(5000).mapNotNull {
        val row = it as? JsonObject ?: return@mapNotNull null
        fun value(k: String) = (row[k] as? JsonPrimitive)?.contentOrNull?.trim().orEmpty()
        FirmwareEntry(value("vendor"), value("model_pattern"), value("latest_version"))
    }

private val dotted = Regex("[0-9]{1,8}(\\.[0-9]{1,8}){1,7}")
// A model pattern or ambiguous release train is insufficient for automatic warnings.
internal fun HomeDevice.newer(entries: List<FirmwareEntry>): String? {
    if (maker.isBlank() || model.isBlank() || !version.matches(dotted)) return null
    val next = entries.filter { it.maker.equals(maker, true) && it.model.equals(model, true) }
        .map { it.version }.distinct().singleOrNull()?.takeIf { it.matches(dotted) } ?: return null
    val a = version.split(".").map(String::toInt)
    val b = next.split(".").map(String::toInt)
    for (i in 0 until maxOf(a.size,b.size)) {
        val diff = (b.getOrNull(i) ?: 0) - (a.getOrNull(i) ?: 0)
        if (diff != 0) return next.takeIf { diff > 0 }
    }
    return null
}

internal enum class HomeChange { START, BASELINE, NEW_SERVICE, ADDED, VERSION, UPDATE, RISK }
@Serializable
internal data class HomeEvent(
    val kind: HomeChange, val at: Long, val name: String = "", val detail: String = "",
    val review: Boolean = false
)

@Serializable
internal data class HomeLedger(
    val token: String, val wifi: String, val lastLook: Long = 0, val lastCatalog: Long = 0,
    val signals: List<HomeSignal> = emptyList(), val devices: List<HomeDevice> = emptyList(),
    val history: List<HomeEvent> = emptyList()
) {
    val pending get() = history.count { it.review }
    fun lookDue(now: Long, force: Boolean) = force || lastLook == 0L || now - lastLook !in 0L..899_999L
    fun catalogDue(now: Long, force: Boolean) =
        devices.any { it.model.isNotBlank() && it.maker.isNotBlank() && now - it.seen <= RETAIN } &&
            (force || lastCatalog == 0L || now - lastCatalog !in 0L..86_399_999L)

    fun reviewed() = copy(history = history.map { it.copy(review = false) })

    private fun log(changes: List<HomeEvent>): HomeLedger {
        if (changes.isEmpty()) return this
        // Prefer unreviewed alerts when space is tight. Show retained entries newest first.
        return copy(history = (changes + history).sortedByDescending { it.review }.take(100).sortedByDescending { it.at })
    }

    fun observe(services: Set<Pair<String,String>>, now: Long): HomeLedger {
        val latest = signals.filter { now - it.last <= RETAIN }.associateBy { it.name.lowercase() to it.kind }.toMutableMap()
        val baseline = signals.isEmpty()
        val changes = mutableListOf<HomeEvent>()
        for ((raw, kind) in services.take(96)) {
            val name = homeText(raw)
            if (name.isEmpty() || kind !in TYPES) continue
            val key = name.lowercase() to kind
            val prior = latest[key]
            if (prior == null && latest.size >= 128) continue
            val repeated = prior != null && !prior.confirmed && now - prior.first >= 600_000L
            if (repeated) changes += HomeEvent(HomeChange.NEW_SERVICE, now, name, kind, review = true)
            latest[key] = HomeSignal(name, kind, prior?.first ?: now, now, baseline || repeated || prior?.confirmed == true)
        }
        if (baseline && latest.isNotEmpty()) changes += HomeEvent(HomeChange.BASELINE, now)
        // A quiet network must not erase the last observation or imply that a device disconnected.
        return copy(lastLook = now, signals = latest.values.sortedByDescending { it.last }).log(changes)
    }

    // Records a dated owner statement on one saved profile. No password or login details.
    fun notePassword(device: HomeDevice, choice: PasswordChoice?, now: Long): HomeLedger? {
        if (device.ambiguous || now - device.seen !in 0L..RETAIN ||
            devices.singleOrNull { it.key == device.key } != device) return null
        val note = choice?.let { PasswordNote(it, now) }
        return copy(devices = devices.map { if (it == device) it.copy(passwordNote = note) else it })
    }

    fun inventory(reports: List<HomeDevice>, now: Long): HomeLedger {
        val saved = devices.filter { now - it.seen <= RETAIN }.associateBy { it.key }.toMutableMap()
        val changes = mutableListOf<HomeEvent>()
        // Identical make/model/name combinations cannot safely be distinguished by address.
        for ((key, group) in reports.groupBy { it.key }) {
            val old = saved[key]
            if (group.size != 1) {
                if (old != null) saved[key] = old.copy(passwordNote = null, ambiguous = true)
                continue
            }
            val item = group.single()
            if (old == null && saved.size >= 64) continue
            val version = item.version.ifBlank { old?.version.orEmpty() }
            if (old == null) changes += HomeEvent(HomeChange.ADDED, now, item.name, item.model)
            else if (old.version.isNotBlank() && version != old.version)
                changes += HomeEvent(HomeChange.VERSION, now, item.name, old.version + " → " + version)
            if (item.reviewLabels.any { it !in old?.reviewLabels.orEmpty() })
                changes += HomeEvent(HomeChange.RISK, now, item.name, item.reviewLabels.joinToString(", "), review = true)
            val update = item.update.ifBlank { old?.update.orEmpty().takeIf { version == old?.version }.orEmpty() }
            if (update.isNotBlank() && update != old?.update)
                changes += HomeEvent(HomeChange.UPDATE, now, item.name, update, review = true)
            val note = old?.passwordNote?.takeIf {
                version == old.version && now - it.at in 0L..RETAIN
            }
            saved[key] = item.copy(version = version, update = update, seen = now,
                passwordNote = note, ambiguous = false)
        }
        return copy(devices = saved.values.sortedByDescending { it.seen }).log(changes)
    }

    fun withGuides(guides: SetupCatalog, now: Long): HomeLedger {
        val changes = mutableListOf<HomeEvent>()
        val checked = devices.map { device ->
            if (device.ambiguous || now - device.seen !in 0L..RETAIN) return@map device
            val guide = guides.match(device.maker, device.model)
            if (guide?.setup == LoginSetup.FACTORY && !device.factoryListed)
                changes += HomeEvent(HomeChange.RISK, now, device.name, FACTORY_REVIEW, review = true)
            device.copy(guideId = guide?.name.orEmpty())
        }
        return copy(devices = checked).log(changes)
    }

    fun catalog(rows: List<FirmwareEntry>, now: Long): HomeLedger {
        val changes = mutableListOf<HomeEvent>()
        val checked = devices.filter { now - it.seen <= RETAIN }.map { d ->
            val latest = d.newer(rows) ?: return@map d
            if (latest != d.update) changes += HomeEvent(HomeChange.UPDATE, now, d.name, latest, review = true)
            d.copy(update = latest)
        }
        return copy(lastCatalog = now, devices = checked).log(changes)
    }

    companion object {
        const val RETAIN = 30L * 86_400_000L
        val TYPES = mapOf("_googlecast._tcp" to "Cast", "_airplay._tcp" to "AirPlay",
            "_hap._tcp" to "HomeKit", "_ipp._tcp" to "Printer", "_matter._tcp" to "Matter",
            "_sonos._tcp" to "Sonos")
    }
}
