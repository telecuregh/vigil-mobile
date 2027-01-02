package app.vigil.security.identity

import app.vigil.security.traffic.openObservedConnection

import app.vigil.security.core.PrivateRecords
import java.io.File
import java.net.URI
import javax.net.ssl.HttpsURLConnection
import kotlinx.serialization.Serializable
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json

@Serializable
internal data class Listing(
    val url: String,
    val types: List<String>,
    val seenAt: Long,
    val history: List<Observation> = emptyList(),
    val watching: Boolean = false,
    val holder: String = "",
    val contact: String = ""
) {
    @Serializable data class Observation(val kind: String, val at: Long, val code: Int = 0)
    val host get() = URI(url).host
    val broker get() = DataBrokerRemoval.ALL_BROKERS.firstOrNull {
        it.website.removePrefix("www.").equals(host.removePrefix("www."),true)
    }
    val checkable get() = normalize(url) == url && broker != null && URI(url).path != "/"
    val canWatch get() = checkable && broker?.category == BrokerCategory.PEOPLE_SEARCH
    fun watchDue(now: Long): Boolean {
        if (!watching || !canWatch) return false
        val last = history.lastOrNull { it.kind == "check" } ?: return true
        return now - last.at >= DAY
    }
    fun alertFor(code: Int): String? {
        val previous = history.lastOrNull { it.kind == "check" }?.code
        fun group(value: Int?) = when (value ?: -1) {
            -1 -> 0
            404,410 -> 1
            in 200..299 -> 2
            else -> 3
        }
        if (group(previous) == group(code)) return null
        return when (group(code)) {
            1 -> "A saved link is unavailable. Deletion remains unconfirmed."
            2 -> if (previous in setOf(404,410)) "A page responds again. Review it for your details."
                else "A monitored page responds. Check whether your details appear."
            else -> "A page check was inconclusive. Review the listing manually."
        }
    }

    val requestAt get() = history.lastOrNull { it.kind == "requested" }?.at
    val lastAction get() = history.lastOrNull { it.kind != "check" }
    val followUpAt get() = lastAction?.takeIf { it.kind in setOf("requested", "followup", "escalated") }?.at?.plus(30 * DAY)
    val inconclusive get() = history.lastOrNull()?.let {
        it.kind == "check" && it.code !in 200..299 && it.code !in setOf(404, 410)
    } == true
    val tracked get() = requestAt != null || lastAction?.kind in setOf("refused","followup","escalated","unanswered","confirmed")
    fun needsFollowUp(now: Long): Boolean {
        val last = lastAction ?: return false
        return when (last.kind) {
            "visible" -> requestAt != null
            "refused","unanswered" -> true
            "requested","followup","escalated" -> now - last.at >= 30 * DAY
            else -> false
        }
    }
    fun nextStep(now: Long) = when (lastAction?.kind) {
        "refused" -> "You recorded a refusal. Keep the reply and ask for the reason and appeal process."
        "unanswered" -> "You recorded no reply. Follow up through the published privacy contact and keep the receipt."
        "visible" -> if (tracked) "Still visible when you checked. Send the URL and prior request date to the privacy contact." else "Use the site’s privacy or removal process."
        "confirmed" -> "You recorded confirmation. Check the listing and search for other copies."
        "absent" -> "You reported the details missing. Keep the receipt and recheck later."
        "escalated" -> "Escalation recorded. Retain the case reference and check for a reply."
        else -> if (needsFollowUp(now)) "Review due after 30 days. Check for a reply and follow up if needed."
            else if (tracked) "Check your inbox for a verification step or response."
            else "Use the site’s published privacy contact to request removal."
    }
    fun reviewDue(now: Long): Boolean {
        if (needsFollowUp(now)) return true
        val last = history.lastOrNull()
        val days = when (last?.kind) {
            "absent" -> 90
            "confirmed" -> 1
            "check" -> if (last.code in setOf(404,410) && history.asReversed()
                .takeWhile { it.kind != "visible" && (it.kind != "check" || it.code in setOf(404,410)) }
                .any { it.kind == "check" && last.at - it.at >= DAY }) 90 else 1
            else -> 30
        }
        return now - (last?.at ?: seenAt) >= days * DAY
    }
    fun record(kind: String, now: Long, code: Int = 0): Listing {
        require(kind in listOf("visible","absent","confirmed","requested","check","refused","unanswered","followup","escalated"))
        // Daily availability checks must not displace the user's request history.
        val events = history + Observation(kind,now,code)
        val keep = events.indices.filter { events[it].kind == "check" }.takeLast(60).toSet()
        return copy(history = events.filterIndexed { i, obs -> obs.kind != "check" || i in keep })
    }

    fun status(now: Long): String {
        val lastSeen = history.indexOfLast { it.kind == "visible" }
        val recent = history.drop(lastSeen+1)
        val confirmed = recent.any { it.kind == "confirmed" }
        val latest = recent.lastOrNull { it.kind == "check" || it.kind == "absent" }
        return when {
            lastAction?.kind == "refused" -> "Refusal recorded by you"
            lastAction?.kind == "unanswered" -> "No reply recorded by you"
            latest == null && lastSeen >= 0 && lastAction?.kind == "visible" -> "Visible when you last checked"
            latest == null && confirmed -> "Broker confirmation recorded · check the page"
            latest == null && recent.any { it.kind == "requested" } -> "Requested · awaiting evidence"
            latest == null -> "Reported visible by you"
            now - latest.at !in 0L..90L*DAY -> "Due for a fresh check"
            latest.kind == "absent" -> "You reported the details missing"
            latest.code in setOf(404,410) -> {
                val misses = recent.takeLastWhile { it.kind != "check" || it.code in setOf(404,410) }
                val first = misses.firstOrNull { it.kind == "check" }
                if (first != null && latest.at-first.at >= DAY)
                    if (confirmed) "Broker confirmation recorded · URL unavailable twice"
                    else "URL unavailable twice · broker confirmation unknown"
                else "URL unavailable · check again after 24 hours"
            }
            latest.code in 200..299 -> "Page responds · inspect the details"
            else -> "Inconclusive · check manually"
        }
    }

    companion object {
        const val DAY = 86_400_000L
        val categories = listOf("Name","Age","City","State or region","Phone","Email","Address","Birth date","Relatives","Work","Photos","Social profile","Financial","ID document","Other")
        fun normalize(input: String): String? = runCatching {
            val value = input.trim()
            require(value.length in 4..1024)
            val u = URI(if ("://" in value) value else "https://$value")
            val host = requireNotNull(u.host).lowercase()
            require(u.scheme.equals("https",true) && u.rawAuthority.equals(host,true) &&
                host.matches(Regex("""[a-z0-9.-]+\.[a-z]{2,}""")) && host.substringAfterLast('.') !in setOf("internal","local","localhost","lan","home"))
            require(u.rawQuery == null && u.rawFragment == null && u.path.none { it.isISOControl() || it == '\\' })
            require(u.normalize().rawPath == u.rawPath && !u.path.split('/').any { it == ".." || it == "." })
            "https://$host" + u.rawPath.ifEmpty { "/" }
        }.getOrNull()
    }
}

internal object ListingEvidence {
    fun file(ctx: android.content.Context) = File(ctx.noBackupFilesDir, "listing-evidence.v1")
    @Synchronized fun read(file: File) = PrivateRecords(file).read { Json.decodeFromString<List<Listing>>(it) }.orEmpty()
    @Synchronized fun replace(file: File, old: Listing?, next: Listing?): List<Listing> {
        val store = PrivateRecords(file)
        val all = store.read { Json.decodeFromString<List<Listing>>(it) }.orEmpty()
        val key = requireNotNull(old?.url ?: next?.url)
        require(all.find { it.url == key } == old)
        if (next != null) require(next.url == key && Listing.normalize(key) == key &&
            next.types.isNotEmpty() && Listing.categories.containsAll(next.types) && (!next.watching || next.canWatch))
        val updated = listOfNotNull(next) + all.filterNot { it.url == key }
        store.write(Json.encodeToString(updated))
        return updated
    }

    /** Only user-selected public pages on directory hosts. No redirects, page content, or credentials. */
    fun check(listing: Listing, automatic: Boolean = false): Int {
        require(listing.checkable)
        PrivacyActivity.note(if (automatic) PrivacyActivity.Use.AUTO else PrivacyActivity.Use.BROKER,listing.host)
        val conn = URI(listing.url).toURL().openObservedConnection("Listing check") as HttpsURLConnection
        return try {
            conn.instanceFollowRedirects = false
            conn.useCaches = false
            conn.requestMethod = "GET"
            conn.connectTimeout = 8000
            conn.readTimeout = 10000
            conn.responseCode
        } finally { conn.disconnect() }
    }
}
