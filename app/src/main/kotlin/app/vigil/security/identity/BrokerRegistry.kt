package app.vigil.security.identity

import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json

@Serializable
internal data class Registration(
    val id: String, val name: String, val alias: String, val hosts: List<String>,
    val email: String, val notice: String
)

internal class BrokerRegistry(json: String) {
    val records = Json.decodeFromString<List<Registration>>(json)
    // Keep all matches. Several registrants can declare the same domain.
    private val index = records.flatMap { record -> record.hosts.map { it to record } }
        .groupBy({ it.first },{ it.second })
    fun lookup(host: String) = index[host.lowercase().removePrefix("www.")].orEmpty()
    fun search(query: String): List<Registration> {
        val q = query.trim()
        if (q.isBlank()) return emptyList()
        return records.filter { it.id == q || it.name.contains(q,true) || it.alias.contains(q,true) ||
            it.hosts.any { host -> host.contains(q,true) } }
    }
}
