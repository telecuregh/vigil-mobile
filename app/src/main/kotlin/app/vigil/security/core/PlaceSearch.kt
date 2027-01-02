package app.vigil.security.core

import app.vigil.security.traffic.Outbound
import app.vigil.security.traffic.observedStatus

import app.vigil.security.traffic.openObservedConnection

import android.content.Context
import app.vigil.security.BuildConfig
import app.vigil.security.enterprise.EnterpriseClient
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.doubleOrNull
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import java.net.HttpURLConnection
import java.net.URL

/**
 * Live place search for the map: an address, a town, a business, a landmark. The phone asks Vigil's server, which asks
 * OpenStreetMap's search service on everyone's behalf (that service allows one question a second in total, so the
 * server queues and remembers answers). Needs the internet; only what the person typed is sent.
 */
object PlaceSearch {
    data class Place(val name: String, val lat: Double, val lon: Double)
    sealed interface Result { data class Found(val places: List<Place>) : Result; data class Failed(val why: String) : Result }

    /** Blocking: call from a background thread. */
    fun search(ctx: Context, query: String): Result = runCatching {
        val c = (URL(EnterpriseClient.baseUrl() + "/api/assistant/places").openObservedConnection("Place search") as HttpURLConnection).apply {
            instanceFollowRedirects = false; requestMethod = "POST"; connectTimeout = 8_000; readTimeout = 25_000; doOutput = true
            setRequestProperty("Content-Type", "application/json"); setRequestProperty("User-Agent", "ShieldLark/${BuildConfig.VERSION_NAME}")
            EnterpriseClient.authHeaders(ctx).forEach { (k, v) -> setRequestProperty(k, v) }
        }
        c.outputStream.use { it.write(buildJsonObject { put("q", JsonPrimitive(query.trim().take(200))) }.toString().toByteArray()) }
        when (val code = c.observedStatus(Outbound.PLACE)) {
            200 -> Result.Found(Json.parseToJsonElement(c.inputStream.use { it.readBytes().toString(Charsets.UTF_8) }).jsonObject["places"]!!.jsonArray.mapNotNull { e ->
                val o = e.jsonObject
                Place(o["name"]?.jsonPrimitive?.content ?: return@mapNotNull null, o["lat"]?.jsonPrimitive?.doubleOrNull ?: return@mapNotNull null,
                    o["lon"]?.jsonPrimitive?.doubleOrNull ?: return@mapNotNull null)
            })
            429 -> Result.Failed("You have reached today's search limit. The map still works.")
            503 -> Result.Failed("Search is busy right now. Try again in a moment.")
            else -> Result.Failed("Search did not work (code $code).")
        }
    }.getOrElse { Result.Failed("Search needs an internet connection. Saved map areas still work offline.") }
}
