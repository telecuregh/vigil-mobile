package app.vigil.security.identity

import app.vigil.security.BuildConfig
import kotlinx.coroutines.*
import kotlinx.serialization.json.*
import okhttp3.*
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.RequestBody.Companion.toRequestBody
import java.io.IOException
import java.util.concurrent.TimeUnit
import kotlin.coroutines.resume
import kotlin.coroutines.resumeWithException

internal data class DiscoveryResult(val matches: List<BrokerMatch>, val unavailable: Boolean)

/** A single explicit self-search. No saved search history, device ID, analytics, cookies or broker visits. */
internal object BrokerSearch {
    private val client = OkHttpClient.Builder()
        .followRedirects(false).followSslRedirects(false).retryOnConnectionFailure(false)
        .cookieJar(CookieJar.NO_COOKIES).callTimeout(16, TimeUnit.SECONDS).build()
    private const val MAX_BYTES = 768L * 1024
    private const val DUCK = "https://html.duckduckgo.com/html/"
    private val service = BuildConfig.ENTERPRISE_URL.trimEnd('/') + "/api/broker-search"

    private suspend fun read(request: Request): String = suspendCancellableCoroutine { cont ->
        app.vigil.security.traffic.TrafficWatch.request(request.url.host, "Broker search")
        val call = client.newCall(request)
        cont.invokeOnCancellation { call.cancel() }
        call.enqueue(object : Callback {
            override fun onFailure(call: Call, e: IOException) {
                if (cont.isActive) cont.resumeWithException(IOException("Public search unavailable"))
            }

            override fun onResponse(call: Call, response: Response) {
                val result = runCatching {
                    response.use {
                        if (request.method == "POST") runCatching {
                            app.vigil.security.traffic.TrafficWatch.outgoing(request.url.host,
                                app.vigil.security.traffic.Outbound.BROKER, it.code)
                        }
                        check(it.code == 200)
                        val source = checkNotNull(it.body).source()
                        check(!source.request(MAX_BYTES + 1))
                        source.readUtf8()
                    }
                }
                if (cont.isActive) cont.resumeWith(result)
            }
        })
    }

    private fun request(url: String) = Request.Builder().url(url)
        .header("Cache-Control", "no-store").header("User-Agent", "ShieldLark/${BuildConfig.VERSION_NAME} Android privacy search")

    /** Capability check contains no profile fields. A private deployment can enable a licensed index. */
    suspend fun hasIndex(): Boolean = try {
        read(request(service).get().build()).trim() == "available"
    } catch (e: CancellationException) { throw e } catch (_: Exception) { false }

    internal suspend fun discover(profile: BrokerProfile, search: suspend () -> List<BrokerHit>): DiscoveryResult {
        require(profile.canSearch)
        return try {
            val hits = search()
            currentCoroutineContext().ensureActive()
            DiscoveryResult(BrokerMatching.matches(profile, hits), false)
        } catch (e: CancellationException) { throw e }
        catch (_: Exception) { DiscoveryResult(emptyList(), true) }
    }

    suspend fun run(profile: BrokerProfile, useIndex: Boolean): DiscoveryResult = withContext(Dispatchers.IO) {
        discover(profile) {
            val host = if (useIndex) java.net.URI(service).host else "html.duckduckgo.com"
            PrivacyActivity.note(PrivacyActivity.Use.DISCOVERY, host)
            if (!useIndex) {
                val body = FormBody.Builder().add("q", profile.query()).build()
                BrokerMatching.parsePage(read(request(DUCK).post(body).build()))
            } else {
                val body = buildJsonObject {
                    put("address", profile.byAddress)
                    put("terms", JsonArray(profile.terms().map { JsonPrimitive(it) }))
                }.toString().toRequestBody("application/json".toMediaType())
                val response = read(request(service).post(body).build())
                Json.parseToJsonElement(response).jsonObject.getValue("results").jsonArray.take(40).map {
                    val row = it.jsonObject
                    BrokerHit(row.getValue("url").jsonPrimitive.content, row.getValue("title").jsonPrimitive.content,
                        row.getValue("description").jsonPrimitive.content)
                }
            }
        }
    }
}
