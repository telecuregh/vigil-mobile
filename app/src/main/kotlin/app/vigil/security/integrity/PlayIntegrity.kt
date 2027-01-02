package app.vigil.security.integrity

import app.vigil.security.traffic.openObservedConnection

import android.content.Context
import app.vigil.security.BuildConfig
import app.vigil.security.enterprise.EnterpriseClient
import com.google.android.gms.tasks.Tasks
import com.google.android.play.core.integrity.IntegrityManagerFactory
import com.google.android.play.core.integrity.IntegrityTokenRequest
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import java.util.concurrent.TimeUnit
import javax.net.ssl.HttpsURLConnection

/**
 * Google Play Integrity proof for requests that hand out something per phone (free trial, license seat, restore,
 * caller-ID votes). The server gives a one-time nonce; Google signs a verdict over it saying "genuine Vigil app on a
 * genuine phone". Nothing about the person is in it. Blocking: call from a background thread. Never throws.
 */
object PlayIntegrity {
    fun headers(ctx: Context): Map<String, String> = runCatching {
        val dh = EnterpriseClient.deviceUid(ctx)
        val c = (java.net.URL(EnterpriseClient.baseUrl() + "/api/public/integrity/nonce").openObservedConnection("App integrity") as HttpsURLConnection).apply {
            requestMethod = "POST"; connectTimeout = 8000; readTimeout = 8000; doOutput = true
            setRequestProperty("Content-Type", "application/json"); setRequestProperty("X-Device-Hash", dh)
        }
        c.outputStream.use { it.write("{\"deviceHash\":\"$dh\"}".toByteArray()) }
        if (c.responseCode >= 400) return emptyMap()
        val j = Json.parseToJsonElement(c.inputStream.use { it.readBytes().toString(Charsets.UTF_8) }).jsonObject
        val mode = j["mode"]?.jsonPrimitive?.contentOrNull ?: "off"
        if (mode == "off" || j["verified"]?.jsonPrimitive?.booleanOrNull == true) return emptyMap()
        val nonce = j["nonce"]?.jsonPrimitive?.contentOrNull ?: return emptyMap()
        // The Google Cloud project that decrypts verdicts: Vigil's Firebase project (its number is the FCM sender id).
        val project = BuildConfig.FIREBASE_SENDER_ID.toLongOrNull() ?: return emptyMap()
        val task = IntegrityManagerFactory.create(ctx.applicationContext)
            .requestIntegrityToken(IntegrityTokenRequest.builder().setNonce(nonce).setCloudProjectNumber(project).build())
        val token = Tasks.await(task, 20, TimeUnit.SECONDS).token()
        mapOf("X-Integrity-Token" to token, "X-Integrity-Nonce" to nonce, "X-Device-Hash" to dh)
    }.getOrDefault(emptyMap())
}
