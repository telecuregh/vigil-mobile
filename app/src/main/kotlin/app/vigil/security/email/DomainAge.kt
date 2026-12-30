package app.vigil.security.email

import android.content.Context
import app.vigil.security.BuildConfig
import app.vigil.security.core.Prefs
import app.vigil.security.enterprise.EnterpriseClient
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.intOrNull
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import java.net.HttpURLConnection
import java.net.URL

/**
 * How long ago a domain was registered. Scam senders and scam sites are usually days old; real companies are years old.
 * The phone can't read registration records itself, so Vigil's server looks them up. Only the bare domain name is sent
 * (never an address or any message text), only for domains Vigil doesn't already know, and only while "Look up
 * unfamiliar senders" is on. Answers are remembered on the phone, so each domain is asked about once.
 */
object DomainAge {
    private const val DAY = 86_400_000L
    private fun sp(ctx: Context) = ctx.getSharedPreferences("domain_age", Context.MODE_PRIVATE)

    /** Blocking: call from a background thread. Days since registration, or null when it can't be known. */
    fun days(ctx: Context, domain: String): Int? {
        if (domain.isBlank() || !Prefs.senderLookup || !app.vigil.security.license.Licensing.has(app.vigil.security.license.Licensing.Feature.AI_CHECK)) return null
        val p = sp(ctx); val today = System.currentTimeMillis() / DAY
        // Stored as "day it was registered, day it was asked": a found date is kept, "unknown" is asked again after a day.
        p.getString(domain, null)?.split(',')?.let { v ->
            val born = v.getOrNull(0)?.toLongOrNull(); val asked = v.getOrNull(1)?.toLongOrNull() ?: 0
            if (born != null && born >= 0) return (today - born).toInt()
            if (today - asked < 1) return null
        }
        val age = fetch(ctx, domain)
        runCatching {
            if (p.all.size > 3000) p.edit().clear().apply()
            p.edit().putString(domain, "${if (age != null) today - age else -1},$today").apply()
        }
        return age
    }

    private fun fetch(ctx: Context, domain: String): Int? = runCatching {
        val body = buildJsonObject { put("domains", buildJsonArray { add(kotlinx.serialization.json.JsonPrimitive(domain)) }) }
        val c = (URL(EnterpriseClient.baseUrl() + "/api/assistant/domain-age").openConnection() as HttpURLConnection).apply {
            requestMethod = "POST"; connectTimeout = 6_000; readTimeout = 9_000; doOutput = true
            setRequestProperty("Content-Type", "application/json"); setRequestProperty("User-Agent", "Vigil/${BuildConfig.VERSION_NAME}")
            EnterpriseClient.authHeaders(ctx).forEach { (k, v) -> setRequestProperty(k, v) }
        }
        c.outputStream.use { it.write(body.toString().toByteArray()) }
        if (c.responseCode != 200) return null
        Json.parseToJsonElement(c.inputStream.use { it.readBytes().toString(Charsets.UTF_8) }).jsonObject["ages"]?.jsonObject
            ?.get(domain)?.jsonPrimitive?.intOrNull
    }.getOrNull()
}
