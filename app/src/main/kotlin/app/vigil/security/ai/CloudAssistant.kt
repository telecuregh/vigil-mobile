package app.vigil.security.ai

import app.vigil.security.traffic.Outbound
import app.vigil.security.traffic.observedStatus

import app.vigil.security.traffic.openObservedConnection

import android.content.Context
import app.vigil.security.BuildConfig
import app.vigil.security.core.Prefs
import app.vigil.security.enterprise.EnterpriseClient
import kotlinx.serialization.json.*
import java.net.HttpURLConnection
import java.net.URL

/**
 * Backup brain for Ask Vigil: used only when the on-device AI isn't installed or can't answer, and only if the
 * user leaves "Use cloud AI as backup" on. Goes through Vigil's own server (the AI keys live there, never in the app).
 * Before anything is sent, email addresses, phone numbers and long numbers (card/account numbers, codes) are removed.
 */
object CloudAssistant {
    private val EMAIL = Regex("""[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}""")
    private val PHONE = Regex("""\+?\d[\d\s().-]{7,}\d""")
    private val LONGNUM = Regex("""\b\d{5,}\b""")
    fun redact(s: String) = LONGNUM.replace(PHONE.replace(EMAIL.replace(s, "[email]"), "[phone]"), "[number]")

    /** Blocking. Returns the answer, or null if offline / not allowed / server error. */
    fun chat(ctx: Context, deviceContext: String, turns: List<Pair<Boolean, String>>, question: String): String? {
        if (!Prefs.assistantCloud) return null
        return runCatching {
            val body = buildJsonObject {
                put("question", redact(question).take(2000))
                put("context", deviceContext.take(600))
                putJsonArray("history") { turns.takeLast(8).forEach { (u, t) -> addJsonObject { put("role", if (u) "user" else "assistant"); put("text", redact(t).take(1200)) } } }
            }
            val c = (URL(EnterpriseClient.baseUrl() + "/api/assistant/chat").openObservedConnection("Online assistant") as HttpURLConnection).apply {
                instanceFollowRedirects = false; requestMethod = "POST"; connectTimeout = 10_000; readTimeout = 45_000; doOutput = true
                setRequestProperty("Content-Type", "application/json"); setRequestProperty("User-Agent", "ShieldLark/${BuildConfig.VERSION_NAME}")
                Prefs.orgToken.takeIf { it.isNotBlank() }?.let { setRequestProperty("Authorization", "Bearer $it") }
                Prefs.licenseKey.takeIf { it.isNotBlank() }?.let { setRequestProperty("X-License-Key", it) }
                setRequestProperty("X-Device-Hash", EnterpriseClient.deviceUid(ctx))
            }
            c.outputStream.use { it.write(body.toString().toByteArray()) }
            if (c.observedStatus(Outbound.CHAT) != 200) return null
            val txt = c.inputStream.use { it.readBytes().toString(Charsets.UTF_8) }
            Json.parseToJsonElement(txt).jsonObject["answer"]?.jsonPrimitive?.contentOrNull?.trim()?.takeIf { it.isNotBlank() }
        }.getOrNull()
    }
}
