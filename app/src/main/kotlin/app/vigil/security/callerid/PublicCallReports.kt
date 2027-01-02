package app.vigil.security.callerid

import app.vigil.security.traffic.Outbound
import app.vigil.security.traffic.observedStatus

import app.vigil.security.traffic.openObservedConnection

import android.content.Context
import app.vigil.security.BuildConfig
import app.vigil.security.screening.CallReport
import app.vigil.security.screening.NumberIntel
import app.vigil.security.screening.VoiceIndex
import kotlinx.serialization.json.*
import java.net.URL
import javax.net.ssl.HttpsURLConnection

/** Free, exact number check, explicitly requested by the person. Never upload the call log. */
internal object PublicCallReports {
    fun parse(data: JsonObject): CallReport? {
        fun count(key: String) = requireNotNull(data[key]?.jsonPrimitive?.intOrNull?.takeIf { it >= 0 })
        val web = count("webReports")
        val fcc = count("fcc")
        val app = count("appReports")
        val votes = count("callerReports")
        val verified = requireNotNull(data["reviewed"]?.jsonPrimitive?.booleanOrNull) && app > 0
        val warning = (data["warning"] as? JsonObject)?.get("agency")?.jsonPrimitive?.contentOrNull == "FCA"
        val category = data["webCategory"]?.jsonPrimitive?.contentOrNull.takeIf { web > 0 }
        val voice = data["voice"] as? JsonObject
        val recent = voice?.get("total")?.jsonPrimitive?.intOrNull?.takeIf { it in 1..300000 } ?: 0
        val type = voice?.get("type")?.jsonPrimitive?.contentOrNull.takeIf { recent > 0 }
        val reports = web.toLong() + app + votes
        val title = when {
            warning -> "FCA scam warning"
            verified -> "Scam report verified"
            app > 0 || category in setOf("scam","fraud","impersonation") -> "Scam reported"
            category == "telemarketing" -> "Telemarketing reported"
            category == "robocall" -> "Robocall reported"
            category == "debt collector" -> "Debt collection reported"
            votes > 0 || web > 0 -> "Spam reported"
            type == "robocall" -> "Robocall reported"
            type == "hang-up" -> "Hang-up call reported"
            fcc > 0 || recent > 0 -> "Unwanted call reported"
            else -> return null
        }
        val detail = buildList {
            if (warning) add("FCA impersonation notice")
            if (verified) add("Reviewed by ShieldLark")
            if (reports > 0) add(if (reports == 1L) "1 community report" else "$reports community reports")
            if (recent > 0) add(if (recent == 1) "1 FCC complaint in the past year" else "$recent FCC complaints in the past year")
            else if (fcc > 0) add("$fcc historical FCC complaints")
        }.joinToString(" · ")
        val scam = warning || verified || app > 0 || category in setOf("scam","fraud","impersonation")
        return CallReport(title, detail, scam || votes >= 3 || recent >= 3, scam = scam,
            voiceOnly = reports == 0L && !warning && (recent > 0 || fcc > 0))
    }

    fun check(ctx: Context, number: String): CallReport? {
        require(VoiceIndex.US.matches(number) && CallerId.canonical(number) == number)
        check(!NumberIntel.inContacts(ctx,number) && CallerId.localContact(ctx,number) == null)
        val conn = URL(BuildConfig.WEBSITE_URL.trimEnd('/') + "/api/public/numbers/check").openObservedConnection("Public caller reports") as HttpsURLConnection
        try {
            conn.instanceFollowRedirects = false
            conn.useCaches = false
            conn.requestMethod = "POST"
            conn.connectTimeout = 5000
            conn.readTimeout = 6000
            conn.doOutput = true
            conn.setRequestProperty("Content-Type","application/json")
            val body = buildJsonObject { put("number",number); put("country","US") }.toString()
            conn.outputStream.use { it.write(body.toByteArray()) }
            check(conn.observedStatus(Outbound.PHONE) == 200)
            val text = conn.inputStream.bufferedReader().use { it.readText() }
            return parse(Json.parseToJsonElement(text).jsonObject)
        } finally { conn.disconnect() }
    }
}
