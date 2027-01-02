package app.vigil.security.core

import app.vigil.security.callerid.CallerId
import java.net.URI
import java.util.Locale
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put

/** A deliberately small boundary between private feedback and an optional public report. */
internal class ReportTarget private constructor(val type: String, val value: String) {
    override fun toString() = "ReportTarget($type)"
    fun payload() = buildJsonObject { put("type", type); put("value", value) }

    companion object {
        private val domain = Regex("""(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{1,62}""")
        private val address = Regex("""[a-z0-9_+.'%-]{1,64}@[^@\s]+""")
        private val displayed = Regex("""[^<>@\r\n,;]{0,150}<([^<>\s]+)>""")
        private val number = Regex("""\+?[0-9 ().-]{7,32}""")
        private fun host(raw: String): String? = raw.lowercase(Locale.ROOT).removeSuffix(".").takeIf {
            it.length <= 200 && domain.matches(it) &&
                it.substringAfterLast('.') !in setOf("local","localhost","lan","home","internal","invalid","test","example","onion")
        }

        fun of(kind: EventKind, source: String, region: String = ""): ReportTarget? {
            if (source.length > 2048 || source.any { it.isISOControl() }) return null
            val raw = source.trim()
            return when (kind) {
                EventKind.CALL, EventKind.SMS -> {
                    if (!number.matches(raw)) return null
                    val value = CallerId.norm(raw,region)
                    if (value.isEmpty()) null else ReportTarget("phone",value)
                }
                EventKind.EMAIL -> {
                    val email = (displayed.matchEntire(raw)?.groupValues?.get(1) ?: raw).lowercase(Locale.ROOT)
                    if (email.startsWith('.') || ".." in email || ".@" in email || email.endsWith('.') || email.length > 200 || !address.matches(email) || host(email.substringAfter('@')) == null) return null
                    ReportTarget("email",email)
                }
                EventKind.LINK -> {
                    val uri = runCatching { URI(if ("://" in raw) raw else "https://$raw") }.getOrNull() ?: return null
                    if (uri.rawUserInfo != null || uri.scheme.orEmpty().lowercase(Locale.ROOT) !in setOf("http","https")) return null
                    val domain = host(uri.host ?: return null)?.removePrefix("www.") ?: return null
                    if ('.' !in domain) null else ReportTarget("website",domain)
                }
                else -> null
            }
        }
    }
}
