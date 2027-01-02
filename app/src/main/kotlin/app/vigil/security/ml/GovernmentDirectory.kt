package app.vigil.security.ml

import android.content.Context
import java.io.InputStream
import java.util.Locale

/** Registry context is deliberately separate from URL reputation and mail authentication. */
data class GovernmentDomain(val domain: String, val organization: String, val contact: Boolean)

internal object GovernmentDirectory {
    const val ASSET = "registry/us-gov.tsv"
    private val hostPattern = Regex("""(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+gov""")
    private data class Entry(val organization: String, val role: String)
    @Volatile var openAsset: (() -> InputStream)? = null
    @Volatile private var records: Map<String, Entry>? = null

    @Synchronized internal fun load(input: InputStream) {
        input.bufferedReader().useLines { rows ->
            if (records != null) return
            records = rows.associate { line ->
                val (domain, organization, role) = line.split('\t')
                domain to Entry(organization, role)
            }
        }
    }

    fun find(ctx: Context?, host: String, address: String = ""): GovernmentDomain? {
        if (host.length !in 5..253 || !host.endsWith(".gov", true)) return null
        val h = host.lowercase(Locale.ROOT)
        if (!hostPattern.matches(h)) return null
        if (records == null) {
            // A missing directory never prevents security checks from running.
            try { load(ctx?.assets?.open(ASSET) ?: openAsset?.invoke() ?: return null) } catch (_: Exception) { return null }
        }
        val domain = h.dropLast(4).substringAfterLast('.') + ".gov"
        val entry = records?.get(domain) ?: return null
        val exact = h == domain && entry.role != "-" && address.equals(entry.role + "@" + domain, true)
        return GovernmentDomain(domain, entry.organization, exact)
    }

    fun sender(ctx: Context?, from: String, address: String): GovernmentDomain? {
        if (from.length > 512 || from.count { it == '@' } != 1 || from.any { it in "\r\n;," } ||
            address.startsWith('@') || address.any { it.isWhitespace() }) return null
        if (!from.trim().equals(address, true) && !from.trim().endsWith("<" + address + ">", true)) return null
        return find(ctx, address.substringAfter('@', ""), address)
    }
}
