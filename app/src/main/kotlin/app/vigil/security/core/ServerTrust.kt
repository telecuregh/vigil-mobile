package app.vigil.security.core

import app.vigil.security.BuildConfig

/** Is a console/server address the official Vigil server? Links can carry any address, so anything else gets a clear warning first. */
object ServerTrust {
    fun host(url: String): String = runCatching { java.net.URI(url.trim()).host?.lowercase().orEmpty() }.getOrDefault("")
    /** Blank means the official server. An address that cannot be read is never the same as another. */
    fun same(a: String, b: String): Boolean = host(a.ifBlank { BuildConfig.ENTERPRISE_URL }).let { it.isNotEmpty() && it == host(b.ifBlank { BuildConfig.ENTERPRISE_URL }) }
    fun isOfficial(url: String): Boolean {
        val h = host(url); val official = host(BuildConfig.ENTERPRISE_URL)
        return h.isNotEmpty() && official.isNotEmpty() && (h == official || h.endsWith(".$official"))
    }
}
