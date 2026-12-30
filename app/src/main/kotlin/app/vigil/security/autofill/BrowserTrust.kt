package app.vigil.security.autofill

import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive

/**
 * The certificates an installed app is signed with, as upper-case SHA-256 hex without colons.
 * [current] are the certificates on the installed file; [history] adds the ones it was signed with before a key
 * rotation, which Android has already checked. [multiple] means several signers at once, and then all must match.
 */
data class AppCerts(val current: Set<String>, val history: Set<String>, val multiple: Boolean) {
    /** Whether an app known by the certificates in [known] is this one. */
    fun matches(known: Set<String>): Boolean = when {
        current.isEmpty() || known.isEmpty() -> false
        multiple -> known.containsAll(current)
        else -> (current + history).any { it in known }
    }
}

/**
 * The browsers whose word Vigil takes for which website is on the screen. Any app can claim to show "chase.com", so
 * the claim counts only from a package on this list that is also signed with one of its listed certificates.
 * The file is the list Google publishes for credential providers, the same one Vigil's passkeys use.
 */
class BrowserTrust private constructor(private val apps: Map<String, Set<String>>) {
    val size get() = apps.size

    fun trusts(packageName: String, certs: AppCerts): Boolean = apps[packageName]?.let { certs.matches(it) } ?: false

    companion object {
        /** Trusts nobody: used when the list cannot be read. */
        val NONE = BrowserTrust(emptyMap())

        fun normalize(fingerprint: String): String = fingerprint.filter { it != ':' && !it.isWhitespace() }.uppercase()

        /**
         * @param debugSystem whether this phone runs a "userdebug" build of Android. Certificates marked "userdebug" belong to
         *   test builds and count only there, as in the Jetpack Credentials library that reads the same file.
         * @throws IllegalArgumentException when [json] is not such a list
         */
        fun parse(json: String, debugSystem: Boolean = false): BrowserTrust {
            val root = try { Json.parseToJsonElement(json) as? JsonObject } catch (_: Exception) { null }
            val list = root?.get("apps") as? JsonArray ?: throw IllegalArgumentException("not a browser list")
            val out = HashMap<String, Set<String>>()
            for (e in list) {
                val o = e as? JsonObject ?: continue
                if (o.text("type") != "android") continue
                val info = o["info"] as? JsonObject ?: continue
                val pkg = info.text("package_name") ?: continue
                val prints = (info["signatures"] as? JsonArray).orEmpty().mapNotNull { s ->
                    val sig = s as? JsonObject ?: return@mapNotNull null
                    if (sig.text("build") == "userdebug" && !debugSystem) return@mapNotNull null
                    sig.text("cert_fingerprint_sha256")?.let(::normalize)?.takeIf { f -> f.length == 64 && f.all { it in '0'..'9' || it in 'A'..'F' } }
                }.toSet()
                if (prints.isNotEmpty()) out[pkg] = out[pkg].orEmpty() + prints
            }
            return BrowserTrust(out)
        }

        private fun JsonObject.text(key: String): String? = (this[key] as? JsonPrimitive)?.takeIf { it.isString }?.content
    }
}
