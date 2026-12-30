package app.vigil.security.knowledge

import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable

/**
 * The knowledge pack format (format 1). A pack is plain data that Vigil's server signs and phones download:
 * scam playbooks the assistant answers from, extra wording patterns for the detectors, and threat indicators.
 * A pack can only add knowledge and detections. It has no way to mark anything safe, switch a protection off or run code.
 */
@Serializable
data class KnowledgePack(
    val format: Int = 1,
    val version: Int = 0,
    val issuedAt: Long = 0,
    val playbooks: List<Playbook> = emptyList(),
    val patterns: List<PackPattern> = emptyList(),
    val indicators: List<PackIndicator> = emptyList(),
    /**
     * Newer rules for the app check, or null. Read by malware/AppRules, which refuses anything malformed on its own, so a
     * fault in them never costs the rest of the pack. Apps from before this field ignore it (still format 1).
     */
    val appRules: kotlinx.serialization.json.JsonElement? = null,
    /** Hacked companies, or null. Read by breachlist/BreachList, which leaves out malformed entries on its own. Older apps ignore it. */
    val breaches: kotlinx.serialization.json.JsonElement? = null,
)

/** One vetted piece of security knowledge: what a scam or threat is, how to spot it and what to do. */
@Serializable
data class Playbook(
    val id: String,
    val title: String,
    val category: String = "",
    /** ISO country codes this applies to, or "*" for everywhere. */
    val regions: List<String> = listOf("*"),
    val summary: String = "",
    val signs: List<String> = emptyList(),
    val steps: List<String> = emptyList(),
    /** Where to report it (name and web address). */
    val report: List<PackLink> = emptyList(),
    /** Extra words people use when asking about this, to help search find it. */
    val keywords: List<String> = emptyList(),
    /** Where the facts came from. */
    val sources: List<PackLink> = emptyList(),
    val updated: Long = 0,
)

@Serializable
data class PackLink(val label: String, val url: String = "")

/**
 * Extra wording a detector should look for. Deliberately not a regular expression: a pattern is groups of plain phrases,
 * so a bad pack can at worst cause a false alarm, never hang or run anything.
 */
@Serializable
data class PackPattern(
    val id: String,
    val category: String = "",
    val label: String = "",
    /** Every group must match. A group matches when any one of its phrases appears in the message. */
    val all: List<List<String>> = emptyList(),
    /** If any of these phrases appears, the pattern does not match. */
    val none: List<String> = emptyList(),
    /** "check" (listed quietly for the person to look at) or "alert". */
    val severity: String = "check",
    /** Quiet patterns are only counted, never shown, until the server promotes them. */
    val quiet: Boolean = true,
    val since: Long = 0,
)

/** One threat indicator. Types: "domain", "url", "sha256", "phone". Values arrive already normalized by the server. */
@Serializable
data class PackIndicator(
    @SerialName("t") val type: String,
    @SerialName("v") val value: String,
    /** 0 to 100. */
    @SerialName("c") val confidence: Int = 0,
    @SerialName("src") val sources: List<String> = emptyList(),
    /** Unix ms after which the indicator no longer counts; 0 means no expiry. */
    @SerialName("exp") val expires: Long = 0,
    val why: String = "",
)

/** What the server publishes next to a pack so a phone can decide whether to download it, and can verify it. */
@Serializable
data class PackManifest(
    val version: Int,
    val issuedAt: Long,
    /** Lowercase hex SHA-256 of the exact pack bytes. */
    val sha256: String,
    val size: Long,
    /** Lowest app versionCode that understands this pack. */
    val minApp: Int = 0,
    /** Lowercase hex Ed25519 signature over [signedText], made with the server's license key. */
    val signature: String,
) {
    /** The exact text that is signed. The prefix stops this signature from being accepted as anything else. */
    fun signedText(): String = "vigil-knowledge-v1|$version|$sha256|$size|$issuedAt"
}

object PackLimits {
    const val MAX_BYTES = 8L * 1024 * 1024
    const val MAX_PLAYBOOKS = 2_000
    const val MAX_PATTERNS = 2_000
    const val MAX_INDICATORS = 200_000
    const val MAX_PHRASE_CHARS = 80
    const val MAX_GROUPS = 6
    const val MAX_PHRASES_PER_GROUP = 40
}
