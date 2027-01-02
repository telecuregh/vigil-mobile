package app.vigil.security.knowledge

import kotlinx.serialization.json.Json
import java.security.MessageDigest

/** Checks an Ed25519 signature. The app uses BouncyCastle ([BouncyCastleEd25519]); tests can supply another checker. */
fun interface SignatureCheck {
    fun verify(publicKey: ByteArray, message: ByteArray, signature: ByteArray): Boolean
}

/** Why a pack or manifest was turned down. [plain] is what the Knowledge screen shows, so it avoids jargon. */
enum class Refusal(val plain: String) {
    UNREADABLE("The update could not be read."),
    TOO_LARGE("The update is larger than ShieldLark accepts."),
    WRONG_SIZE("The download was incomplete or changed on the way."),
    WRONG_HASH("The download does not match what ShieldLark's server signed."),
    BAD_SIGNATURE("The update is not signed by ShieldLark, so it was not used."),
    NOT_NEWER("The update is not newer than knowledge this phone has already had."),
    NEEDS_NEWER_APP("This knowledge update needs a newer version of ShieldLark. Update the app first."),
    BAD_CONTENT("The update contains something ShieldLark does not accept, so it was not used."),
}

/** The result of checking downloaded pack bytes against their manifest. */
sealed class PackCheck {
    data class Accepted(val manifest: PackManifest, val pack: KnowledgePack) : PackCheck()
    /** [detail] names the exact field for the crash log and the report; the person is shown [reason].plain. */
    data class Refused(val reason: Refusal, val detail: String = "") : PackCheck()
}

/**
 * Decides whether a downloaded knowledge pack may replace the one on this phone.
 *
 * Nothing is trusted until all of these hold: the manifest carries a valid Ed25519 signature from Vigil's license key,
 * the bytes have exactly the signed size and SHA-256, the version is higher than the one already installed (so an old
 * pack can never be replayed), this app is new enough for it, and every field passes [PackRules]. Any failure keeps the
 * current pack. This file is pure Kotlin so the whole decision is unit-tested.
 */
class PackVerifier(
    publicKeyHex: String,
    private val appVersionCode: Int,
    private val signature: SignatureCheck,
) {
    private val publicKey: ByteArray? = hex(publicKeyHex.trim())?.takeIf { it.size == 32 }

    /** Reads the manifest JSON. Null when it is not a well-formed manifest. */
    fun parseManifest(bytes: ByteArray): PackManifest? {
        if (bytes.isEmpty() || bytes.size > MAX_MANIFEST_BYTES) return null
        val manifest = runCatching { json.decodeFromString<PackManifest>(bytes.decodeToString(throwOnInvalidSequence = true)) }.getOrNull() ?: return null
        val shapeOk = manifest.version > 0 && manifest.issuedAt > 0 && manifest.minApp >= 0 &&
            manifest.size > 0 && SHA256.matches(manifest.sha256) && SIGNATURE.matches(manifest.signature)
        return manifest.takeIf { shapeOk }
    }

    /**
     * Checked before downloading the pack, so a forged or stale manifest never costs a download. Null means go ahead.
     *
     * `minApp` is the one field the signature does not cover (the signed text is fixed with the server). Someone who could
     * change it on the way could only make this phone skip an update, which dropping the connection does as well, or
     * offer an older app a pack it was not meant for. That pack is still Vigil's own signed bytes, and `format` inside
     * those bytes and every rule in [PackRules] decide whether this app can use it.
     */
    fun checkManifest(manifest: PackManifest, currentVersion: Int): PackCheck.Refused? {
        if (manifest.version <= 0 || manifest.issuedAt <= 0 || manifest.size <= 0 || !SHA256.matches(manifest.sha256))
            return PackCheck.Refused(Refusal.UNREADABLE, "manifest fields")
        if (manifest.size > PackLimits.MAX_BYTES) return PackCheck.Refused(Refusal.TOO_LARGE, "size ${manifest.size}")
        if (!isSigned(manifest)) return PackCheck.Refused(Refusal.BAD_SIGNATURE, "version ${manifest.version}")
        if (manifest.version <= currentVersion) return PackCheck.Refused(Refusal.NOT_NEWER, "version ${manifest.version} <= $currentVersion")
        if (manifest.minApp > appVersionCode) return PackCheck.Refused(Refusal.NEEDS_NEWER_APP, "needs app ${manifest.minApp}, this is $appVersionCode")
        return null
    }

    /** The full check of the exact downloaded bytes. [currentVersion] is the version installed now (0 for the seed). */
    fun checkPack(manifest: PackManifest, bytes: ByteArray, currentVersion: Int): PackCheck {
        checkManifest(manifest, currentVersion)?.let { return it }
        if (bytes.size.toLong() > PackLimits.MAX_BYTES) return PackCheck.Refused(Refusal.TOO_LARGE, "bytes ${bytes.size}")
        if (bytes.size.toLong() != manifest.size) return PackCheck.Refused(Refusal.WRONG_SIZE, "got ${bytes.size}, signed ${manifest.size}")
        if (sha256Hex(bytes) != manifest.sha256) return PackCheck.Refused(Refusal.WRONG_HASH, "sha256")
        val pack = decode(bytes) ?: return PackCheck.Refused(Refusal.UNREADABLE, "pack JSON")
        if (pack.version != manifest.version || pack.issuedAt != manifest.issuedAt)
            return PackCheck.Refused(Refusal.BAD_CONTENT, "pack says version ${pack.version}, manifest says ${manifest.version}")
        PackRules.problem(pack)?.let { return PackCheck.Refused(Refusal.BAD_CONTENT, it) }
        return PackCheck.Accepted(manifest, pack)
    }

    /**
     * A pack already stored on this phone is checked again every time it is loaded, so a file changed on disk is never
     * used. The rollback rule does not apply here (it is the installed pack), everything else does.
     */
    fun recheckStored(manifest: PackManifest, bytes: ByteArray): PackCheck = checkPack(manifest, bytes, currentVersion = manifest.version - 1)

    /** True when Vigil's key signed this manifest's version, hash, size and date. Says nothing about any pack bytes. */
    fun isSigned(manifest: PackManifest): Boolean {
        val key = publicKey ?: return false
        val sig = hex(manifest.signature)?.takeIf { it.size == 64 } ?: return false
        return runCatching { signature.verify(key, manifest.signedText().toByteArray(Charsets.UTF_8), sig) }.getOrDefault(false)
    }

    companion object {
        /** A manifest is six short fields; anything bigger is not a manifest. */
        const val MAX_MANIFEST_BYTES = 4096
        private val SHA256 = Regex("[0-9a-f]{64}")
        private val SIGNATURE = Regex("[0-9a-f]{128}")
        internal val json = Json { ignoreUnknownKeys = true }

        fun sha256Hex(bytes: ByteArray): String =
            MessageDigest.getInstance("SHA-256").digest(bytes).joinToString("") { "%02x".format(it) }

        /** Lowercase hex only, as the contract says; anything else is not a value Vigil's server produced. */
        internal fun hex(text: String): ByteArray? {
            if (text.length % 2 != 0 || text.any { it !in '0'..'9' && it !in 'a'..'f' }) return null
            return ByteArray(text.length / 2) { i -> text.substring(i * 2, i * 2 + 2).toInt(16).toByte() }
        }

        internal fun decode(bytes: ByteArray): KnowledgePack? = runCatching {
            json.decodeFromString<KnowledgePack>(bytes.decodeToString(throwOnInvalidSequence = true))
        }.getOrNull()

        /**
         * The seed pack ships inside the signed app, so it needs no signature of its own. It must still be version 0
         * and pass every content rule, so a build mistake shows up as a failed unit test instead of a broken assistant.
         */
        fun checkSeed(bytes: ByteArray): PackCheck {
            if (bytes.size.toLong() > PackLimits.MAX_BYTES) return PackCheck.Refused(Refusal.TOO_LARGE, "seed bytes ${bytes.size}")
            val pack = decode(bytes) ?: return PackCheck.Refused(Refusal.UNREADABLE, "seed JSON")
            if (pack.version != 0) return PackCheck.Refused(Refusal.BAD_CONTENT, "seed version must be 0")
            PackRules.problem(pack)?.let { return PackCheck.Refused(Refusal.BAD_CONTENT, it) }
            return PackCheck.Accepted(PackManifest(0, pack.issuedAt, sha256Hex(bytes), bytes.size.toLong(), 0, ""), pack)
        }
    }
}

/**
 * Field-by-field rules for format 1. The counts and phrase sizes come from [PackLimits]; the text sizes below are this
 * app's own generous ceilings (the server stays well under them). A pack only carries knowledge, wording patterns and
 * indicators, so there is no field here that could mark something safe or switch a protection off.
 */
object PackRules {
    const val MAX_TITLE = 200
    const val MAX_SUMMARY = 4_000
    const val MAX_LINE = 800
    const val MAX_LINES = 40
    const val MAX_LINKS = 40
    const val MAX_KEYWORDS = 80
    const val MAX_REGIONS = 60
    const val MAX_LABEL = 240
    const val MAX_URL = 2_048
    const val MAX_WHY = 400
    const val MAX_SOURCES = 12
    /** Phrases that must not appear. The format has no limit of its own, so this app uses the per-group one. */
    const val MAX_NONE_PHRASES = PackLimits.MAX_PHRASES_PER_GROUP
    val SEVERITIES = setOf("check", "alert")
    val INDICATOR_TYPES = setOf("domain", "url", "sha256", "phone")

    private val ID = Regex("[a-z0-9][a-z0-9._-]{0,79}")
    private val CATEGORY = Regex("[a-z0-9][a-z0-9_-]{0,39}")
    private val REGION = Regex("[A-Za-z]{2}")
    private val DOMAIN = Regex("(?=.{4,253}$)([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?\\.)+[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?")
    private val URL_HEAD = Regex("https?://[a-z0-9_.-]+(:[0-9]{1,5})?(/.*)?")
    private val SHA256 = Regex("[0-9a-f]{64}")
    private val PHONE = Regex("\\+[0-9]{6,15}")

    /** The first rule the pack breaks, as "where: what", or null when the whole pack is acceptable. */
    fun problem(pack: KnowledgePack): String? {
        if (pack.format != 1) return "format ${pack.format} is not supported"
        if (pack.version < 0 || pack.issuedAt < 0) return "version or date is negative"
        if (pack.playbooks.size > PackLimits.MAX_PLAYBOOKS) return "too many playbooks (${pack.playbooks.size})"
        if (pack.patterns.size > PackLimits.MAX_PATTERNS) return "too many patterns (${pack.patterns.size})"
        if (pack.indicators.size > PackLimits.MAX_INDICATORS) return "too many indicators (${pack.indicators.size})"

        val playbookIds = HashSet<String>()
        for (p in pack.playbooks) {
            val at = "playbook ${p.id.take(40)}"
            if (!ID.matches(p.id)) return "$at: id"
            if (!playbookIds.add(p.id)) return "$at: id used twice"
            if (!text(p.title, MAX_TITLE, required = true)) return "$at: title"
            if (p.category.isNotEmpty() && !CATEGORY.matches(p.category)) return "$at: category"
            if (p.regions.isEmpty() || p.regions.size > MAX_REGIONS || p.regions.any { it != "*" && !REGION.matches(it) }) return "$at: regions"
            if (!text(p.summary, MAX_SUMMARY)) return "$at: summary"
            if (!lines(p.signs)) return "$at: signs"
            if (!lines(p.steps)) return "$at: steps"
            if (!links(p.report)) return "$at: report links"
            if (!links(p.sources)) return "$at: sources"
            if (p.keywords.size > MAX_KEYWORDS || p.keywords.any { !text(it, PackLimits.MAX_PHRASE_CHARS, required = true) }) return "$at: keywords"
            if (p.updated < 0) return "$at: updated"
        }

        val patternIds = HashSet<String>()
        for (p in pack.patterns) {
            val at = "pattern ${p.id.take(40)}"
            if (!ID.matches(p.id)) return "$at: id"
            if (!patternIds.add(p.id)) return "$at: id used twice"
            if (p.category.isNotEmpty() && !CATEGORY.matches(p.category)) return "$at: category"
            if (!text(p.label, MAX_LABEL)) return "$at: label"
            if (p.severity !in SEVERITIES) return "$at: severity '${p.severity.take(20)}'"
            if (p.all.isEmpty() || p.all.size > PackLimits.MAX_GROUPS) return "$at: ${p.all.size} groups"
            for (group in p.all) {
                if (group.isEmpty() || group.size > PackLimits.MAX_PHRASES_PER_GROUP) return "$at: ${group.size} phrases in a group"
                if (group.any { !phrase(it) }) return "$at: phrase"
            }
            if (p.none.size > MAX_NONE_PHRASES || p.none.any { !phrase(it) }) return "$at: none-phrases"
            if (p.since < 0) return "$at: since"
        }

        for ((i, ind) in pack.indicators.withIndex()) {
            val at = "indicator $i"
            if (ind.type !in INDICATOR_TYPES) return "$at: type '${ind.type.take(20)}'"
            val valueOk = when (ind.type) {
                "domain" -> DOMAIN.matches(ind.value) && !ind.value.startsWith("www.")
                "url" -> ind.value.length <= MAX_URL && URL_HEAD.matches(ind.value) && '?' !in ind.value && '#' !in ind.value &&
                    ind.value.none { it.isWhitespace() || it.isISOControl() }
                "sha256" -> SHA256.matches(ind.value)
                else -> PHONE.matches(ind.value)
            }
            if (!valueOk) return "$at: ${ind.type} value"
            if (ind.confidence !in 0..100) return "$at: confidence ${ind.confidence}"
            if (ind.sources.size > MAX_SOURCES || ind.sources.any { !text(it, PackLimits.MAX_PHRASE_CHARS, required = true) }) return "$at: sources"
            if (ind.expires < 0) return "$at: expiry"
            if (!text(ind.why, MAX_WHY)) return "$at: why"
        }
        return null
    }

    /** A phrase must survive normalization with something to match on, and fit the size limit both before and after. */
    private fun phrase(raw: String): Boolean {
        if (raw.length > PackLimits.MAX_PHRASE_CHARS || !clean(raw)) return false
        val n = PackText.normalize(raw)
        return n.length in 2..PackLimits.MAX_PHRASE_CHARS && n.any { it.isLetterOrDigit() }
    }

    private fun lines(list: List<String>) = list.size <= MAX_LINES && list.all { text(it, MAX_LINE, required = true) }

    private fun links(list: List<PackLink>) = list.size <= MAX_LINKS && list.all { link ->
        text(link.label, MAX_LABEL, required = true) &&
            (link.url.isEmpty() || (link.url.length <= MAX_URL && link.url.startsWith("https://") && link.url.length > 8 &&
                link.url.none { it.isWhitespace() || it.isISOControl() } && clean(link.url)))
    }

    private fun text(value: String, max: Int, required: Boolean = false) =
        value.length <= max && (!required || value.isNotBlank()) && clean(value)

    /**
     * Text is shown to the person as written, so it may not carry control characters or the Unicode direction
     * overrides that can make a web address read differently from what it is. Line breaks and tabs are fine.
     */
    private fun clean(value: String) = value.none { c ->
        (c.isISOControl() && c != '\n' && c != '\t') || c in '\u202A'..'\u202E' || c in '\u2066'..'\u2069'
    }
}
