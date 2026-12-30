package app.vigil.security.knowledge

import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import java.security.KeyFactory
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.Signature
import java.security.spec.X509EncodedKeySpec

/**
 * Builds real signed packs for the tests. Keys and signatures are genuine Ed25519, made with the JDK (15 or newer), so
 * the tests need no extra library. [JdkEd25519] verifies the same way the app's BouncyCastle check does;
 * PackSignatureTest proves the two agree.
 */
internal object PackFixtures {
    private val json = Json { encodeDefaults = true }
    /** The fixed bytes that come before the 32 raw key bytes in the standard public key encoding. */
    private val X509_PREFIX = byteArrayOf(0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00)

    fun newKey(): KeyPair = KeyPairGenerator.getInstance("Ed25519").generateKeyPair()
    fun rawPublic(key: KeyPair): ByteArray = key.public.encoded.takeLast(32).toByteArray()
    fun hex(bytes: ByteArray) = bytes.joinToString("") { "%02x".format(it) }
    fun publicHex(key: KeyPair) = hex(rawPublic(key))

    fun sign(key: KeyPair, text: String): String {
        val s = Signature.getInstance("Ed25519")
        s.initSign(key.private)
        s.update(text.toByteArray(Charsets.UTF_8))
        return hex(s.sign())
    }

    object JdkEd25519 : SignatureCheck {
        override fun verify(publicKey: ByteArray, message: ByteArray, signature: ByteArray): Boolean = runCatching {
            val key = KeyFactory.getInstance("Ed25519").generatePublic(X509EncodedKeySpec(X509_PREFIX + publicKey))
            val s = Signature.getInstance("Ed25519")
            s.initVerify(key)
            s.update(message)
            s.verify(signature)
        }.getOrDefault(false)
    }

    fun playbook(id: String, title: String = "Gift card scam", regions: List<String> = listOf("*")) = Playbook(
        id = id, title = title, category = "scam", regions = regions,
        summary = "Someone asks you to pay with gift cards and send the codes.",
        signs = listOf("You are told to buy gift cards", "You are told to keep it secret"),
        steps = listOf("Stop. Do not buy the cards.", "Report it."),
        report = listOf(PackLink("US · FTC", "https://reportfraud.ftc.gov")),
        keywords = listOf("gift card", "itunes card"),
        sources = listOf(PackLink("FTC", "https://consumer.ftc.gov/articles/avoiding-and-reporting-gift-card-scams")),
        updated = 1_760_000_000_000,
    )

    fun pattern(id: String, quiet: Boolean = false, severity: String = "check") = PackPattern(
        id = id, category = "delivery", label = "Parcel fee text",
        all = listOf(listOf("parcel", "package"), listOf("pay a fee", "customs fee")),
        none = listOf("order confirmed"), severity = severity, quiet = quiet, since = 1_760_000_000_000,
    )

    fun pack(version: Int, issuedAt: Long = 1_765_000_000_000, playbooks: List<Playbook> = listOf(playbook("gift-card")),
             patterns: List<PackPattern> = listOf(pattern("parcel-fee")),
             indicators: List<PackIndicator> = listOf(
                 PackIndicator("domain", "parcel-redeliver.example", 90, listOf("vigil-reports"), 0, "Reported delivery scam site"),
                 PackIndicator("phone", "+15550100", 80, listOf("vigil-reports")),
             )) = KnowledgePack(1, version, issuedAt, playbooks, patterns, indicators)

    fun bytes(pack: KnowledgePack): ByteArray = json.encodeToString(pack).toByteArray(Charsets.UTF_8)

    fun manifest(key: KeyPair, pack: KnowledgePack, bytes: ByteArray = bytes(pack), minApp: Int = 0): PackManifest {
        val unsigned = PackManifest(pack.version, pack.issuedAt, PackVerifier.sha256Hex(bytes), bytes.size.toLong(), minApp, "")
        return unsigned.copy(signature = sign(key, unsigned.signedText()))
    }

    fun manifestJson(m: PackManifest): ByteArray = json.encodeToString(m).toByteArray(Charsets.UTF_8)

    fun verifier(key: KeyPair, appVersion: Int = 121) = PackVerifier(publicHex(key), appVersion, JdkEd25519)

    /** The seed pack file the app ships. Gradle runs tests from the app folder, the quick runner from the project root. */
    fun seedFile(): java.io.File = listOf("src/main/assets/knowledge/seed.json", "app/src/main/assets/knowledge/seed.json")
        .map { java.io.File(it) }.firstOrNull { it.exists() } ?: error("seed.json not found from " + java.io.File(".").absolutePath)

    fun seedPack(): KnowledgePack = (PackVerifier.checkSeed(seedFile().readBytes()) as? PackCheck.Accepted)?.pack
        ?: error("The seed pack was refused: " + PackVerifier.checkSeed(seedFile().readBytes()))
}
