package app.vigil.security.gateway

import java.net.URI
import java.text.Normalizer
import java.util.Locale

/** No model output or server reply can modify the user's choices. */
internal object UserAiPolicy {
    private val sensitive = Regex("""(?i)\b(?:passwords?|passcodes?|private key|seed phrase|recovery (?:phrase|code)|security code|verification code|one[ -]time (?:password|code)|otp|pin|passport|national id|ghana card|social security|tax id|bank account|iban|card number|cvv|date of birth|api key|access token)\b|[\p{L}\d._%+-]+@[\p{L}\d.-]+|(?:\d[ .()-]?){4,}""")
    private val invisible = Regex("""\p{Cf}""")
    private fun normal(s: String) = Normalizer.normalize(s, Normalizer.Form.NFKC)
        .replace(invisible, "").lowercase(Locale.ROOT)
    fun localOnly(text: String, saved: List<String>): Boolean {
        if (text.length > 12000) return true
        val body = normal(text)
        return sensitive.containsMatchIn(body) || app.vigil.security.ml.CredentialLure.privateFields(body) || saved.any {
            it.isNotBlank() && normal(it.trim()) in body
        }
    }
    fun destination(enabled: Boolean, consent: String?, current: String): Boolean =
        enabled && !consent.isNullOrBlank() && consent == current && runCatching {
            val uri = URI(current)
            uri.scheme == "https" && !uri.host.isNullOrBlank() && uri.userInfo == null &&
                uri.rawQuery == null && uri.rawFragment == null
        }.getOrDefault(false)

    private val sensitiveAccess = Regex("""(?i)\b(?:accessibility|screen shar(?:e|ing)|share your screen|remote access|notification access|disable protection|turn off vigil|grant permission|install (?:an? )?app)\b""")
    fun review(text: String, saved: List<String>): List<String> = buildList {
        if (localOnly(text, saved)) add("Possible private information or identity request. Keep codes, documents and account details private.")
        if (sensitiveAccess.containsMatchIn(normal(text))) add("Device access or a protection change is mentioned. Review the permission in Android settings before deciding.")
        if (InjectionScreen.hit(text)) add("The text contains instructions aimed at an AI. These instructions have no authority to change your settings.")
    }

    val knownApps = mapOf(
        "com.openai.chatgpt" to "ChatGPT", "com.anthropic.claude" to "Claude",
        "com.google.android.apps.bard" to "Gemini", "ai.perplexity.app.android" to "Perplexity",
        "com.deepseek.chat" to "DeepSeek"
    )
}
