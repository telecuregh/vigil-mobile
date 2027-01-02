package app.vigil.security.ml

import android.content.Context

/** A second, independently fine-tuned reader for discussion mail. It can
 * reconsider a weak wording finding only. Missing weights or incomplete
 * coverage always leave the original verdict in place. */
internal object MailContextModel {
    const val FILE = "models/mail_context.onnx"
    private val discussion = Regex("""(?i)\b(?:mailing list|list archives?|list information|list manager|list administrator|unsubscribe|subscription preferences|newsletters?|weekly digest|listinfo)\b|(?:^|\s)>\s*\w|\b(?:wrote|writes):\s""")
    private val sensitive = Regex("""(?i)\b(?:passwords?|passcodes?|otp|pin|verification code|security code|credentials?|bank|billing|invoice|payment|pay|transfer|wire|deposit|wallet|gift cards?|refund|bitcoin|prize|urgent\w*|immediately|suspend\w*|confirm|verify|log[ -]?in|sign[ -]?in|authenticate|install|download|attachment|scan|qr|click|tap|call|whatsapp|telegram|reply with|send (?:me|us|your)|share your|provide your|private key)\b|[$£€]\s?\d""")
    private var model: MessageModel.Reader? = null
    private var tried = false

    @Synchronized internal fun load(bytes: ByteArray, words: List<String>) {
        val next = MessageModel.Reader(bytes, words)
        model?.close()
        model = next
        tried = true
    }

    @Synchronized private fun reader(ctx: Context?): MessageModel.Reader? {
        if (!tried && ctx != null) {
            tried = true
            load(ctx.assets.open(FILE).use { it.readBytes() },
                ctx.assets.open(MessageModel.WORDS).bufferedReader().use { it.readLines() })
        }
        return model
    }

    fun discussionStyle(ctx: Context?, text: String): Boolean =
        text.length in 55..3000 && RoutineLanguage.matches(ctx, text) &&
            !sensitive.containsMatchIn(text) && !ScamJudge.neverAsked(text) &&
            !ScamJudge.requestCue(text) && !QuietRequest.demands(text) &&
            !app.vigil.security.email.MailIntent.consequential(text)

    fun routine(ctx: Context?, text: String, urls: List<UrlVerdict>, proofs: List<Proof>): Boolean {
        if (text.length !in 120..5000 || proofs.size != 1 || proofs.single().id != ScamAnalyzer.WORDING ||
            proofs.single().strong || urls.size > 8 || urls.any { !PublicationMail.direct(it) } ||
            !discussion.containsMatchIn(text) || sensitive.containsMatchIn(text) || ScamJudge.neverAsked(text)) return false
        return runCatching {
            val r = reader(ctx) ?: return false
            val windows = MessageModel.windows(text) { MessageModel.tokens(MessageModel.clean(it)).size - 2 }
            if (windows.size > MessageModel.MAX_WINDOWS) return false
            fun ordinary(t: String) = r.read(t)?.let { it >= 0f && it < MessageModel.DOUBT } == true
            ordinary(text) && (windows.size == 1 || windows.all { ordinary(it) })
        }.getOrDefault(false)
    }
}
