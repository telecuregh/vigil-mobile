package app.vigil.security.gateway

import java.security.SecureRandom
import java.text.Normalizer

/**
 * Puts an untrusted message between two marker lines before it goes to an AI, so the model can tell where the message
 * starts and stops and a message cannot pretend to end early and continue as instructions.
 *
 *     <<<MSG 3fa91c0b
 *     ...the message, word for word...
 *     <<<MSG 3fa91c0b END
 *
 * The 8-character token is new for every call, and any "<<<MSG" inside the message is rewritten, so nothing the sender
 * writes can produce either marker line. Vigil's server fences messages the same way.
 *
 * Pure Kotlin (no Android calls), so it is unit-tested directly.
 */
object PromptFence {
    const val MARK = "<<<MSG"
    /** What a forged marker inside the message is turned into: still readable, no longer a marker. */
    const val DEFUSED = "((("

    private val random = SecureRandom()
    private val TOKEN = Regex("[0-9a-f]{8}")
    /** Marks that look like, or are easily read as, an opening angle bracket. Wide and small forms are folded by NFKC. */
    private const val ANGLE = "<‹«〈《⟨˂❮≪⟪ᐸ⋘〈"
    private const val NAME = "msg"

    /** What one character counts as when looking for the marker: '<', a small letter, ' ' for spaces and characters that take no room, or 0. */
    private fun fold(cp: Int): Char {
        if (cp == '<'.code) return '<'
        if (Character.isWhitespace(cp) || Character.isSpaceChar(cp) || InjectionScreen.invisible(cp) ||
            Character.getType(cp) == Character.NON_SPACING_MARK.toInt() || Character.getType(cp) == Character.FORMAT.toInt()) return ' '
        if (cp < 128) return Character.toLowerCase(cp).toChar()
        if (Character.isBmpCodePoint(cp) && cp.toChar() in ANGLE) return '<'
        val plain = Normalizer.normalize(String(Character.toChars(cp)), Normalizer.Form.NFKD).firstOrNull() ?: return 0.toChar()
        return when (plain.lowercaseChar()) {
            '<' -> '<'
            'м', 'μ', 'ʍ', 'ᴍ' -> 'm'
            'ѕ', 'ꜱ', 'ʂ' -> 's'
            'ɡ', 'ɢ', 'ԍ', 'ց' -> 'g'
            else -> plain.lowercaseChar()
        }
    }

    /** Eight random hex characters from the system's secure random source. */
    fun newToken(): String {
        val b = ByteArray(4); random.nextBytes(b)
        return b.joinToString("") { "%02x".format(it) }
    }

    /**
     * The marker rewritten wherever the sender wrote it; everything else in the message is left as it is. The marker is
     * recognized with invisible characters between its parts and in look-alike letters too, because a model may read
     * those as the real thing. One pass over the text.
     */
    fun neutralize(text: String): String {
        val out = StringBuilder(text.length)
        var i = 0
        while (i < text.length) {
            val cp = text.codePointAt(i)
            if (fold(cp) != '<') { out.appendCodePoint(cp); i += Character.charCount(cp); continue }
            // The whole run of angle marks, with anything a reader would not see between them.
            var marks = 0; var runEnd = i; var j = i
            while (j < text.length) {
                val c = text.codePointAt(j); val f = fold(c)
                if (f == '<') { marks += if (c == '⋘'.code) 3 else 1; runEnd = j + Character.charCount(c) } else if (f != ' ') break
                j += Character.charCount(c)
            }
            var named = 0
            while (marks >= 2 && j < text.length && named < NAME.length) {
                val c = text.codePointAt(j); val f = fold(c)
                if (f == NAME[named]) named++ else if (f != ' ') break
                j += Character.charCount(c)
            }
            if (named == NAME.length) out.append(DEFUSED) else out.append(text, i, runEnd)
            i = runEnd
        }
        return out.toString()
    }

    /** [text] between the two marker lines. A [token] that is not 8 hex characters is replaced with a fresh one. */
    fun wrap(text: String, token: String = newToken()): String {
        val t = token.lowercase().takeIf { TOKEN.matches(it) } ?: newToken()
        return "$MARK $t\n${neutralize(text)}\n$MARK $t END"
    }
}
