package app.vigil.security.ml

import ai.onnxruntime.OnnxTensor
import ai.onnxruntime.OrtEnvironment
import ai.onnxruntime.OrtSession
import android.content.Context
import app.vigil.security.email.MailIntent
import java.nio.LongBuffer
import java.text.Normalizer
import java.util.Locale
import kotlin.math.exp

/** Language context, never an authentication result or an independent proof of fraud. */
enum class IntentCue { UNCLEAR, STATEMENT, REQUEST }

/** Reads ordered English sentences locally. Keep only a cue in the verdict, never an input or token. */
internal object MessageIntentModel {
    const val MODEL = "models/intent.onnx"
    private const val SIZE = 64
    private const val LIMIT = 12
    private val address = Regex("""\S+@\S+""")
    private val url = Regex("""(?:https?://|www\.)\S+|\b[a-z0-9.-]+\.[a-z]{2,}(?:/\S*)?""")
    private val word = Regex("""[a-z]+(?:'[a-z]+)?|[0-9]+|[?!]""")
    private val boundary = Regex("""(?<=[.!?])\s+|\n+""")

    // Same normalization, unsigned Java hash and padding as tools/message-eval/train_intent.py.
    private fun ids(text: String): List<Long> {
        val clean = url.replace(address.replace(text, " address "), " weblink ")
        return word.findAll(clean).map {
            val w = if (it.value.first().isDigit()) "number" else it.value
            1L + (w.hashCode().toLong() and 0xffffffffL) % 8191L
        }.toList()
    }

    data class Estimate(val request: Float, val sms: Float?, val complete: Boolean) {
        val cue get() = when {
            request >= .90f -> IntentCue.REQUEST
            complete && request <= .10f && (sms == null || sms <= .10f) -> IntentCue.STATEMENT
            else -> IntentCue.UNCLEAR
        }
    }

    internal class Reader(bytes: ByteArray) : AutoCloseable {
        private val env = OrtEnvironment.getEnvironment()
        private val session = OrtSession.SessionOptions().use { options ->
            options.setIntraOpNumThreads(1)
            options.setInterOpNumThreads(1)
            env.createSession(bytes, options)
        }
        override fun close() = session.close()

        fun read(raw: String, sms: Boolean): Estimate? {
            val normalized = Normalizer.normalize(raw.take(6000), Normalizer.Form.NFKC)
                .lowercase(Locale.ROOT).replace('’', '\'')
            val current = MailIntent.activeText(normalized)
            if (!MessageModel.english(current)) return null
            val tokens = ids(current)
            if (tokens.size < 4) return null
            val batch = LongArray(SIZE * LIMIT)
            var n = 0
            var complete = raw.length <= 6000 && normalized == current
            fun append(parts: List<Long>) {
                var start = 0
                while (true) {
                    if (n == LIMIT) { complete = false; return }
                    val end = minOf(start + SIZE, parts.size)
                    for (i in start until end) batch[n * SIZE + i - start] = parts[i]
                    n++
                    if (end == parts.size) break
                    start += 48
                }
            }
            // SMS training used the message as a whole. Email labels are at sentence level.
            // Also read sentences separately so an opening update cannot hide a later demand.
            append(tokens)
            val whole = n
            val sentences = boundary.split(current).filter { it.isNotBlank() }
            if (sentences.size > 1) for (sentence in sentences) {
                if (n == LIMIT) { complete = false; break }
                val parts = ids(sentence)
                if (parts.size >= 4) append(parts)
                else if (parts.isNotEmpty()) complete = false
            }
            val shape = longArrayOf(n.toLong(), SIZE.toLong())
            OnnxTensor.createTensor(env, LongBuffer.wrap(batch, 0, n * SIZE), shape).use { tensor ->
                session.run(mapOf("tokens" to tensor)).use { result ->
                    val logits = result[0].value as Array<*>
                    fun score(i: Int, head: Int): Float {
                        val x = (logits[i] as FloatArray)[head]
                        check(x.isFinite())
                        return (1.0 / (1.0 + exp(-x.toDouble()))).toFloat()
                    }
                    return Estimate((0 until n).maxOf { score(it, 0) },
                        if (sms) (0 until whole).maxOf { score(it, 1) } else null, complete)
                }
            }
        }
    }

    @Volatile var openAsset: (() -> java.io.InputStream)? = null
    private var live: Reader? = null
    private var unavailable = false

    @Synchronized internal fun loadForTest(bytes: ByteArray) {
        if (live == null) live = Reader(bytes)
    }

    @Synchronized fun read(ctx: Context?, raw: String, sms: Boolean): Estimate? {
        if (unavailable || raw.isBlank()) return null
        return try {
            val reader = live ?: Reader((ctx?.assets?.open(MODEL) ?: openAsset?.invoke() ?: return null).use { it.readBytes() }).also { live = it }
            reader.read(raw, sms)
        } catch (_: Exception) {
            if (live == null) unavailable = true
            null
        } catch (_: LinkageError) {
            unavailable = true
            null
        }
    }
}
