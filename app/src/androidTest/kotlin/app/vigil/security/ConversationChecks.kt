package app.vigil.security

import android.app.Instrumentation
import android.os.Bundle
import app.vigil.security.ai.PhoneCheckup
import app.vigil.security.voice.*
import app.vigil.security.voice.neural.EarLine
import app.vigil.security.voice.neural.Ears
import app.vigil.security.voice.neural.Hearing
import java.nio.ByteBuffer
import java.nio.ByteOrder
import kotlin.math.PI
import kotlin.math.sin
import kotlin.random.Random

/** Debug x86_64 voice lab. Input is a synthetic 16 kHz mono signed PCM16 utterance
 * "check my phone" in cache/qa-voice.pcm. Never uses the emulator microphone. */
internal fun Instrumentation.checkConversation(log: Bundle) {
    val ctx = targetContext
    val data = ctx.cacheDir.resolve("qa-voice.pcm")
    check(data.length() in 3200L..320000L)
    val pcm = ByteBuffer.wrap(data.readBytes()).order(ByteOrder.LITTLE_ENDIAN).asShortBuffer()
    val samples = FloatArray(pcm.remaining()) { pcm.get().toFloat() / 32768f }
    val spotter = app.vigil.security.voice.neural.WakeEar.spotter(ctx)
    val model = checkNotNull(Ears.borrow(ctx))
    try {
        val missed = mutableListOf<String>()
        for (name in listOf("normal", "slow", "control")) {
            val bytes = ctx.cacheDir.resolve("qa-wake-$name.pcm").readBytes()
            val audio = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN).asShortBuffer()
            val sound = WakeSound()
            val stream = spotter.createStream("")
            val speech = model.createStream("")
            var hit = ""
            try {
                repeat(audio.remaining() / 1600 + 16) {
                    val block = ShortArray(1600) { if (audio.hasRemaining()) audio.get() else 0 }
                    for (part in sound.next(block)) {
                        speech.acceptWaveform(part, 16000)
                        stream.acceptWaveform(part, 16000)
                        while (spotter.isReady(stream)) {
                            spotter.decode(stream)
                            if (hit.isEmpty()) hit = spotter.getResult(stream).keyword
                        }
                    }
                }
                speech.acceptWaveform(FloatArray(EarLine.TAIL), 16000)
                while (model.isReady(speech)) model.decode(speech)
                val words = EarLine.tidy(model.getResult(speech).text)
                if ((WakePhrase.called(words) != null) != (name != "control")) missed += "$name transcribed as $words"
                if (name == "control") check(hit.isEmpty())
                log.putString("heard-$name", "$words / ${WakePhrase.called(words) != null}")
            } finally { stream.release(); speech.release() }
            log.putString("wake-$name", hit.ifBlank { "none" })
        }
        fun recognize(speech: Boolean, noise: Boolean): String {
            val segments = mutableListOf<String>()
            val line = EarLine(model, EchoCancel(), OverTalk(), object : Hearing {
                override fun segment(text: String) { segments.add(text) }
            }, { it() })
            val random = Random(27)
            val start = System.nanoTime()
            try {
                for (n in 0 until 2*16000 + samples.size + 3*16000 step 256) {
                    val block = FloatArray(256) { i ->
                        val t = n+i
                        val voice = if (speech) samples.getOrNull(t-32000) ?: 0f else 0f
                        val fan = if (noise) .008f * sin(2*PI*60*t/16000).toFloat() + .003f * (random.nextFloat()-.5f) else 0f
                        voice + fan
                    }
                    line.block(block,start+n*62500L,Ears.Mode.LISTEN)
                }
            } finally { line.close() }
            return segments.joinToString(" ")
        }
        val clean = recognize(true,false)
        val noisy = recognize(true,true)
        val room = recognize(false,true)
        val silent = recognize(false,false)
        log.putString("voiceText","Clean [$clean] · noisy [$noisy] · room [$room] · silence [$silent]")
        check(room.isBlank() && silent.isBlank())
        check(PhoneCheckup.requested(clean,false) && PhoneCheckup.requested(noisy,false))
        val listen = Conversation.step(TalkState(),TalkEvent.Called).first
        val (thinking,ask) = Conversation.step(listen,TalkEvent.Heard(noisy))
        check(ask is TalkAction.Ask)
        val answer = PhoneCheckup.answer(ctx)
        check("Free storage" in answer.text && "Bluetooth" in answer.text)
        val (speaking,say) = Conversation.step(thinking,TalkEvent.Answered(checkNotNull(answer.spoken)))
        check(say is TalkAction.Say && say.text.isNotBlank())
        val follow = Conversation.step(speaking,TalkEvent.Spoken).first
        check(follow.phase == Phase.LISTENING)
        check(Conversation.step(follow,TalkEvent.Stop).first.phase == Phase.IDLE)
        log.putString("voiceReply",say.text)
        check(missed.isEmpty()) { missed.joinToString() }
    } finally { Ears.giveBack() }
}
