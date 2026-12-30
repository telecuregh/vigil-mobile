package app.vigil.security.ai

import android.content.Context
import com.google.mediapipe.tasks.genai.llminference.LlmInference

/**
 * The engine of version 2.3 and before, for its one model file. LiteRT-LM cannot read that file, so this stays until the
 * new model is on the phone and has answered correctly; after that the old file is deleted and this is never started.
 * It keeps no conversation, so every question reads the whole prompt again.
 */
internal class LegacyEngine(ctx: Context, path: String) : LlmEngine {
    override val backend = BackendMemory.CPU
    private val engine = LlmInference.createFromOptions(ctx.applicationContext,
        LlmInference.LlmInferenceOptions.builder().setModelPath(path).setMaxTokens(1280).setMaxTopK(40).build())

    override fun open(setup: ChatSetup): LlmChat = Chat(setup)

    private inner class Chat(private val setup: ChatSetup) : LlmChat {
        @Volatile private var stopped = false
        override fun send(text: String, schema: String?, onText: ((String) -> Unit)?): LlmReply {
            val prompt = ChatPrompt.render(setup.system, setup.turns, text) { engine.sizeInTokens(it) } ?: throw PromptTooLong()
            val out = if (onText == null) engine.generateResponse(prompt)
                else engine.generateResponseAsync(prompt) { piece, _ -> if (piece != null && !stopped) runCatching { onText(piece) } }.get()
            return LlmReply(ChatPrompt.clean(out.orEmpty()), stopped = stopped)
        }
        override fun results(results: List<Pair<String, String>>, onText: ((String) -> Unit)?) = LlmReply("")
        override fun fork(): LlmChat = Chat(setup)
        /** This engine cannot be interrupted; the pieces that still arrive are not shown. */
        override fun stop() { stopped = true }
        override val tokens = 0
        override fun close() {}
    }
    override fun close() { runCatching { engine.close() } }
}
