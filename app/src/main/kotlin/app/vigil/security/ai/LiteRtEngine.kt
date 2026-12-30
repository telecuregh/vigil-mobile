package app.vigil.security.ai

import com.google.ai.edge.litertlm.Backend
import com.google.ai.edge.litertlm.Content
import com.google.ai.edge.litertlm.Contents
import com.google.ai.edge.litertlm.Conversation
import com.google.ai.edge.litertlm.ConversationConfig
import com.google.ai.edge.litertlm.Engine
import com.google.ai.edge.litertlm.EngineConfig
import com.google.ai.edge.litertlm.LogSeverity
import com.google.ai.edge.litertlm.Message
import com.google.ai.edge.litertlm.MessageCallback
import com.google.ai.edge.litertlm.OpenApiTool
import com.google.ai.edge.litertlm.ResponseFormat
import com.google.ai.edge.litertlm.SamplerConfig
import com.google.ai.edge.litertlm.SpeculativeDecodingConfig
import com.google.ai.edge.litertlm.SpeculativeDecodingMode
import com.google.ai.edge.litertlm.ThinkingConfig
import com.google.ai.edge.litertlm.tool
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference

/**
 * Google's LiteRT-LM. No Android classes here, so the same code is run against the real model files on a computer
 * (docs/ASSISTANT-AI.md, "Checks with the real models").
 */
class LiteRtEngine private constructor(private val engine: Engine, private val model: AiModel, override val backend: String, override val sees: Boolean) : LlmEngine {
    companion object {
        /**
         * Blocking, seconds. Throws when the file or the chip does not work. [vision] is the chip that reads pictures, or null
         * to leave that part out, which saves several hundred megabytes. [cacheDir] keeps the prepared form, which makes later starts quicker.
         */
        fun start(model: AiModel, path: String, backend: String, cacheDir: String, threads: Int? = null, context: Int = model.context, vision: String? = null): LiteRtEngine {
            Engine.setNativeMinLogSeverity(LogSeverity.ERROR)
            fun chip(name: String) = if (name == BackendMemory.GPU) Backend.GPU() else Backend.CPU(threads)
            val engine = Engine(EngineConfig(modelPath = path, backend = chip(backend), visionBackend = vision?.let(::chip), maxNumTokens = context,
                maxNumImages = if (vision != null) 1 else null, cacheDir = cacheDir))
            try { engine.initialize() } catch (t: Throwable) { runCatching { engine.close() }; throw t }
            return LiteRtEngine(engine, model, backend, vision != null)
        }

        /** The engine gives the reason only as text: "Status Code: 8. Message: Input token ids are too long. ...". */
        private fun tooLong(t: Throwable) = t.message.orEmpty().let { m -> m.contains("token ids are too long", ignoreCase = true) || m.contains("number of tokens allowed", ignoreCase = true) }
        /** Longest wait for one reply. Beyond this the reply is ended and what arrived is kept. */
        private const val MAX_WAIT_S = 180L
        private const val THOUGHT = "thought"
    }

    // Closing the native engine or a conversation while it is still writing aborts the process, so closing waits.
    private val writing = AtomicInteger(0)
    private val closeWanted = AtomicBoolean(false)
    private val engineClosed = AtomicBoolean(false)

    private class Declared(private val spec: ToolSpec) : OpenApiTool {
        override fun getToolDescriptionJsonString() = spec.schema
        // Never called: the conversation is opened with automaticToolCalling = false, and only ToolGate may run a tool.
        override fun execute(paramsJsonString: String) = "{\"error\":\"not available\"}"
    }

    override fun open(setup: ChatSetup): LlmChat {
        val config = ConversationConfig(
            systemInstruction = Contents.of(setup.system),
            initialMessages = setup.turns.map { (mine, text) -> if (mine) Message.user(text) else Message.model(text) },
            tools = setup.tools.map { tool(Declared(it)) },
            // The most likely word each time: answers about safety should not differ from one try to the next.
            // Talk is different: the same words every time is what makes it sound like a script.
            samplerConfig = if (setup.lively) SamplerConfig(topK = 40, topP = 0.95, temperature = 0.7, seed = kotlin.random.Random.nextInt(1, Int.MAX_VALUE)) else SamplerConfig(topK = 1, topP = 1.0, temperature = 0.0),
            automaticToolCalling = false,
            prefillPrefaceOnInit = true,
            maxOutputToken = setup.maxOutput + setup.think,
            thinkingConfig = if (setup.think > 0) ThinkingConfig(enableThinking = true, thinkingTokenBudget = setup.think) else ThinkingConfig(enableThinking = false),
            enableResponseFormat = setup.json,
            // Guessing ahead pays on the graphics chip. On the processor the publisher measured no steady gain.
            speculativeDecodingConfig = if (model.drafts && backend == BackendMemory.GPU) SpeculativeDecodingConfig(SpeculativeDecodingMode.ADAPTIVE) else null,
        )
        return try { Chat(engine.createConversation(config)) } catch (t: Throwable) { if (tooLong(t)) throw PromptTooLong() else throw t }
    }

    private inner class Chat(private val talk: Conversation) : LlmChat {
        private val stopping = AtomicBoolean(false)
        private val closed = AtomicBoolean(false)
        private val busy = AtomicBoolean(false)
        private val dropWanted = AtomicBoolean(false)
        @Volatile private var onThought: ((String) -> Unit)? = null
        override fun thoughts(to: ((String) -> Unit)?) { onThought = to }

        private fun finished() {
            if (!busy.compareAndSet(true, false)) return
            if (dropWanted.get()) drop()
            if (writing.decrementAndGet() == 0 && closeWanted.get()) closeEngine()
        }

        /** Stopping a conversation that another thread has just closed reads freed memory and ends the app, so the two take turns. */
        private val gate = Any()
        private fun drop() = synchronized(gate) { if (closed.compareAndSet(false, true)) runCatching { talk.close() } }

        override fun send(text: String, schema: String?, onText: ((String) -> Unit)?) = run(Message.user(text), schema, onText)

        // The picture first: the publisher's advice for this model, and the way the live looks were measured.
        override fun look(jpeg: ByteArray, text: String, schema: String?) = run(Message.user(Contents.of(Content.ImageBytes(jpeg), Content.Text(text))), schema, null)

        override fun results(results: List<Pair<String, String>>, onText: ((String) -> Unit)?) =
            run(Message.tool(Contents.of(results.map { (name, json) -> Content.ToolResponse(name, json) })), null, onText)

        private fun run(message: Message, schema: String?, onText: ((String) -> Unit)?): LlmReply {
            if (stopping.get()) return LlmReply("", stopped = true)
            val out = StringBuffer()
            val calls = java.util.Collections.synchronizedList(ArrayList<ToolRequest>())
            val failure = AtomicReference<Throwable?>()
            val done = CountDownLatch(1)
            busy.set(true)
            writing.incrementAndGet()
            try { talk.sendMessageAsync(message, object : MessageCallback {
                override fun onMessage(message: Message) {
                    message.toolCalls.forEach { c -> calls += ToolRequest(c.name, c.arguments.mapValues { it.value?.toString().orEmpty() }) }
                    // Thinking arrives apart from the answer and never becomes part of it.
                    message.channels[THOUGHT]?.let { t -> if (t.isNotEmpty() && !stopping.get()) runCatching { onThought?.invoke(t) } }
                    val piece = message.contents.toString()
                    if (piece.isNotEmpty() && !stopping.get()) { out.append(piece); runCatching { onText?.invoke(piece) } }
                }
                // Marked as finished before the waiting thread goes on: it may close the conversation at once.
                override fun onDone() { finished(); done.countDown() }
                override fun onError(throwable: Throwable) { failure.set(throwable); finished(); done.countDown() }
            }, responseFormat = schema?.let { ResponseFormat.json(it) }) } catch (t: Throwable) { finished(); throw t }
            if (!done.await(MAX_WAIT_S, TimeUnit.SECONDS)) { stop(); done.await(10, TimeUnit.SECONDS) }
            val t = failure.get()
            if (stopping.get()) return LlmReply(out.toString(), stopped = true)
            if (t != null) { if (tooLong(t)) throw PromptTooLong() else throw t }
            return LlmReply(out.toString(), calls.toList())
        }

        override fun fork(): LlmChat? = runCatching { Chat(talk.clone()) }.getOrNull()
        override fun stop() { if (stopping.compareAndSet(false, true)) synchronized(gate) { if (!closed.get()) runCatching { talk.cancelProcess() } } }
        override val tokens: Int get() = runCatching { talk.getTokenCount() }.getOrDefault(0)
        override fun close() {
            dropWanted.set(true)
            // Still writing: it is closed when the engine says it has finished.
            if (busy.get()) stop() else drop()
        }
    }

    override fun close() {
        closeWanted.set(true)
        if (writing.get() == 0) closeEngine()
    }

    private fun closeEngine() { if (engineClosed.compareAndSet(false, true)) runCatching { engine.close() } }
}
