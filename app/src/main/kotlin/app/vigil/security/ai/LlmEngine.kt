package app.vigil.security.ai

/** What Vigil needs from a language model engine. Two exist: LiteRT-LM, and the retired one for the old file. */
interface LlmEngine : AutoCloseable {
    /** [BackendMemory.GPU] or [BackendMemory.CPU]. */
    val backend: String
    /** Opens a conversation and reads its instructions into memory, so the first question only costs the question. */
    fun open(setup: ChatSetup): LlmChat
    /** Started with the part that reads pictures, so [LlmChat.look] works. */
    val sees: Boolean get() = false
}

data class ChatSetup(
    val system: String,
    /** Earlier turns, (fromUser, text), oldest first. */
    val turns: List<Pair<Boolean, String>> = emptyList(),
    val tools: List<ToolSpec> = emptyList(),
    /** The replies of this conversation follow a JSON schema given with each question. */
    val json: Boolean = false,
    val maxOutput: Int = 320,
    /** Spoken conversation: words are chosen with some variety. Everything that judges or plans leaves this off and gets the same answer each time. */
    val lively: Boolean = false,
    /** Tokens the model may think with before it answers. 0: it answers at once. */
    val think: Int = 0,
)

interface LlmChat : AutoCloseable {
    /** Blocking. [onText] gets each new piece. */
    fun send(text: String, schema: String? = null, onText: ((String) -> Unit)? = null): LlmReply
    /** Gets the model's thinking while it is written, for a conversation opened with [ChatSetup.think]. Null stops that. */
    fun thoughts(to: ((String) -> Unit)?) {}
    /** Like [send], with a JPEG picture before the text. Only for an engine that [LlmEngine.sees]. The picture is kept nowhere. */
    fun look(jpeg: ByteArray, text: String, schema: String? = null): LlmReply = throw UnsupportedOperationException("no picture input")
    /** Gives the results of the calls in the last reply and lets the model go on. */
    fun results(results: List<Pair<String, String>>, onText: ((String) -> Unit)? = null): LlmReply
    /** A second conversation that starts from what this one has read so far, or null when the engine cannot do that. */
    fun fork(): LlmChat?
    /** Ends the reply being written. The conversation must not be used afterwards. Safe from any thread. */
    fun stop()
    /** Tokens this conversation holds, or 0 when the engine does not say. */
    val tokens: Int
}

/**
 * Says when the model is writing. A graphics driver can end the whole app at any question, not only the first, so the
 * caller keeps a note on disk for as long as each one takes.
 */
class MarkedEngine(private val inner: LlmEngine, private val writing: (Boolean) -> Unit) : LlmEngine {
    override val backend: String get() = inner.backend
    override val sees: Boolean get() = inner.sees
    override fun open(setup: ChatSetup): LlmChat = marked { Chat(inner.open(setup)) }
    override fun close() = inner.close()

    private fun <T> marked(work: () -> T): T { writing(true); try { return work() } finally { writing(false) } }

    private inner class Chat(private val chat: LlmChat) : LlmChat by chat {
        override fun send(text: String, schema: String?, onText: ((String) -> Unit)?) = marked { chat.send(text, schema, onText) }
        override fun look(jpeg: ByteArray, text: String, schema: String?) = marked { chat.look(jpeg, text, schema) }
        override fun results(results: List<Pair<String, String>>, onText: ((String) -> Unit)?) = marked { chat.results(results, onText) }
        override fun fork(): LlmChat? = chat.fork()?.let { Chat(it) }
    }
}

data class LlmReply(val text: String, val calls: List<ToolRequest> = emptyList(), val stopped: Boolean = false, /** Cut off because the conversation was full. */ val full: Boolean = false)

/** Spots the nonsense a broken graphics driver or a damaged model writes without reporting an error. */
object LlmText {
    private val LOOP = Regex("(.{2,24}?)\\1{11,}", RegexOption.DOT_MATCHES_ALL)
    fun garbled(reply: String): Boolean = reply.count { it == '\uFFFD' } >= 3 ||
        LOOP.findAll(reply.take(4000)).any { m -> m.groupValues[1].any { it.isLetter() } }
}

/** The prompt does not fit. */
class PromptTooLong : Exception()
