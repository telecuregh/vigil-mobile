package app.vigil.security.ai

import org.junit.Assert.assertEquals
import org.junit.Test

class GpuGuardTest {
    private val store = HashMap<String, String>()
    private val memory = BackendMemory({ store[it] }, { k, v -> if (v == null) store.remove(k) else store[k] = v })
    private val model = AiModels.ALL.first { it.gpu }

    private val chat = object : LlmChat {
        var during: List<String> = emptyList()
        override fun send(text: String, schema: String?, onText: ((String) -> Unit)?): LlmReply { during = memory.order(model, "b"); return LlmReply("ok") }
        override fun results(results: List<Pair<String, String>>, onText: ((String) -> Unit)?) = send("", null, onText)
        override fun fork(): LlmChat = this
        override fun stop() {}
        override val tokens = 0
        override fun close() {}
    }
    private val engine = object : LlmEngine {
        override val backend = BackendMemory.GPU
        override fun open(setup: ChatSetup): LlmChat = chat
        override fun close() {}
    }

    @Test fun everyAnswerIsMarkedWhileItIsWritten() {
        memory.works(model, "b", BackendMemory.GPU)
        val marked = MarkedEngine(engine) { memory.writing(model, "b", it) }
        marked.open(ChatSetup("s")).fork()!!.send("q")
        // While writing, a restart would have gone to the processor; after it, the graphics chip is used again.
        assertEquals(listOf(BackendMemory.CPU), chat.during)
        assertEquals(listOf(BackendMemory.GPU, BackendMemory.CPU), memory.order(model, "b"))
    }

    @Test fun anAnswerThatNeverEndedMeansTheProcessorNextTime() {
        memory.works(model, "b", BackendMemory.GPU)
        memory.writing(model, "b", true)   // and the process dies here
        assertEquals(listOf(BackendMemory.CPU), memory.order(model, "b"))
    }
}
