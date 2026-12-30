package app.vigil.security.core

/** The parts of a crash report that need no Android classes: what to leave out, and how to read what Android hands over. */
object CrashText {
    private val EMAIL = Regex("""[\p{L}\p{N}._%+-]+@[\p{L}\p{N}-]+(\.[\p{L}\p{N}-]+)+""")
    private val URL = Regex("""\b([a-zA-Z][a-zA-Z0-9+.-]*)://[^\s"')\]]+""")
    private val SHARED_FILE = Regex("""(/storage/|/sdcard/)[^\n"')\]]+""")
    private val LONG_NUMBER = Regex("""(?<![\w.$:/-])\+?\d(?:[ ()-]?\d){6,}(?![\w-])""")

    /** Takes out what could say something about the person: addresses, links, shared file names and long numbers. */
    fun redact(text: String): String = text
        .replace(URL) { "${it.groupValues[1]}://[removed]" }
        .replace(EMAIL, "[email]")
        .replace(SHARED_FILE) { "${it.groupValues[1]}[file]" }
        .replace(LONG_NUMBER, "[number]")

    /** A Java stack trace: only the lines that carry a message are redacted, so class names and line numbers stay whole. */
    fun redactTrace(trace: String): String = trace.lineSequence().joinToString("\n") {
        val t = it.trimStart()
        if (t.startsWith("at ") || t.startsWith("...")) it else redact(it)
    }

    enum class Exit { JAVA_CRASH, NATIVE_CRASH, NOT_RESPONDING, START_FAILED, TOO_MUCH_RESOURCE, LOW_MEMORY, KILLED_BY_SIGNAL, OTHER, ORDINARY }

    /** ActivityManager.RunningAppProcessInfo.IMPORTANCE_FOREGROUND_SERVICE: on screen, or running a service the person can see. */
    private const val IN_USE = 125

    /** Whether an end of the process is worth interrupting the person for. A background process being tidied away is not. */
    fun worthTelling(exit: Exit, importance: Int): Boolean = when (exit) {
        Exit.JAVA_CRASH, Exit.NATIVE_CRASH, Exit.NOT_RESPONDING, Exit.START_FAILED, Exit.TOO_MUCH_RESOURCE -> true
        Exit.LOW_MEMORY, Exit.KILLED_BY_SIGNAL, Exit.OTHER -> importance <= IN_USE
        Exit.ORDINARY -> false
    }

    /** From Android's "not responding" dump: the main thread, and other threads that were inside Vigil's code. */
    fun anr(trace: String, max: Int = 4000): String {
        val blocks = trace.split(Regex("\n\\s*\n")).filter { it.trimStart().startsWith("\"") }
        val main = blocks.firstOrNull { it.trimStart().startsWith("\"main\"") }
        val ours = blocks.filter { it !== main && "app.vigil" in it }.take(3)
        return redactTrace((listOfNotNull(main) + ours).joinToString("\n\n")).take(max)
    }

    // ---- Native crash record (Android 12+): a protocol buffer, system/core/debuggerd/proto/tombstone.proto ----

    private class Field(val number: Int, val value: Long, val bytes: ByteArray?) {
        val text get() = bytes?.toString(Charsets.UTF_8).orEmpty()
    }

    private fun fields(data: ByteArray): List<Field> {
        val out = ArrayList<Field>()
        var at = 0
        fun varint(): Long {
            var value = 0L
            var shift = 0
            while (at < data.size && shift < 64) {
                val b = data[at++].toInt()
                value = value or ((b and 0x7f).toLong() shl shift)
                if (b and 0x80 == 0) break
                shift += 7
            }
            return value
        }
        while (at < data.size) {
            val key = varint()
            val number = (key ushr 3).toInt()
            when ((key and 7).toInt()) {
                0 -> out += Field(number, varint(), null)
                1 -> at += 8
                5 -> at += 4
                2 -> {
                    val length = varint()
                    if (length < 0 || length > data.size - at) return out
                    out += Field(number, 0, data.copyOfRange(at, at + length.toInt()))
                    at += length.toInt()
                }
                else -> return out
            }
        }
        return out
    }

    /**
     * Signal, abort message and the stack of the thread that crashed. Nothing else is read: the record also holds memory
     * and log lines, which could contain the person's own words. Empty when the bytes are not such a record.
     */
    fun tombstone(data: ByteArray, max: Int = 4000): String = runCatching {
        val top = fields(data)
        val out = StringBuilder()
        val crashed = top.firstOrNull { it.number == 6 }?.value
        top.firstOrNull { it.number == 10 }?.bytes?.let { s ->
            val signal = fields(s)
            out.append("Signal ").append(signal.firstOrNull { it.number == 2 }?.text.orEmpty())
                .append(' ').append(signal.firstOrNull { it.number == 4 }?.text.orEmpty()).append('\n')
        }
        top.firstOrNull { it.number == 14 }?.let { out.append("Abort message: ").append(redact(it.text).take(600)).append('\n') }
        // threads is a map: each entry is {1: thread id, 2: Thread}
        val thread = top.filter { it.number == 16 }.mapNotNull { it.bytes }.map(::fields)
            .firstOrNull { e -> e.firstOrNull { it.number == 1 }?.value == crashed }
            ?.firstOrNull { it.number == 2 }?.bytes?.let(::fields)
        if (thread != null) {
            out.append("Thread ").append(thread.firstOrNull { it.number == 2 }?.text.orEmpty()).append('\n')
            thread.filter { it.number == 4 }.mapNotNull { it.bytes }.take(30).forEachIndexed { i, b ->
                val f = fields(b)
                out.append('#').append(i).append(' ').append(f.firstOrNull { it.number == 6 }?.text.orEmpty().substringAfterLast('/'))
                    .append(" pc ").append(java.lang.Long.toHexString(f.firstOrNull { it.number == 1 }?.value ?: 0))
                    .append(' ').append(f.firstOrNull { it.number == 4 }?.text.orEmpty()).append('\n')
            }
        }
        out.toString().take(max)
    }.getOrDefault("")
}
