package app.vigil.security.ml

import android.content.Context
import java.util.Locale
import java.util.concurrent.ConcurrentHashMap

/** Inference on aggregate features only. An unavailable model contributes no evidence. */
internal class GuardTrees private constructor(
    val width: Int, private val bias: Double, val cutoff: Double, private val trees: List<List<Node>>
) {
    private class Node(val column: Int, val value: Double, val left: Int = 0, val right: Int = 0)

    fun score(x: IntArray): Double {
        require(x.size == width)
        var sum = bias
        for (tree in trees) {
            var node = tree.first()
            while (node.column >= 0) node = tree[if (x[node.column] <= node.value) node.left else node.right]
            sum += node.value
        }
        return sum
    }

    companion object {
        fun parse(lines: List<String>): GuardTrees {
            require(lines.size in 2..128)
            fun number(s: String) = s.toDouble().also { require(it.isFinite()) }
            val header = lines.first().split(' ')
            require(header.size == 3)
            val width = header.first().toInt().also { require(it in 1..128) }
            val trees = lines.drop(1).map { line ->
                val nodes = line.split('|')
                require(nodes.size in 1..64)
                nodes.mapIndexed { i, token ->
                    val fields = token.split(' ')
                    if (fields.size == 1) Node(-1, number(token)) else {
                        require(fields.size == 4)
                        val column = fields[0].toInt()
                        val left = fields[2].toInt()
                        val right = fields[3].toInt()
                        require(column in 0 until width && left in i+1 until nodes.size && right in i+1 until nodes.size)
                        Node(column, number(fields[1]), left, right)
                    }
                }
            }
            return GuardTrees(width, number(header[1]), number(header[2]), trees)
        }
    }
}

internal object ThreatSignals {
    private class Detector(val model: GuardTrees, val terms: List<String>)
    private val cache = ConcurrentHashMap<String, Detector>()
    private val digits = Regex("[0-9]+")
    private val nonLetters = Regex("[^a-z]+")
    private val domain = Regex("""[a-z0-9-]+(?:\.[a-z0-9-]+)*\.[a-z]{2,63}""")
    private val bins = intArrayOf(0,1,2,3,4,8,9,10,13,16,32,34,37,40,41,46,47,48,49,58,60,62,65,69,80,90,97,101,105,108,110,111,114,115,116,120,127,128,144,255)

    private fun load(name: String, read: (String) -> List<String>): Detector {
        val terms = when (name) {
            "host" -> read("host_terms.txt")
            "request" -> read("message_terms.txt")
            else -> emptyList()
        }
        return Detector(GuardTrees.parse(read("$name.trees")), terms)
    }

    internal fun loadForTest(name: String, read: (String) -> List<String>) {
        cache[name] = load(name, read)
    }

    private fun detector(ctx: Context?, name: String): Detector? = cache[name] ?: ctx?.let {
        runCatching {
            cache.computeIfAbsent(name) {
                load(name) { file -> ctx.assets.open("models/security/$file").bufferedReader().use { it.readLines() } }
            }
        }.getOrNull()
    }

    private fun Detector.match(x: IntArray) = model.width == x.size && model.score(x) >= model.cutoff

    internal fun fileFeatures(bytes: ByteArray): IntArray {
        val h = IntArray(256)
        for (b in bytes) h[b.toInt() and 255]++
        val x = IntArray(34 + bins.size)
        x[0] = bytes.size
        for (i in h.indices) {
            if (h[i] != 0) x[1]++
            x[2 + i / 8] += h[i]
        }
        for (i in bins.indices) x[34 + i] = h[bins[i]]
        for (i in 2 until x.size) x[i] = (x[i] * 1_000_000L / bytes.size.coerceAtLeast(1)).toInt()
        return x
    }

    fun file(ctx: Context?, type: String, ext: String, bytes: ByteArray, wholeSize: Long): Boolean {
        if (bytes.size.toLong() != wholeSize || bytes.size !in 256..60*1024*1024) return false
        val name = when (type) {
            "PDF" -> "file_pdf"
            "EXE" -> "file_pe"
            "ELF" -> "file_elf"
            "ZIP" -> if (ext == "apk") "file_apk" else return false
            else -> return false
        }
        return detector(ctx, name)?.match(fileFeatures(bytes)) == true
    }

    internal fun hostFeatures(host: String, terms: List<String>): IntArray {
        val labels = host.split('.')
        val x = intArrayOf(host.length, labels.size, labels.maxOf { it.length }, host.toSet().size,
            host.count { it == '-' }, host.count { it.isDigit() }, digits.findAll(host).maxOfOrNull { it.value.length } ?: 0,
            if ("xn--" in host) 1 else 0, labels.last().length, host.count { it in "aeiou" }).copyOf(10 + terms.size)
        for (i in terms.indices) x[10 + i] = terms[i].split(' ').count { it in host }
        return x
    }

    fun host(ctx: Context?, host: String): Boolean {
        if (host.length > 253 || !domain.matches(host)) return false
        val d = detector(ctx, "host") ?: return false
        return d.match(hostFeatures(host, d.terms))
    }

    internal fun requestFeatures(text: String, terms: List<String>): IntArray {
        val words = nonLetters.replace(text.take(4000).lowercase(Locale.ROOT), " ")
        return IntArray(terms.size) { if (pattern(terms[it]).containsMatchIn(words)) 1 else 0 }
    }

    private val patterns = ConcurrentHashMap<String, Regex>()
    private fun pattern(line: String) = patterns.computeIfAbsent(line) { Regex("""\b(?:$it)\b""") }

    fun request(ctx: Context?, text: String): Boolean {
        val d = detector(ctx, "request") ?: return false
        return d.match(requestFeatures(text, d.terms))
    }
}
