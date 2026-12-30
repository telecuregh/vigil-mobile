package app.vigil.security.deepfakeshield

import kotlin.math.abs

/** Random access to a file's bytes, so the MP4 reader works on a phone file or a byte array in a test. */
interface ByteSource {
    val size: Long
    fun read(offset: Long, len: Int): ByteArray
}

class ArraySource(private val b: ByteArray) : ByteSource {
    override val size: Long get() = b.size.toLong()
    override fun read(offset: Long, len: Int): ByteArray {
        if (offset < 0 || offset >= b.size) return ByteArray(0)
        val end = minOf(b.size.toLong(), offset + len).toInt()
        return b.copyOfRange(offset.toInt(), end)
    }
}

/**
 * Reads the structure of an MP4 / MOV file (never the pictures) and looks for signs the video was saved again after it
 * was recorded: software encoder fingerprints, editor and converter names, default handler names left by FFmpeg,
 * a modification time later than the creation time, blanked timestamps, cuts, converted frame rate, a bitrate squeezed
 * the way messaging apps do it, and audio that doesn't line up with the picture.
 *
 * It counts SIGNS, not generations. A video can be saved twice with no trace, and metadata is easy to strip, so
 * "nothing found" proves nothing. Messaging apps and social media re-encode everything, so signs here are not evidence
 * of a fake either; they say how far this file is from a camera original, which tells you how much to trust the
 * pixels.
 */
object ReencodeHistory {
    enum class Level { UNREADABLE, NONE_FOUND, SOME, LIKELY }

    class Track {
        var handler = ""; var handlerName = ""; var codec = ""; var compressor = ""
        var width = 0; var height = 0; var channels = 0; var sampleRate = 0
        var timescale = 0L; var duration = 0L; var created = 0L; var modified = 0L
        var sampleCount = 0L; var totalBytes = 0L
        val deltas = HashMap<Long, Long>()          // sample duration -> how many samples
        var editEntries = 0; var editStartsLate = false
        var hasCtts = false; var syncCount = 0L
        var firstChunk = -1L
        val seconds: Double get() = if (timescale > 0) duration.toDouble() / timescale else 0.0
        val isVideo get() = handler == "vide"
        val isAudio get() = handler == "soun"
    }

    class Mp4Info {
        var ok = false
        var brand = ""
        var moovBeforeMdat = false
        var movieCreated = 0L; var movieModified = 0L
        val encoderTags = ArrayList<String>()       // text from ©too / ©swr / ©enc style tags
        val tracks = ArrayList<Track>()
        var encoderStrings = ArrayList<String>()    // x264 / x265 / Lavc banners found inside the first video samples
        val video: Track? get() = tracks.firstOrNull { it.isVideo }
        val audio: Track? get() = tracks.firstOrNull { it.isAudio }
    }

    data class Report(val level: Level, val signs: List<String>, val avFacts: List<String>, val details: List<String>) {
        companion object { val EMPTY = Report(Level.UNREADABLE, emptyList(), emptyList(), emptyList()) }
    }

    // ─── MP4 reader ──────────────────────────────────────────────────────────────────────────────

    private class Rd(val b: ByteArray) {
        fun u8(o: Int) = b[o].toInt() and 255
        fun u16(o: Int) = (u8(o) shl 8) or u8(o + 1)
        fun u32(o: Int): Long = (u16(o).toLong() shl 16) or u16(o + 2).toLong()
        fun s32(o: Int): Long = u32(o).let { if (it >= 0x80000000L) it - 0x100000000L else it }
        fun u64(o: Int): Long = (u32(o) shl 32) or u32(o + 4)
        fun tag(o: Int) = String(b, o, 4, Charsets.ISO_8859_1)
    }

    private const val MAX_MOOV = 48 * 1024 * 1024
    private val CONTAINERS = setOf("moov", "trak", "mdia", "minf", "stbl", "udta", "edts", "ilst")

    fun parse(src: ByteSource): Mp4Info {
        val info = Mp4Info()
        try {
            var off = 0L
            var sawMdat = false
            var firstBox = true
            while (off + 8 <= src.size) {
                val hdr = src.read(off, 16)
                if (hdr.size < 8) break
                val r = Rd(hdr)
                var size = r.u32(0); val type = r.tag(4)
                var hlen = 8
                if (size == 1L) { if (hdr.size < 16) break; size = r.u64(8); hlen = 16 } else if (size == 0L) size = src.size - off
                if (size < hlen) break
                if (firstBox) {
                    if (type != "ftyp" && type != "moov" && type != "mdat" && type != "wide" && type != "free" && type != "skip") return info
                    firstBox = false
                }
                when (type) {
                    "ftyp" -> src.read(off + hlen, 8).takeIf { it.size >= 4 }?.let { info.brand = String(it, 0, 4, Charsets.ISO_8859_1) }
                    "mdat" -> sawMdat = true
                    "moov" -> {
                        if (size - hlen in 1..MAX_MOOV.toLong()) {
                            info.moovBeforeMdat = !sawMdat
                            val body = src.read(off + hlen, (size - hlen).toInt())
                            parseBoxes(Rd(body), 0, body.size, info, null)
                            info.ok = true
                        }
                    }
                }
                off += size
            }
            if (info.ok) readEncoderBanners(src, info)
        } catch (_: Exception) {
            // truncated or odd file: keep whatever was read
        }
        return info
    }

    private fun parseBoxes(r: Rd, start: Int, end: Int, info: Mp4Info, tr: Track?) {
        var o = start
        while (o + 8 <= end) {
            var size = r.u32(o); val type = r.tag(o + 4)
            var hlen = 8
            if (size == 1L) { size = r.u64(o + 8); hlen = 16 } else if (size == 0L) size = (end - o).toLong()
            if (size < hlen || o + size > end) return
            val bs = o + hlen; val be = (o + size).toInt()
            when {
                type == "trak" -> { val t = Track(); info.tracks += t; parseBoxes(r, bs, be, info, t) }
                type == "meta" -> parseBoxes(r, bs + 4, be, info, tr)               // full box: 4 bytes of version and flags first
                type in CONTAINERS -> parseBoxes(r, bs, be, info, tr)
                type == "mvhd" -> if (tr == null) { val v = r.u8(bs); if (v == 1) { info.movieCreated = r.u64(bs + 4); info.movieModified = r.u64(bs + 12) } else { info.movieCreated = r.u32(bs + 4); info.movieModified = r.u32(bs + 8) } }
                type == "mdhd" -> tr?.let { t -> if (r.u8(bs) == 1) { t.created = r.u64(bs + 4); t.modified = r.u64(bs + 12); t.timescale = r.u32(bs + 20); t.duration = r.u64(bs + 24) } else { t.created = r.u32(bs + 4); t.modified = r.u32(bs + 8); t.timescale = r.u32(bs + 12); t.duration = r.u32(bs + 16) } }
                type == "hdlr" -> tr?.let { t -> t.handler = r.tag(bs + 8); t.handlerName = text(r.b, bs + 24, be) }
                type == "stsd" -> tr?.let { t -> parseStsd(r, bs, be, t) }
                type == "stts" -> tr?.let { t -> val n = r.u32(bs + 4).toInt(); var p = bs + 8; for (i in 0 until n) { if (p + 8 > be) break; val c = r.u32(p); val d = r.u32(p + 4); t.deltas.merge(d, c, Long::plus); p += 8 } }
                type == "stsz" -> tr?.let { t ->
                    val fixed = r.u32(bs + 4); val n = r.u32(bs + 8)
                    t.sampleCount = n
                    if (fixed != 0L) t.totalBytes = fixed * n
                    else { var p = bs + 12; var sum = 0L; var i = 0L; while (i < n && p + 4 <= be) { sum += r.u32(p); p += 4; i++ }; t.totalBytes = sum }
                }
                type == "stco" -> tr?.let { t -> if (r.u32(bs + 4) > 0 && bs + 12 <= be) t.firstChunk = r.u32(bs + 8) }
                type == "co64" -> tr?.let { t -> if (r.u32(bs + 4) > 0 && bs + 16 <= be) t.firstChunk = r.u64(bs + 8) }
                type == "ctts" -> tr?.hasCtts = true
                type == "stss" -> tr?.let { t -> t.syncCount = r.u32(bs + 4) }
                type == "elst" -> tr?.let { t ->
                    val v = r.u8(bs); val n = r.u32(bs + 4).toInt()
                    t.editEntries = n
                    if (n > 0) { val mt = if (v == 1) r.u64(bs + 8 + 8) else r.s32(bs + 8 + 4); if (mt > 0) t.editStartsLate = true }
                }
                type.startsWith("\u00A9") && tr == null -> {                       // ©too, ©swr, ©enc ...
                    if (be - bs > 16 && r.tag(bs + 4) == "data") text(r.b, bs + 16, be).takeIf { it.isNotBlank() }?.let { info.encoderTags += it }
                }
            }
            o = be
        }
    }

    private fun parseStsd(r: Rd, bs: Int, be: Int, t: Track) {
        val e = bs + 8
        if (e + 36 > be) return
        t.codec = r.tag(e + 4)
        if (t.handler == "vide" && e + 82 <= be) {
            t.width = r.u16(e + 32); t.height = r.u16(e + 34)
            val len = r.u8(e + 50).coerceAtMost(31)
            t.compressor = String(r.b, e + 51, len, Charsets.ISO_8859_1).trim()
        } else if (t.handler == "soun") {
            t.channels = r.u16(e + 24); t.sampleRate = r.u16(e + 32)
        }
    }

    private fun text(b: ByteArray, from: Int, to: Int): String {
        var end = from
        while (end < to && end < b.size && b[end].toInt() != 0) end++
        if (from >= end) return ""
        return String(b, from, end - from, Charsets.ISO_8859_1).filter { it.code in 32..126 }.trim()
    }

    /** Software encoders write a banner (x264 / x265 / libavcodec) at the start of the first video sample. Hardware encoders in phones don't. */
    private fun readEncoderBanners(src: ByteSource, info: Mp4Info) {
        val v = info.video ?: return
        if (v.firstChunk < 0 || v.firstChunk >= src.size) return
        val s = String(src.read(v.firstChunk, 6144), Charsets.ISO_8859_1)
        Regex("x264 - core \\d+[^\\u0000]{0,40}").find(s)?.let { info.encoderStrings += "x264" + (if ("crf=" in s) " (quality-based CRF setting)" else "") }
        Regex("x265 \\(build|x265 - ").find(s)?.let { info.encoderStrings += "x265" }
        if ("Lavc" in s) info.encoderStrings += "FFmpeg libavcodec"
    }

    // ─── Assessment ──────────────────────────────────────────────────────────────────────────────

    private val EDITOR_NAMES = listOf("capcut", "inshot", "premiere", "davinci", "final cut", "kinemaster", "filmora", "clipchamp", "vn video", "handbrake", "ffmpeg", "lavf", "shotcut", "openshot", "movavi", "wondershare", "veed", "canva", "ezgif", "online-convert", "cloudconvert")
    private val STANDARD_FPS = doubleArrayOf(15.0, 23.976, 24.0, 25.0, 29.97, 30.0, 48.0, 50.0, 59.94, 60.0, 90.0, 120.0, 240.0)
    private const val EPOCH_1904_TO_1970 = 2082844800L

    fun assess(info: Mp4Info, gridNote: String? = null): Report {
        if (!info.ok || info.video == null) return Report.EMPTY.copy(details = listOf("Only MP4, MOV and 3GP files can be read for this check."))
        var score = 0
        val signs = ArrayList<String>(); val av = ArrayList<String>(); val details = ArrayList<String>()
        val v = info.video!!
        fun sign(w: Int, t: String) { score += w; signs += t }

        // encoder fingerprints
        if (info.encoderStrings.isNotEmpty()) sign(2, "The picture data carries a software encoder's banner (${info.encoderStrings.distinct().joinToString(", ")}). Phone cameras use hardware encoders and leave none, so this video was converted or exported after it was recorded.")
        val named = info.encoderTags.filter { t -> EDITOR_NAMES.any { it in t.lowercase() } }
        if (named.isNotEmpty()) sign(2, "The file names the program that last saved it: ${named.distinct().joinToString(", ") { it.take(40) }}.")
        else if (info.encoderTags.isNotEmpty()) details += "Writer tag: ${info.encoderTags.distinct().joinToString(", ") { it.take(40) }}."
        val ff = v.handlerName.equals("VideoHandler", true) || info.audio?.handlerName.equals("SoundHandler", true)
        if (ff && named.isEmpty() && info.encoderStrings.isEmpty()) sign(1, "The track names (\"VideoHandler\", \"SoundHandler\") are the defaults FFmpeg-based converters write. Phone cameras write their own.")
        if (v.compressor.contains("x264", true) || v.compressor.contains("lavc", true)) sign(1, "The video track says it was compressed by ${v.compressor.take(24)}.")

        // timestamps
        val unixOf = { t: Long -> if (t > EPOCH_1904_TO_1970) t - EPOCH_1904_TO_1970 else 0L }
        if (info.movieCreated == 0L && info.movieModified == 0L && v.created == 0L) sign(1, "The creation and modification times are blank. Converters and \"remove metadata\" tools do this; cameras write them.")
        else if (info.movieModified > info.movieCreated + 60 && unixOf(info.movieCreated) > 0) sign(1, "It was saved again ${humanGap(info.movieModified - info.movieCreated)} after it was created.")

        // cuts
        if (v.editEntries > 1) sign(1, "The video's timeline has ${v.editEntries} segments, so it was cut or joined.")
        else if (v.editStartsLate) sign(1, "The video starts partway into its recording (trimmed at the start).")

        // frame rate
        val total = v.deltas.entries.sumOf { it.key * it.value }
        val count = v.deltas.values.sum()
        if (v.timescale > 0 && total > 0 && count > 10) {
            val fps = count.toDouble() * v.timescale / total
            val nearest = STANDARD_FPS.minByOrNull { abs(it - fps) }!!
            val domShare = (v.deltas.maxByOrNull { it.value }?.value ?: 0L).toDouble() / count
            details += "Frame rate ${"%.2f".format(fps)} fps" + (if (domShare < 0.9) ", variable" else "") + "."
            if (abs(fps - nearest) / nearest > 0.02 && domShare >= 0.9) sign(1, "Its frame rate (${"%.2f".format(fps)} fps) is not a standard one, which happens when a video's frame rate is converted.")

            // squeeze
            val secs = total.toDouble() / v.timescale
            if (secs > 0.5 && v.width > 0 && v.height > 0 && v.totalBytes > 0) {
                val bitsPerPixelFrame = v.totalBytes * 8.0 / secs / (v.width.toDouble() * v.height * fps)
                details += "Video bitrate ${"%.1f".format(v.totalBytes * 8.0 / secs / 1_000_000)} Mbit/s at ${v.width} × ${v.height}."
                if (bitsPerPixelFrame < 0.035) sign(1, "It is compressed very hard for its size (${"%.3f".format(bitsPerPixelFrame)} bits per pixel). Messaging apps and social media do this, and each pass blurs what a swap or fake leaves behind.")
            }
        }

        // audio against picture
        val a = info.audio
        if (a == null) av += "There is no sound track."
        else {
            if (a.sampleRate > 0) av += "Sound: ${a.sampleRate} Hz, ${if (a.channels == 1) "mono" else "${a.channels} channels"}, ${a.codec.trim()}."
            val gap = abs(a.seconds - v.seconds)
            if (v.seconds > 1 && a.seconds > 0 && gap > 0.5) { av += "The sound is ${"%.1f".format(gap)} s ${if (a.seconds > v.seconds) "longer" else "shorter"} than the picture. Sound that was replaced, dubbed or cut separately often ends up this way."; score += 1 }
            if (a.sampleRate in intArrayOf(16000, 22050, 24000) && a.channels == 1) av += "Mono sound at ${a.sampleRate} Hz is typical of speech-synthesis output; a phone camera records 44.1 or 48 kHz. Messaging apps can lower it, so treat as a hint."
        }
        gridNote?.let { sign(2, it) }

        val level = when { score >= 3 -> Level.LIKELY; score >= 1 -> Level.SOME; else -> Level.NONE_FOUND }
        return Report(level, signs, av, details)
    }

    private fun humanGap(sec: Long): String = when {
        sec < 3600 -> "${sec / 60} min"
        sec < 86400 * 2 -> "${sec / 3600} h"
        else -> "${sec / 86400} days"
    }

    // ─── Block grid (pictures that were compressed, then cropped or moved) ─────────────────────

    /**
     * Video and JPEG compression work on a fixed grid of blocks starting at the picture's top-left corner. Blocking
     * leaves small jumps exactly on the block lines. If the picture was compressed, then cropped, shifted or re-framed
     * and compressed again, the old grid is still there but no longer starts at the corner. [xOffset] / [yOffset] give
     * where the grid lines fall (0 = on the corner, as in an uncropped original), or null when no grid shows.
     */
    data class Grid(val xOffset: Int?, val xRatio: Double, val yOffset: Int?, val yRatio: Double)

    const val GRID_RATIO_MIN = 1.3

    fun blockGrid(gray: IntArray, w: Int, h: Int): Grid {
        if (w < 64 || h < 64) return Grid(null, 0.0, null, 0.0)
        val colSum = DoubleArray(w); val rowSum = DoubleArray(h)
        for (y in 1 until h) {
            val row = y * w
            for (x in 1 until w) {
                val d = abs(gray[row + x] - gray[row + x - 1]).toDouble()
                colSum[x] += d
                rowSum[y] += abs(gray[row + x] - gray[row - w + x]).toDouble()
            }
        }
        val (xo, xr) = foldPeak(colSum)
        val (yo, yr) = foldPeak(rowSum)
        return Grid(if (xr >= GRID_RATIO_MIN) xo else null, xr, if (yr >= GRID_RATIO_MIN) yo else null, yr)
    }

    private fun foldPeak(s: DoubleArray): Pair<Int, Double> {
        val bin = DoubleArray(8); val cnt = IntArray(8)
        for (i in 1 until s.size) { bin[i % 8] += s[i]; cnt[i % 8]++ }
        for (i in 0 until 8) if (cnt[i] > 0) bin[i] /= cnt[i]
        var best = 0
        for (i in 1 until 8) if (bin[i] > bin[best]) best = i
        val others = (0 until 8).filter { it != best }.map { bin[it] }.average()
        return best to (if (others > 0.0) bin[best] / others else 0.0)
    }

    /** A sentence for when the grid is clearly not on the corner, from frames that are neither rotated nor scaled. */
    fun gridNote(grids: List<Grid>): String? {
        val shifted = grids.filter { (it.xOffset != null && it.xOffset != 0) || (it.yOffset != null && it.yOffset != 0) }
        if (grids.isEmpty() || shifted.size * 2 <= grids.size) return null
        val xs = shifted.mapNotNull { it.xOffset }.groupingBy { it }.eachCount().maxByOrNull { it.value }?.key
        val ys = shifted.mapNotNull { it.yOffset }.groupingBy { it }.eachCount().maxByOrNull { it.value }?.key
        return "The compression block grid inside the pictures is offset from the corner (by ${xs ?: 0} px across, ${ys ?: 0} px down, modulo 8). That happens when a video is compressed, then cropped or re-framed and compressed again."
    }
}
