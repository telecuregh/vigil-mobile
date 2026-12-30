package app.vigil.security.deepfakeshield

import android.content.Context
import android.graphics.Bitmap
import android.media.FaceDetector
import android.media.MediaMetadataRetriever
import android.net.Uri
import app.vigil.security.core.EventKind
import app.vigil.security.core.EventLog
import app.vigil.security.core.Severity
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.withContext

/**
 * Checks where a video came from.
 *
 * The answer comes only from what the file itself says (see [MediaProvenance]): an AI label, a phone camera's recording
 * tags, an editor's name, or nothing. Frames are sampled only to confirm the file really is a playable video and whether
 * a person's face appears in it, which decides whether the "verify this person" advice is shown. No deepfake score is
 * guessed from the pixels: without a trained model that guess is not reliable enough to act on.
 *
 * Beyond provenance it also gives the person things to inspect: face-edge seams and skin-color mismatches ([FaceSeam]),
 * signs the file was saved again ([ReencodeHistory]), the exact frames to pause on, and, when the person has installed
 * models, lip-sync and synthetic-voice results ([LipSyncModel], [AudioSpoofModel]).
 */
object DeepfakeVideoAnalyzer {

    /** The kinds of face glitch Vigil points at, with what to look for when you pause on the flagged frame. */
    enum class Glitch(val title: String, val lookFor: String) {
        EDGE_SEAM("Face edge", "A thin line or shimmer where the face meets the cheek, jaw, hairline or ear, with the skin color changing across it."),
        COLOR("Skin color", "Forehead, cheeks, chin or neck that don't match each other in color."),
        SMOOTH("Smooth face", "A face that looks airbrushed next to sharp hair, ears and background."),
        FLICKER("Flicker", "The face getting sharper or blurrier from one moment to the next while the rest of the picture stays steady."),
    }

    /** A sampled frame's face, cut out with some margin so it can be shown and inspected. [tags] is why it was flagged (empty = nothing odd found). */
    class FrameShot(val timeMs: Long, val face: Bitmap, val tags: Set<Glitch>)

    data class AnalysisResult(
        val provenance: MediaProvenance.Report,
        val framesAnalyzed: Int,
        val showsFace: Boolean,
        val durationMs: Long,
        /** Average chance (0 to 1) the frames are AI-made or face-swapped, from the on-device model, or null when no model is installed. */
        val modelScore: Float? = null,
        /** Moments (ms from the start) where the face looked odd, so the person can pause there and look. */
        val suspectMomentsMs: List<Long> = emptyList(),
        /** Every sampled frame that showed a face, in time order, with the glitches flagged on it. */
        val shots: List<FrameShot> = emptyList(),
        /** Signs the file was saved again after it was recorded. */
        val reencode: ReencodeHistory.Report = ReencodeHistory.Report.EMPTY,
        /** Lip-sync model result (NotInstalled until the person adds a model). */
        val lipSync: AvOutcome = AvOutcome.NotInstalled,
        /** Synthetic-voice model result on the sound track (NotInstalled until the person adds a model). */
        val audioCheck: AvOutcome = AvOutcome.NotInstalled,
    ) {
        fun shotsWith(g: Glitch) = shots.filter { g in it.tags }
    }

    /** How far a video differs from the original clip it should match, frame by frame. Descriptive only. */
    data class VideoComparison(
        val frames: Int,
        val meanChangedPercent: Double,
        val meanAbsoluteDifference: Double,
        val perFrameChangedPercent: List<Double>,
        val durationDiffMs: Long,
    )

    private val _analyzing = MutableStateFlow(false)
    val analyzing: StateFlow<Boolean> = _analyzing

    private val _lastResult = MutableStateFlow<AnalysisResult?>(null)
    val lastResult: StateFlow<AnalysisResult?> = _lastResult

    private const val FRAMES = 10
    private const val FRAME_PX = 640
    private const val SHOT_PX = 320
    private const val GRID_FRAME_MAX_PIXELS = 2_200_000

    private class Rec(val timeMs: Long, val ratio: Double?, val neckGap: Double?, val seam: FaceSeam.Check?, val crop: Bitmap?)

    /** Reads a content Uri as random-access bytes for the MP4 reader. */
    private class UriSource(ctx: Context, uri: Uri) : ByteSource, java.io.Closeable {
        private val pfd = ctx.contentResolver.openFileDescriptor(uri, "r") ?: throw java.io.IOException("cannot open")
        private val ch = java.io.FileInputStream(pfd.fileDescriptor).channel
        override val size: Long = ch.size()
        override fun read(offset: Long, len: Int): ByteArray {
            if (offset < 0 || offset >= size) return ByteArray(0)
            val n = minOf(len.toLong(), size - offset).toInt()
            val buf = java.nio.ByteBuffer.allocate(n)
            var pos = offset
            while (buf.hasRemaining()) { val r = ch.read(buf, pos); if (r <= 0) break; pos += r }
            return buf.array().copyOf(buf.position())
        }
        override fun close() { runCatching { ch.close() }; runCatching { pfd.close() } }
    }

    private fun faceCrop(src: Bitmap, box: FaceConsistency.Box): Bitmap? = runCatching {
        val mx = box.width * 35 / 100; val my = box.height * 35 / 100
        val l = (box.left - mx).coerceAtLeast(0); val t = (box.top - my).coerceAtLeast(0)
        val r = (box.right + mx).coerceAtMost(src.width); val b = (box.bottom + my).coerceAtMost(src.height)
        if (r - l < 16 || b - t < 16) return@runCatching null
        val cut = Bitmap.createBitmap(src, l, t, r - l, b - t)
        val k = SHOT_PX.toFloat() / maxOf(cut.width, cut.height)
        val out = if (k < 1f) Bitmap.createScaledBitmap(cut, (cut.width * k).toInt().coerceAtLeast(1), (cut.height * k).toInt().coerceAtLeast(1), true)
                  else if (cut === src) cut.copy(Bitmap.Config.ARGB_8888, false) else cut
        if (out !== cut && cut !== src) cut.recycle()
        out
    }.getOrNull()

    /** Frames where the face sharpness jumps away from the video's usual value. Only used when the whole video jumps around. */
    private fun flickerIndices(ratios: List<Pair<Int, Double>>): Set<Int> {
        if (ratios.size < 4) return emptySet()
        val vals = ratios.map { it.second }
        val mean = vals.average()
        val sd = kotlin.math.sqrt(vals.sumOf { (it - mean) * (it - mean) } / vals.size)
        if (mean <= 0 || sd / mean <= 0.5) return emptySet()
        val med = FaceConsistency.medianOf(vals)
        return ratios.filter { it.second > med * 1.8 || it.second < med / 1.8 }.map { it.first }.toSet()
    }

    suspend fun analyzeVideo(ctx: Context, uri: Uri): AnalysisResult = withContext(Dispatchers.Default) {
        _analyzing.value = true
        val start = System.currentTimeMillis()
        try {
            var frames = 0
            var faceFrames = 0
            val modelScores = ArrayList<Float>()
            val faceRatios = ArrayList<Double>()
            val neckGaps = ArrayList<Double>()
            val recs = ArrayList<Rec>()
            val grids = ArrayList<ReencodeHistory.Grid>()
            var rotation = 0
            var hasDate = true
            var vw = 0; var vh = 0; var durationMs = 0L
            var hasAudio: Boolean? = null
            val mmr = MediaMetadataRetriever()
            try {
                mmr.setDataSource(ctx, uri)
                val durMs = mmr.extractMetadata(MediaMetadataRetriever.METADATA_KEY_DURATION)?.toLongOrNull() ?: 0L
                durationMs = durMs
                vw = mmr.extractMetadata(MediaMetadataRetriever.METADATA_KEY_VIDEO_WIDTH)?.toIntOrNull() ?: 0
                vh = mmr.extractMetadata(MediaMetadataRetriever.METADATA_KEY_VIDEO_HEIGHT)?.toIntOrNull() ?: 0
                rotation = mmr.extractMetadata(MediaMetadataRetriever.METADATA_KEY_VIDEO_ROTATION)?.toIntOrNull() ?: 0
                hasAudio = mmr.extractMetadata(MediaMetadataRetriever.METADATA_KEY_HAS_AUDIO)?.let { it == "yes" }
                hasDate = mmr.extractMetadata(MediaMetadataRetriever.METADATA_KEY_DATE) != null
                val n = if (durMs <= 0) 1 else FRAMES
                for (i in 0 until n) {
                    ensureActive()
                    val tUs = if (durMs <= 0) 0L else ((i + 0.5) * durMs / n * 1000).toLong()
                    val timeMs = if (durMs <= 0) 0L else ((i + 0.5) * durMs / n).toLong()
                    val bmp = runCatching { mmr.getScaledFrameAtTime(tUs, MediaMetadataRetriever.OPTION_CLOSEST_SYNC, FRAME_PX, FRAME_PX) }.getOrNull() ?: continue
                    try {
                        frames++
                        val box = faceBox(bmp)
                        if (box != null) {
                            faceFrames++
                            runCatching {
                                val px = IntArray(bmp.width * bmp.height); bmp.getPixels(px, 0, bmp.width, 0, 0, bmp.width, bmp.height)
                                val ratio = FaceConsistency.ratio(FaceConsistency.luma(px), bmp.width, bmp.height, box)
                                val gap = FaceConsistency.neckColorGap(px, bmp.width, bmp.height, box)
                                ratio?.let { faceRatios += it }
                                gap?.let { neckGaps += it }
                                recs += Rec(timeMs, ratio, gap, FaceSeam.inspect(px, bmp.width, bmp.height, box), faceCrop(bmp, box))
                            }
                        }
                        DeepfakeModel.score(ctx, bmp)?.let { modelScores += it }
                    } finally { bmp.recycle() }
                }

                // Block grid of the compression, read from a few full-size key frames (needs an unrotated video).
                if (frames > 0 && durMs > 0 && rotation == 0 && vw > 0 && vh > 0 && vw.toLong() * vh <= GRID_FRAME_MAX_PIXELS) {
                    for (f in doubleArrayOf(0.2, 0.5, 0.8)) {
                        ensureActive()
                        val full = runCatching { mmr.getFrameAtTime((f * durMs * 1000).toLong(), MediaMetadataRetriever.OPTION_CLOSEST_SYNC) }.getOrNull() ?: continue
                        try {
                            val px = IntArray(full.width * full.height); full.getPixels(px, 0, full.width, 0, 0, full.width, full.height)
                            grids += ReencodeHistory.blockGrid(FaceConsistency.luma(px), full.width, full.height)
                        } finally { full.recycle() }
                    }
                }
            } catch (e: kotlinx.coroutines.CancellationException) {
                throw e
            } catch (_: Exception) {
                // Not a video this phone can open. frames stays 0 and the screen says so.
            } finally {
                runCatching { mmr.release() }
            }

            // Which frames to look at, and why
            val flicker = flickerIndices(recs.mapIndexedNotNull { i, r -> r.ratio?.let { i to it } })
            val shots = recs.mapIndexedNotNull { i, r ->
                val crop = r.crop ?: return@mapIndexedNotNull null
                val tags = LinkedHashSet<Glitch>()
                if (r.seam?.seam != null) tags += Glitch.EDGE_SEAM
                if ((r.seam?.regionSpread ?: 0.0) > FaceSeam.REGION_SPREAD_LIMIT || (r.neckGap ?: 0.0) > FaceConsistency.NECK_GAP_LIMIT) tags += Glitch.COLOR
                if ((r.ratio ?: 1.0) < 0.35) tags += Glitch.SMOOTH
                if (i in flicker) tags += Glitch.FLICKER
                FrameShot(r.timeMs, crop, tags)
            }
            val suspect = shots.filter { it.tags.isNotEmpty() }.map { it.timeMs }

            // Saved-again history from the file's structure, plus the pixel grid
            val gridNote = if (rotation == 0) ReencodeHistory.gridNote(grids) else null
            val reencode = if (frames > 0) runCatching {
                UriSource(ctx, uri).use { ReencodeHistory.assess(ReencodeHistory.parse(it), gridNote) }
            }.getOrDefault(ReencodeHistory.Report.EMPTY) else ReencodeHistory.Report.EMPTY

            val prov0 = if (frames > 0) MediaProvenance.scan(ctx, uri, isVideo = true) else MediaProvenance.Report(MediaProvenance.Origin.UNKNOWN, emptyList())
            var prov = if (frames > 0) withContainerHints(prov0, vw, vh, durationMs, hasAudio, hasDate) else prov0
            val modelScore = if (modelScores.isEmpty()) null else modelScores.average().toFloat()

            // Lip-sync and sound-track models: run only when the person has installed one
            val lip = if (frames > 0 && faceFrames > 0) LipSyncModel.check(ctx, uri, durationMs, hasAudio) else AvOutcome.NoFace
            val aud = if (frames > 0) AudioSpoofModel.check(ctx, uri, hasAudio) else AvOutcome.Failed("Video frames could not be read.")

            if (frames > 0) {
                val extra = ArrayList<String>()
                if (modelScore != null) {
                    val fake = modelScores.count { it >= 0.5f }
                    extra += "On-device AI model: ${(modelScore * 100).toInt()}% average synthetic image score ($fake of ${modelScores.size} frames above the midpoint). This score cannot establish authenticity."
                }
                (lip as? AvOutcome.Done)?.let { extra += "Lip-sync model: ${(it.mean * 100).toInt()}% average chance the mouth and the sound don't belong together (${it.windows.count { w -> w.fakeProb >= 0.5f }} of ${it.windows.size} moments rated likely fake). This score cannot establish authenticity." }
                (aud as? AvOutcome.Done)?.let { extra += "Voice model: ${(it.mean * 100).toInt()}% average synthetic speech score (${it.windows.count { w -> w.fakeProb >= 0.5f }} of ${it.windows.size} stretches above the midpoint). This score cannot establish authenticity." }
                FaceConsistency.hint(faceRatios)?.let { extra += it }
                FaceConsistency.colorHint(neckGaps)?.let { extra += it }
                val checks = recs.mapNotNull { it.seam }
                FaceSeam.seamHint(checks)?.let { extra += it }
                FaceSeam.regionHint(checks)?.let { extra += it }
                if (extra.isNotEmpty()) prov = prov.copy(facts = extra + prov.facts)
            }
            val result = AnalysisResult(prov, frames, faceFrames > 0, System.currentTimeMillis() - start, modelScore, suspect, shots, reencode, lip, aud)
            _lastResult.value = result
            if (prov.origin == MediaProvenance.Origin.AI_LABELED) {
                EventLog.add(EventKind.DEEPFAKE, Severity.MEDIUM, "A video you checked is labeled as AI-made", prov.facts.joinToString(" "))
            }
            else if (modelScore != null && modelScore >= 0.85f) {
                EventLog.add(EventKind.DEEPFAKE, Severity.MEDIUM, "A video you checked looks AI-made or face-swapped to Vigil's model", prov.facts.joinToString(" "))
            }
            else if (((lip as? AvOutcome.Done)?.mean ?: 0f) >= 0.85f) {
                EventLog.add(EventKind.DEEPFAKE, Severity.MEDIUM, "A video you checked has a mouth that doesn't match its sound, according to Vigil's model", prov.facts.joinToString(" "))
            }
            if (((aud as? AvOutcome.Done)?.mean ?: 0f) >= 0.90f) {
                EventLog.add(EventKind.DEEPFAKE, Severity.MEDIUM, "Possible synthetic speech in video",
                    "Verify the speaker independently.", tags = listOf("ai", "voice"))
            }
            result
        } finally {
            _analyzing.value = false
        }
    }

    /** Output sizes (short side, long side) that AI video tools use by default. */
    private val GENERATOR_VIDEO_SIZES = setOf(
        720 to 1280, 768 to 1280, 832 to 1104, 960 to 960, 1080 to 1080, 720 to 720, 1080 to 1920, 720 to 1280, 480 to 854, 540 to 960,
    )

    /**
     * Hints from the container alone: a short, silent clip with no camera tags at a size AI video tools produce.
     * Real phone clips nearly always carry sound and recording tags, but screen recordings and some downloads match too,
     * so this only adds a plain-language hint and never changes the verdict to "AI".
     */
    private fun withContainerHints(prov: MediaProvenance.Report, w: Int, h: Int, durMs: Long, hasAudio: Boolean?, hasDate: Boolean = true): MediaProvenance.Report {
        if (prov.origin != MediaProvenance.Origin.UNKNOWN && prov.origin != MediaProvenance.Origin.EDITED) return prov
        val hints = ArrayList<String>()
        val size = minOf(w, h) to maxOf(w, h)
        val short = durMs in 1..30_000
        if (hasAudio == false && short) hints += "It is a short clip (${durMs / 1000} s) with no sound track. AI video tools often make clips like this; phone recordings almost always have sound."
        if (size in GENERATOR_VIDEO_SIZES && short && hasAudio == false) hints += "Its size ($w × $h) is a standard output size for AI video tools."
        if (!hasDate && prov.origin == MediaProvenance.Origin.UNKNOWN) hints += "It says almost nothing about when or where it was made. That is common after upload to a messaging app, a screen recording, or metadata removal."
        if (hints.isEmpty()) return prov
        return prov.copy(facts = hints + "These are hints from the file's layout, not proof." + prov.facts)
    }

    /**
     * Android's built-in face finder (it looks for a pair of eyes). True only when it is fairly sure, so a "yes" means a
     * person's face really is in the frame. It can miss faces that are small, turned away or covered.
     */
    fun hasFace(src: Bitmap): Boolean = faceBox(src) != null

    /** The found face as a box in [src] coordinates, or null when no face is found with good confidence. */
    fun faceBox(src: Bitmap): FaceConsistency.Box? {
        val w = src.width and 1.inv()          // the detector needs an even width
        val h = src.height
        if (w < 64 || h < 64) return null
        val cropped = if (w != src.width) Bitmap.createBitmap(src, 0, 0, w, h) else src
        val rgb565 = cropped.copy(Bitmap.Config.RGB_565, false) ?: return null
        try {
            val found = arrayOfNulls<FaceDetector.Face>(1)
            if (FaceDetector(w, h, 1).findFaces(rgb565, found) < 1) return null
            val f = found[0] ?: return null
            if (f.confidence() < 0.5f) return null
            val mid = android.graphics.PointF().also { f.getMidPoint(it) }
            return FaceConsistency.boxFromEyes(mid.x, mid.y, f.eyesDistance(), w, h)
        } finally {
            rgb565.recycle()
            if (cropped !== src) cropped.recycle()
        }
    }

    /**
     * Compares a video with the original clip it should match, at 10 evenly spaced moments. Both must be about the same
     * length and shape. Differences can come from AI, ordinary editing, trimming, filters or compression, so this
     * shows how much changed and never names a cause.
     */
    suspend fun compareVideos(ctx: Context, original: Uri, candidate: Uri): VideoComparison = withContext(Dispatchers.Default) {
        val a = MediaMetadataRetriever(); val b = MediaMetadataRetriever()
        try {
            a.setDataSource(ctx, original); b.setDataSource(ctx, candidate)
            fun dur(m: MediaMetadataRetriever) = m.extractMetadata(MediaMetadataRetriever.METADATA_KEY_DURATION)?.toLongOrNull() ?: 0L
            val da = dur(a); val db = dur(b)
            require(da > 0 && db > 0) { "One of the videos could not be read." }
            val diff = kotlin.math.abs(da - db)
            require(diff <= maxOf(1000L, minOf(da, db) / 20)) { "The videos must be about the same length to compare (${da / 1000} s and ${db / 1000} s). Trim or pick the matching clip." }
            val n = 10
            val perFrame = ArrayList<Double>(); var mad = 0.0; var used = 0
            for (i in 0 until n) {
                ensureActive()
                val tUs = ((i + 0.5) * minOf(da, db) / n * 1000).toLong()
                val fa = runCatching { a.getScaledFrameAtTime(tUs, MediaMetadataRetriever.OPTION_CLOSEST, 320, 320) }.getOrNull() ?: continue
                val fb0 = runCatching { b.getScaledFrameAtTime(tUs, MediaMetadataRetriever.OPTION_CLOSEST, 320, 320) }.getOrNull()
                if (fb0 == null) { fa.recycle(); continue }
                try {
                    val ratioA = fa.width.toDouble() / fa.height; val ratioB = fb0.width.toDouble() / fb0.height
                    require(kotlin.math.abs(ratioA - ratioB) / ratioA < 0.03) { "The videos have different shapes (aspect ratios), so frames can't be lined up." }
                    val fb = if (fb0.width == fa.width && fb0.height == fa.height) fb0 else Bitmap.createScaledBitmap(fb0, fa.width, fa.height, true)
                    try {
                        fun px(bm: Bitmap) = IntArray(bm.width * bm.height).also { bm.getPixels(it, 0, bm.width, 0, 0, bm.width, bm.height) }
                        val r = PixelComparison.compare(px(fa), px(fb))
                        perFrame += r.changedPercent; mad += r.meanAbsoluteDifference; used++
                    } finally { if (fb !== fb0) fb.recycle() }
                } finally { fa.recycle(); fb0.recycle() }
            }
            require(used > 0) { "No matching frames could be read from the two videos." }
            VideoComparison(used, perFrame.average(), mad / used, perFrame, diff)
        } finally {
            runCatching { a.release() }; runCatching { b.release() }
        }
    }
}
