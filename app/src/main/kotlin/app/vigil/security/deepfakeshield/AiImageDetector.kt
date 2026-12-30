package app.vigil.security.deepfakeshield

import android.content.Context
import android.graphics.Bitmap
import android.graphics.BitmapFactory
import android.net.Uri
import app.vigil.security.core.EventKind
import app.vigil.security.core.EventLog
import app.vigil.security.core.Severity
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

/**
 * Checks where a picture came from.
 *
 * The answer comes only from what the file itself says (see [MediaProvenance]): an AI label, real camera details, an
 * editor's name, or nothing. There is deliberately no "AI probability" guessed from the pixels. Without a trained model
 * those guesses are wrong too often in both directions (filters, resizing and compression make real photos look
 * "synthetic", and good generators look "real"), and a wrong answer here is worse than an honest "can't tell".
 */
object AiImageDetector {

    data class ImageAnalysisResult(
        val provenance: MediaProvenance.Report,
        val showsFace: Boolean,
        val error: String? = null,
        /** Chance (0 to 1) the picture is AI-made or face-swapped, from the on-device model, or null when no model is installed. */
        val modelScore: Float? = null,
    )

    /** Sizes that image generators produce by default. A hint only: a cropped photo can be the same size. */
    private val GENERATOR_SIZES = setOf(
        512 to 512, 768 to 768, 1024 to 1024, 2048 to 2048, 1024 to 1536, 1536 to 1024, 1024 to 1792, 1792 to 1024,
        1152 to 896, 896 to 1152, 1216 to 832, 832 to 1216, 1344 to 768, 768 to 1344, 1536 to 640, 640 to 1536,
        1456 to 816, 816 to 1456, 1232 to 928, 928 to 1232, 1344 to 896, 896 to 1344,
    )

    suspend fun analyzeImage(ctx: Context, uri: Uri): ImageAnalysisResult = withContext(Dispatchers.Default) {
        val none = MediaProvenance.Report(MediaProvenance.Origin.UNKNOWN, emptyList())
        val bounds = BitmapFactory.Options().apply { inJustDecodeBounds = true }
        runCatching { ctx.contentResolver.openInputStream(uri)?.use { BitmapFactory.decodeStream(it, null, bounds) } }
        if (bounds.outWidth <= 0 || bounds.outHeight <= 0) {
            return@withContext ImageAnalysisResult(none, false, error = "This file could not be opened as a picture.")
        }
        var prov = MediaProvenance.scan(ctx, uri, isVideo = false)
        if (prov.origin == MediaProvenance.Origin.UNKNOWN && (bounds.outWidth to bounds.outHeight) in GENERATOR_SIZES) {
            prov = prov.copy(facts = prov.facts + "Its size (${bounds.outWidth} × ${bounds.outHeight}) is a standard output size for AI image tools. A cropped or resized photo can be the same size, so this is a hint, not proof.")
        }
        if (prov.origin == MediaProvenance.Origin.UNKNOWN && (bounds.outWidth to bounds.outHeight) !in GENERATOR_SIZES &&
            bounds.outWidth >= 512 && bounds.outHeight >= 512 && bounds.outWidth % 64 == 0 && bounds.outHeight % 64 == 0) {
            prov = prov.copy(facts = prov.facts + "Both sides (${bounds.outWidth} × ${bounds.outHeight}) are multiples of 64, which AI image tools produce and phone cameras rarely do. A hint, not proof.")
        }
        if (prov.origin == MediaProvenance.Origin.UNKNOWN && bounds.outMimeType in setOf("image/png", "image/webp")) {
            prov = prov.copy(facts = prov.facts + "It is a ${bounds.outMimeType!!.substringAfter('/').uppercase()} with no camera details; AI tools usually save this way, but screenshots and downloads do too.")
        }
        var face = false
        var modelScore: Float? = null
        runCatching { loadSmall(ctx, uri, bounds) }.getOrNull()?.let { b ->
            try {
                val box = DeepfakeVideoAnalyzer.faceBox(b)
                face = box != null
                modelScore = DeepfakeModel.score(ctx, b)
                val extra = ArrayList<String>()
                modelScore?.let { extra += "On-device AI model: ${(it * 100).toInt()}% synthetic image score. This score cannot establish authenticity." } ?: run { extra += "The image classifier was unavailable." }
                if (box != null) runCatching {
                    val px = IntArray(b.width * b.height); b.getPixels(px, 0, b.width, 0, 0, b.width, b.height)
                    FaceConsistency.ratio(FaceConsistency.luma(px), b.width, b.height, box)?.let { r -> FaceConsistency.hint(listOf(r))?.let { extra += it } }
                    FaceConsistency.neckColorGap(px, b.width, b.height, box)?.let { g -> FaceConsistency.colorHint(listOf(g))?.let { extra += it } }
                    FaceSeam.inspect(px, b.width, b.height, box).let { c -> FaceSeam.seamHint(listOf(c))?.let { extra += it }; FaceSeam.regionHint(listOf(c))?.let { extra += it } }
                }
                if (extra.isNotEmpty()) prov = prov.copy(facts = extra + prov.facts)
            } finally { b.recycle() }
        }
        if (prov.origin == MediaProvenance.Origin.AI_LABELED) {
            EventLog.add(EventKind.DEEPFAKE, Severity.MEDIUM, "A picture you checked is labeled as AI-made", prov.facts.joinToString(" "))
        } else if ((modelScore ?: 0f) >= 0.85f) {
            EventLog.add(EventKind.DEEPFAKE, Severity.MEDIUM, "A picture you checked looks AI-made or face-swapped to Vigil's model", prov.facts.joinToString(" "))
        }
        ImageAnalysisResult(prov, face, modelScore = modelScore)
    }

    /** Compare decoded, orientation-corrected pixels locally. No network or persistent image storage. */
    suspend fun compareImages(ctx: Context, original: Uri, candidate: Uri): PixelComparison.Result = withContext(Dispatchers.Default) {
        fun load(uri: Uri): Bitmap = android.graphics.ImageDecoder.decodeBitmap(
            android.graphics.ImageDecoder.createSource(ctx.contentResolver, uri)
        ) { decoder, info, _ ->
            val w = info.size.width; val h = info.size.height
            require(w > 0 && h > 0)
            val scale = minOf(1.0, 1024.0 / maxOf(w, h))
            decoder.setTargetSize(maxOf(1, (w * scale).toInt()), maxOf(1, (h * scale).toInt()))
            decoder.allocator = android.graphics.ImageDecoder.ALLOCATOR_SOFTWARE
            decoder.setTargetColorSpace(android.graphics.ColorSpace.get(android.graphics.ColorSpace.Named.SRGB))
        }
        val a = load(original)
        try {
            val b = load(candidate)
            try {
                require(a.width == b.width && a.height == b.height) { "Pictures must have matching dimensions and framing for comparison." }
                fun pixels(bitmap: Bitmap): IntArray = IntArray(bitmap.width * bitmap.height).also {
                    bitmap.getPixels(it, 0, bitmap.width, 0, 0, bitmap.width, bitmap.height)
                }
                PixelComparison.compare(pixels(a), pixels(b))
            } finally { b.recycle() }
        } finally { a.recycle() }
    }

    /** A copy no larger than about 800 px, which is plenty for finding a face. */
    private fun loadSmall(ctx: Context, uri: Uri, bounds: BitmapFactory.Options): Bitmap? {
        var sample = 1
        while (maxOf(bounds.outWidth, bounds.outHeight) / (sample * 2) >= 800) sample *= 2
        val opts = BitmapFactory.Options().apply { inSampleSize = sample }
        return ctx.contentResolver.openInputStream(uri)?.use { BitmapFactory.decodeStream(it, null, opts) }
    }
}
