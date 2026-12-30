package app.vigil.security.vision

import android.content.Context
import android.graphics.*
import android.media.MediaMetadataRetriever
import android.net.Uri
import kotlin.math.min

private const val SIDE = 360

private fun Bitmap.luma(): IntArray {
    val size = min(width, height)
    val left = (width - size) / 2
    val top = (height - size) / 2
    val square = Bitmap.createBitmap(SIDE, SIDE, Bitmap.Config.ARGB_8888)
    Canvas(square).drawBitmap(this, Rect(left, top, left + size, top + size),
        Rect(0, 0, SIDE, SIDE), Paint(Paint.FILTER_BITMAP_FLAG))
    val pixels = IntArray(SIDE * SIDE)
    square.getPixels(pixels, 0, SIDE, 0, 0, SIDE, SIDE)
    square.recycle()
    for (i in pixels.indices) pixels[i] = visibleLuma(pixels[i])
    return pixels
}

internal class ImportedOptics(val current:IntArray, val prior:IntArray?, val label:String) {
    fun render(mode:Band, gain:Float):ViewFrame {
        val stack = LightStack(SIDE)
        if (prior != null) stack.render(prior, mode, gain)
        val result = stack.render(current, mode, gain)
        return ViewFrame(Bitmap.createBitmap(result.pixels, SIDE, SIDE, Bitmap.Config.ARGB_8888),
            "Imported $label · ${mode.title} · mean brightness ${result.average}/255")
    }
}

internal fun readOptics(context:Context, uri:Uri, video:Boolean, fraction:Float):ImportedOptics {
    require(uri.scheme == "content")
    val resolver = context.contentResolver
    if (!video) {
        val bitmap = ImageDecoder.decodeBitmap(ImageDecoder.createSource(resolver, uri)) { decoder, info, _ ->
            decoder.allocator = ImageDecoder.ALLOCATOR_SOFTWARE
            val max = maxOf(info.size.width, info.size.height)
            decoder.setTargetSampleSize(maxOf(1, max / 900))
        }
        return ImportedOptics(bitmap.luma(), null, "photo")
    }
    val reader = MediaMetadataRetriever()
    try {
        reader.setDataSource(context, uri)
        val duration = reader.extractMetadata(MediaMetadataRetriever.METADATA_KEY_DURATION)!!.toLong()
        require(duration in 1..Long.MAX_VALUE / 1000)
        val ms = ((duration - 1) * fraction.toDouble()).toLong()
        fun sample(time:Long) = reader.getScaledFrameAtTime(time * 1000,
            MediaMetadataRetriever.OPTION_CLOSEST, 900, 900)!!.luma()
        return ImportedOptics(sample(ms), if (ms > 0) sample(maxOf(0L, ms - 200L)) else null,
            "video · requested %.2f s".format(ms / 1000.0))
    } finally {
        reader.release()
    }
}
