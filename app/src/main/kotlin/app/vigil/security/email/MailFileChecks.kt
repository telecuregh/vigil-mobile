package app.vigil.security.email

import android.graphics.BitmapFactory
import com.google.zxing.BinaryBitmap
import com.google.zxing.RGBLuminanceSource
import com.google.zxing.common.HybridBinarizer
import com.google.zxing.qrcode.QRCodeReader
import com.google.zxing.multi.qrcode.QRCodeMultiReader
import com.google.zxing.NotFoundException
import org.bouncycastle.cms.CMSProcessableByteArray
import org.bouncycastle.cms.CMSSignedData
import org.bouncycastle.cms.jcajce.JcaSimpleSignerInfoVerifierBuilder
import java.util.Base64

/** Local checks for imported messages. No URL is opened and no embedded certificate is trusted. */
internal object MailFileChecks {
    const val UNKNOWN = "Signature could not be verified. Confirm with the sender independently."

    fun signature(type:String, boundary:String?, raw:String): String {
        if (!type.startsWith("multipart/signed", true)) return if (type.contains("pkcs7",true)) UNKNOWN else ""
        if (boundary.isNullOrBlank() || boundary.length > 70 || !type.contains("pkcs7-signature",true)) return UNKNOWN
        return runCatching {
            val payload = raw.substringAfter("\r\n\r\n","")
            val split = ("\r\n"+payload).split("\r\n--$boundary",limit=4)
            require(split.size == 4 && split[3].startsWith("--") && split[1].startsWith("\r\n"))
            val signed = split[1].removePrefix("\r\n")
            require(signed.all { it.code in 1..127 })
            val sig = split[2].substringAfter("\r\n\r\n","")
            require(sig.length in 1..131072 && split[2].substringBefore("\r\n\r\n").contains("pkcs7-signature",true))
            val data = CMSSignedData(CMSProcessableByteArray(signed.toByteArray(Charsets.US_ASCII)),
                Base64.getDecoder().decode(sig.filterNot(Char::isWhitespace)))
            require(data.isDetachedSignature)
            val signer = data.signerInfos.signers.single()
            val cert = data.certificates.getMatches(null).single { signer.sid.match(it) }
            require(signer.verify(JcaSimpleSignerInfoVerifierBuilder().build(cert)))
            "Signed part matches the included certificate. Certificate trust and sender identity remain unverified."
        }.getOrDefault(UNKNOWN)
    }

    /** Inspect a bounded number of actual embedded images. URLs stay local, and
     * arbitrary QR payloads (e.g. contact details or Wi-Fi keys) are discarded. */
    private val stream = Regex("""(?<=[>\s])stream[ \t]{0,8}\r?\n""")
    private val endStream = Regex("""(?:\r\n?|\n)?endstream(?=\s|$)""")
    private val length = Regex("""/Length\s+([0-9]{1,7})(?=\s*(?:/|$))""")
    private val imageSubtype = Regex("""/Subtype\s*/Image(?=[/\s]|$)""")
    private val field = Regex("""/([A-Za-z][A-Za-z0-9]{0,40})\s*(/[A-Za-z][A-Za-z0-9]{0,40}|[0-9]{1,8})\s*""")

    class Images {
        private var seen = 0
        private var scanned = 0
        private var attempts = 0
        private var pixelsLeft = 6_000_000
        private var pdfSeen = false
        private var pdfStreamsLeft = 96
        private var pdfBytesLeft = 1_125_000
        private val processed = mutableMapOf<String, Boolean>()
        private var codes = 0
        private var unchecked = 0
        val links = linkedSetOf<String>()

        val incomplete get() = seen > scanned || unchecked > 0

        fun read(bytes: ByteArray?, digest: String = "") {
            seen++
            if (bytes == null) return
            if (digest.isNotEmpty()) {
                processed[digest]?.let { if (it) scanned++; return }
                processed[digest] = false
            }
            if (++attempts > 6) return
            try {
                val options = BitmapFactory.Options().apply { inJustDecodeBounds = true }
                BitmapFactory.decodeByteArray(bytes, 0, bytes.size, options)
                val w = options.outWidth
                val h = options.outHeight
                if (w !in 1..8192 || h !in 1..8192 || w.toLong() * h > 16_000_000) return
                options.inJustDecodeBounds = false
                var sample = 1
                while (w / sample > 2048 || h / sample > 2048 || (w / sample) * (h / sample) > 2_000_000) sample *= 2
                if ((w / sample) * (h / sample) > pixelsLeft) return
                options.inSampleSize = sample
                val image = BitmapFactory.decodeByteArray(bytes, 0, bytes.size, options) ?: return
                val width = image.width
                val height = image.height
                val pixels = try {
                    if (width.toLong() * height > minOf(2_000_000, pixelsLeft)) return
                    IntArray(width * height).also { image.getPixels(it, 0, width, 0, 0, width, height) }
                } finally { image.recycle() }
                decode(width, height, pixels)
                if (digest.isNotEmpty()) processed[digest] = true
            } catch (_: Exception) {
                // Leave this image out of the checked count.
            }
        }

        /** No page rendering, object resolution or PDF decompression. Only direct
         * streams with a short flat dictionary and an exact byte length qualify.
         * Stop at uncertain boundaries rather than treating binary bytes as objects. */
        fun pdf(data: ByteArray) {
            pdfSeen = true
            if (data.size !in 5..MailAttachments.MAX_FILE_BYTES || pdfStreamsLeft <= 0) return
            val text = String(data, Charsets.ISO_8859_1)
            if (!text.startsWith("%PDF-")) return
            var cursor = 0
            while (pdfStreamsLeft > 0) {
                val marker = stream.find(text, cursor) ?: return
                pdfStreamsLeft--
                val pos = marker.range.first
                val header = text.substring(maxOf(cursor, pos - 2048), pos).trimEnd()
                if (!header.endsWith(">>")) return
                val dict = header.dropLast(2).substringAfterLast("<<", "").trim()
                val start = marker.range.last + 1
                val end = length.find(dict)?.groupValues?.get(1)?.toIntOrNull()?.let { start + it } ?: return
                if (end <= start || end > data.size) return
                val closing = endStream.matchAt(text, end) ?: return
                cursor = closing.range.last + 1
                if (!imageSubtype.containsMatchIn(dict)) continue
                val fields = flatDictionary(dict)
                val w = fields?.get("Width")?.toIntOrNull() ?: 0
                val h = fields?.get("Height")?.toIntOrNull() ?: 0
                val size = end - start
                if (fields == null || fields["Subtype"] != "/Image" || fields["Length"]?.toIntOrNull() != size ||
                    w !in 1..4096 || h !in 1..4096 || w * h > 2_000_000 || size > pdfBytesLeft ||
                    "DecodeParms" in fields || attempts >= 6) {
                    read(null)
                    continue
                }
                pdfBytesLeft -= size
                when {
                    fields["Filter"] == "/DCTDecode" && size >= 4 && data[start] == (-1).toByte() &&
                        data[start + 1] == 0xd8.toByte() && data[end - 2] == (-1).toByte() && data[end - 1] == 0xd9.toByte() -> {
                        val jpeg = data.copyOfRange(start, end)
                        read(jpeg, app.vigil.security.files.FileHash.sha256(jpeg.inputStream()).orEmpty())
                    }
                    "Filter" !in fields && fields["ColorSpace"] == "/DeviceGray" && fields["BitsPerComponent"] == "8" &&
                        size == w * h && size <= pixelsLeft -> {
                        seen++
                        attempts++
                        val pixels = IntArray(size) { (data[start + it].toInt() and 255) * 0x010101 }
                        try { decode(w, h, pixels) } catch (_: Exception) { /* Remains unscanned. */ }
                    }
                    else -> read(null)
                }
            }
        }

        private fun flatDictionary(dict: String): Map<String, String>? {
            val fields = mutableMapOf<String, String>()
            var cursor = 0
            while (cursor < dict.length) {
                val pair = field.matchAt(dict, cursor) ?: return null
                if (fields.put(pair.groupValues[1], pair.groupValues[2]) != null || fields.size > 24) return null
                cursor = pair.range.last + 1
            }
            return fields
        }

        internal fun decode(width: Int, height: Int, pixels: IntArray) {
            if (width <= 0 || height <= 0 || width.toLong() * height > minOf(2_000_000, pixelsLeft)) return
            pixelsLeft -= width * height
            val bitmap = BinaryBitmap(HybridBinarizer(RGBLuminanceSource(width, height, pixels)))
            val results = try { QRCodeMultiReader().decodeMultiple(bitmap).toList() }
                catch (_: NotFoundException) { emptyList() }
            val found = results.ifEmpty {
                try { listOf(QRCodeReader().decode(bitmap)) }
                catch (_: com.google.zxing.ReaderException) { emptyList() }
            }
            scanned++
            for (result in found) {
                codes++
                val text = result.text.orEmpty().trim()
                val url = when {
                    text.startsWith("URL:", true) -> text.drop(4).trim()
                    text.startsWith("www.", true) -> "https://$text"
                    else -> text
                }
                if (url in links) continue
                if (url.length <= 4096 && links.size < 12 && !url.any { it.isWhitespace() || it.isISOControl() } &&
                    (url.startsWith("https://",true) || url.startsWith("http://",true)) &&
                    url.substringAfter("://").substringBefore('/').substringBefore('?').substringBefore('#').isNotBlank()) links += url
                else unchecked++
            }
        }

        fun summary() = buildString {
            if (seen == 0 && scanned == 0 && !pdfSeen) return@buildString
            if (codes > 0) append("QR code detected. ${links.size} web destinations extracted. Confirm independently before scanning.")
            else if (scanned > 0) append("Checked $scanned embedded image(s). No QR code decoded.")
            if (seen > scanned) append(" ${seen - scanned} image(s) unavailable or outside scan limits.")
            if (unchecked > 0) append(" $unchecked QR payload(s) could not be checked as web links.")
            if (pdfSeen) append(" PDF QR checks cover only supported embedded images. Pages were not rendered.")
        }.trim()
    }
}
