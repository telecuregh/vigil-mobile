package app.vigil.security.receipt

import android.graphics.Bitmap
import app.vigil.security.ml.Canon
import app.vigil.security.ml.ScamWorld
import android.graphics.BitmapFactory
import android.graphics.BitmapRegionDecoder
import android.graphics.Color
import android.graphics.Rect
import androidx.exifinterface.media.ExifInterface
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.InputStream
import java.util.Calendar
import kotlin.math.abs
import kotlin.math.max
import kotlin.math.min

/**
 * Receipt / payment-screenshot forensics. Everything below is computed from the picked file; no
 * check reports a result it did not actually compute.
 *
 *   1. ELA       - Error Level Analysis on the original JPEG bytes (not applicable to PNG/WebP sources)
 *   2. Metadata  - EXIF / XMP / PNG-chunk editing-software tags, modified-after-capture timestamps,
 *                  stale embedded thumbnail
 *   3. Template  - provider template + field validation. Needs the receipt TEXT (paste it in): this
 *                  build has no OCR engine, so without text the layer is reported "not evaluated"
 *   4. Text      - amounts / dates / hidden characters in that text (same requirement)
 *
 * Layers that could not run are marked evaluated=false and are left OUT of the verdict, which is
 * INCONCLUSIVE when too little evidence was available. Forensics can show tampering; it can never
 * prove a screenshot is a genuine payment, so even a clean result tells the user to check the account.
 */
object ReceiptVerifier {

    // ── Public data classes ────────────────────────────────────────────────

    enum class Verdict { AUTHENTIC, SUSPICIOUS, FORGED, INCONCLUSIVE }

    data class VerificationResult(
        val verdict: Verdict,
        val confidence: Float,
        val layers: List<LayerResult>,
        val tamperedRegions: List<Region>,
    )

    data class LayerResult(
        val name: String,
        val passed: Boolean,
        val confidence: Float,
        val findings: List<String>,
        /** false = the check could not run (no applicable data); excluded from the verdict. */
        val evaluated: Boolean = true,
        /** Short human explanation, shown when the layer was not evaluated or passed with notes. */
        val note: String = "",
    )

    data class Region(
        val x: Int,
        val y: Int,
        val width: Int,
        val height: Int,
        val severity: Float,
        val description: String,
    )

    enum class Authenticity { AUTHENTIC, SUSPICIOUS, LIKELY_FORGED, FORGED, INCONCLUSIVE }

    data class ReceiptFinding(
        val layer: String,
        val description: String,
        val severity: Float,
    )

    data class ReceiptVerdict(
        val provider: String?,
        val authenticity: Authenticity,
        val confidence: Float,
        val findings: List<ReceiptFinding>,
        val recommendation: String,
        val verificationResult: VerificationResult? = null,
        /** ELA intensity map (not persisted). Null when ELA did not run. */
        val heatmap: Bitmap? = null,
        /** Fields found in the supplied text for the matched template (amount, reference, date...). */
        val fields: Map<String, String> = emptyMap(),
    )

    // ── Pre-filter ─────────────────────────────────────────────────────────

    /** Cheap check used by the auto-scan paths: does this image look like a receipt/screenshot at all? */
    fun looksLikeReceipt(bitmap: Bitmap): Boolean {
        if (bitmap.width < 100 || bitmap.height < 100) return false
        val ratio = bitmap.height.toFloat() / bitmap.width.toFloat()
        if (ratio < 0.5f || ratio > 4.0f) return false
        val small = Bitmap.createScaledBitmap(bitmap, 50, 50, true)
        val pixels = IntArray(2500)
        small.getPixels(pixels, 0, 50, 0, 0, 50, 50)
        if (small !== bitmap) small.recycle()
        fun lum(px: Int) = 0.299 * Color.red(px) + 0.587 * Color.green(px) + 0.114 * Color.blue(px)
        var bg = 0
        for (px in pixels) { val l = lum(px); if (l > 200 || l < 50) bg++ }
        if (bg.toFloat() / pixels.size < 0.30f) return false
        var edges = 0
        for (y in 1 until 50) for (x in 0 until 50) {
            if (abs(lum(pixels[(y - 1) * 50 + x]) - lum(pixels[y * 50 + x])) > 80) edges++
        }
        return edges > 50
    }

    // ── Entry points ───────────────────────────────────────────────────────

    /** Raw file bytes (preferred: lets ELA and metadata see the real file) plus optional receipt text. */
    /** Text-only check (SMS / chat / email body): template + text layers only. */
    fun verifyText(text: String): ReceiptVerdict = analyze(null, null, text)

    fun verifyBytes(bytes: ByteArray, text: String? = null): ReceiptVerdict = analyze(bytes, null, text)

    /** Legacy entry used by auto-scan paths: file stream if we have one, else just the decoded bitmap. */
    fun verify(bitmap: Bitmap, inputStream: InputStream?, fileSize: Long): ReceiptVerdict {
        val bytes = runCatching { inputStream?.readBytes()?.takeIf { it.size <= MAX_BYTES } }.getOrNull()
        return analyze(bytes, bitmap, null)
    }

    suspend fun verify(bitmap: Bitmap, text: String? = null): VerificationResult =
        analyze(null, bitmap, text).verificationResult
            ?: VerificationResult(Verdict.INCONCLUSIVE, 0f, emptyList(), emptyList())

    const val MAX_BYTES = 40 * 1024 * 1024

    private fun analyze(bytes: ByteArray?, bitmap: Bitmap?, textIn: String?): ReceiptVerdict {
        val text = textIn?.take(50_000)?.takeIf { it.isNotBlank() }
        val format = bytes?.let { sniff(it) } ?: Format.UNKNOWN

        val ela = runLayer("ELA") { elaLayer(bytes, format) }
        val meta = runLayer("Metadata") { metadataLayer(bytes, format, bitmap) }
        val tmpl = runCatching { templateLayer(text) }.getOrElse {
            TemplateOut(LayerResult("Template", true, 0.5f, emptyList(), false, "Template check failed: ${it.message}"), emptyList(), null, emptyMap())
        }
        val textLayer = runLayer("Text") { textLayer(text, tmpl.template) }

        val layers = listOf(ela.layer, tmpl.layer, textLayer.layer, meta.layer)
        val findings = ela.findings + tmpl.findings + textLayer.findings + meta.findings

        val evaluated = layers.filter { it.evaluated }
        val avg = if (evaluated.isEmpty()) 0.5f else evaluated.map { it.confidence }.average().toFloat()
        // Separate a pressure tactic from evidence of edits. Multiple dates or repeated text
        // do not establish image forgery. No on-device check can confirm settlement.
        val authenticity = when {
            ela.layer.evaluated && !ela.layer.passed && meta.layer.evaluated && !meta.layer.passed ->
                Authenticity.LIKELY_FORGED
            findings.any { it.severity >= 0.5f } -> Authenticity.SUSPICIOUS
            else -> Authenticity.INCONCLUSIVE
        }

        val confidence = when (authenticity) {
            Authenticity.FORGED -> (1f - avg).coerceIn(0.7f, 0.95f)
            Authenticity.LIKELY_FORGED -> (1f - avg).coerceIn(0.55f, 0.85f)
            Authenticity.SUSPICIOUS -> (1f - avg).coerceIn(0.35f, 0.7f)
            Authenticity.AUTHENTIC -> avg.coerceIn(0.55f, 0.85f)   // never claims near-certainty
            Authenticity.INCONCLUSIVE -> 0.0f
        }

        val notRun = layers.filter { !it.evaluated }
        val recommendation = buildRecommendation(authenticity, findings, tmpl.template, notRun)

        val vr = VerificationResult(
            verdict = when (authenticity) {
                Authenticity.FORGED -> Verdict.FORGED
                Authenticity.LIKELY_FORGED, Authenticity.SUSPICIOUS -> Verdict.SUSPICIOUS
                Authenticity.AUTHENTIC -> Verdict.AUTHENTIC
                Authenticity.INCONCLUSIVE -> Verdict.INCONCLUSIVE
            },
            confidence = confidence, layers = layers, tamperedRegions = ela.regions,
        )
        val fields = tmpl.fields.toMutableMap()
        if (text != null && "amount" !in fields) ReceiptSignals.amountIn(text)?.let { fields["amount"] = it }
        return ReceiptVerdict(tmpl.template?.name, authenticity, confidence, findings, recommendation, vr, ela.heatmap, fields)
    }

    // ── Plumbing ───────────────────────────────────────────────────────────

    private class LayerOut(
        val layer: LayerResult,
        val findings: List<ReceiptFinding> = emptyList(),
        val regions: List<Region> = emptyList(),
        val heatmap: Bitmap? = null,
    )

    private inline fun runLayer(name: String, block: () -> LayerOut): LayerOut =
        try { block() } catch (e: OutOfMemoryError) {
            LayerOut(LayerResult(name, true, 0.5f, emptyList(), false, "Not evaluated: image too large for this device's memory"))
        } catch (e: Exception) {
            LayerOut(LayerResult(name, true, 0.5f, emptyList(), false, "Not evaluated: ${e.message ?: e.javaClass.simpleName}"))
        }

    private enum class Format { JPEG, PNG, WEBP, GIF, UNKNOWN }

    private fun sniff(b: ByteArray): Format = when {
        b.size > 3 && b[0] == 0xFF.toByte() && b[1] == 0xD8.toByte() && b[2] == 0xFF.toByte() -> Format.JPEG
        b.size > 8 && b[0] == 0x89.toByte() && b[1] == 'P'.code.toByte() && b[2] == 'N'.code.toByte() && b[3] == 'G'.code.toByte() -> Format.PNG
        b.size > 12 && String(b, 0, 4, Charsets.ISO_8859_1) == "RIFF" && String(b, 8, 4, Charsets.ISO_8859_1) == "WEBP" -> Format.WEBP
        b.size > 6 && String(b, 0, 3, Charsets.ISO_8859_1) == "GIF" -> Format.GIF
        else -> Format.UNKNOWN
    }

    // ── Layer 1: Error Level Analysis ──────────────────────────────────────

    private const val ELA_MAX_PIXELS = 6_000_000
    private const val ELA_CROP = 1792   // multiple of 16 so the JPEG block grid stays aligned

    /** Estimates the JPEG quality (1..100) from the luminance quantisation table, or -1. */
    internal fun estimateJpegQuality(b: ByteArray): Int {
        var i = 2
        while (i + 4 < b.size) {
            if (b[i] != 0xFF.toByte()) { i++; continue }
            val marker = b[i + 1].toInt() and 0xFF
            if (marker == 0xD8 || marker == 0x01 || marker in 0xD0..0xD7) { i += 2; continue }
            if (marker == 0xDA) break   // start of scan: no more tables
            val len = ((b[i + 2].toInt() and 0xFF) shl 8) or (b[i + 3].toInt() and 0xFF)
            if (len < 2) break
            if (marker == 0xDB) {
                var p = i + 4; val end = min(i + 2 + len, b.size)
                while (p < end) {
                    val pq = (b[p].toInt() and 0xFF) shr 4; val tq = b[p].toInt() and 0x0F
                    val size = if (pq == 0) 64 else 128
                    if (p + 1 + size > end) break
                    if (tq == 0) {
                        val t = IntArray(64) { k -> if (pq == 0) b[p + 1 + k].toInt() and 0xFF else (((b[p + 1 + 2 * k].toInt() and 0xFF) shl 8) or (b[p + 2 + 2 * k].toInt() and 0xFF)) }
                        var best = -1; var bestErr = Long.MAX_VALUE
                        for (q in 1..100) {
                            val scale = if (q < 50) 5000 / q else 200 - 2 * q
                            var err = 0L
                            for (k in 0 until 64) {
                                val v = ((STD_LUMA[k] * scale + 50) / 100).coerceIn(1, 255)
                                err += abs(v - t[k])
                            }
                            if (err < bestErr) { bestErr = err; best = q }
                        }
                        return best
                    }
                    p += 1 + size
                }
            }
            i += 2 + len
        }
        return -1
    }

    private val STD_LUMA = intArrayOf(
        16, 11, 12, 14, 12, 10, 16, 14, 13, 14, 18, 17, 16, 19, 24, 40, 26, 24, 22, 22, 24, 49, 35, 37, 29, 40, 58, 51, 61, 60, 57, 51,
        56, 55, 64, 72, 92, 78, 64, 68, 87, 69, 55, 56, 80, 109, 81, 87, 95, 98, 103, 104, 103, 62, 77, 113, 121, 112, 100, 120, 92, 101, 103, 99,
    )

    private fun notRunLayer(name: String, note: String) = LayerOut(LayerResult(name, true, 0.5f, emptyList(), false, note))

    private fun elaLayer(bytes: ByteArray?, format: Format): LayerOut {
        if (bytes == null) return notRunLayer("ELA", "Not evaluated: the original file is needed (ELA works on the file's JPEG compression)")
        if (format != Format.JPEG) {
            val what = when (format) { Format.PNG -> "PNG"; Format.WEBP -> "WebP"; Format.GIF -> "GIF"; else -> "this" }
            return notRunLayer("ELA", "Not applicable: $what is a lossless/non-JPEG source, so error-level analysis has nothing to measure. Metadata checks still run.")
        }

        // Decode the original pixels at full resolution (ELA needs the real JPEG block grid)
        val bounds = BitmapFactory.Options().apply { inJustDecodeBounds = true }
        BitmapFactory.decodeByteArray(bytes, 0, bytes.size, bounds)
        val w0 = bounds.outWidth; val h0 = bounds.outHeight
        if (w0 <= 0 || h0 <= 0) return notRunLayer("ELA", "Not evaluated: image could not be decoded")

        var offX = 0; var offY = 0
        val orig: Bitmap
        var note = ""
        if (w0.toLong() * h0 <= ELA_MAX_PIXELS) {
            orig = BitmapFactory.decodeByteArray(bytes, 0, bytes.size, BitmapFactory.Options().apply { inPreferredConfig = Bitmap.Config.ARGB_8888 })
                ?: return notRunLayer("ELA", "Not evaluated: image could not be decoded")
        } else {
            // Large photo: analyse a centred, 16-px aligned crop at native resolution
            val cw = min(ELA_CROP, w0 / 16 * 16); val ch = min(ELA_CROP, h0 / 16 * 16)
            offX = ((w0 - cw) / 2) / 16 * 16; offY = ((h0 - ch) / 2) / 16 * 16
            @Suppress("DEPRECATION")
            val dec = BitmapRegionDecoder.newInstance(bytes, 0, bytes.size, false)
            try {
                orig = dec.decodeRegion(Rect(offX, offY, offX + cw, offY + ch), BitmapFactory.Options().apply { inPreferredConfig = Bitmap.Config.ARGB_8888 })
                    ?: return notRunLayer("ELA", "Not evaluated: image region could not be decoded")
            } finally { dec.recycle() }
            note = "Large image: analysed a ${orig.width}x${orig.height} centre crop."
        }

        val w = orig.width; val h = orig.height
        val q = estimateJpegQuality(bytes).let { if (it < 0) 90 else it.coerceIn(50, 95) }
        val a = IntArray(w * h); orig.getPixels(a, 0, w, 0, 0, w, h)
        val out = ByteArrayOutputStream(bytes.size)
        orig.compress(Bitmap.CompressFormat.JPEG, q, out)
        orig.recycle()
        val reBmp = BitmapFactory.decodeByteArray(out.toByteArray(), 0, out.size(), BitmapFactory.Options().apply { inPreferredConfig = Bitmap.Config.ARGB_8888 })
            ?: return notRunLayer("ELA", "Not evaluated: re-compression failed")
        if (reBmp.width != w || reBmp.height != h) { reBmp.recycle(); return notRunLayer("ELA", "Not evaluated: size mismatch after re-compression") }
        val b = IntArray(w * h); reBmp.getPixels(b, 0, w, 0, 0, w, h); reBmp.recycle()

        val res = ElaCore.analyze(a, b, w, h) ?: return notRunLayer("ELA", "Not evaluated: image too small for block analysis")

        val findings = ArrayList<ReceiptFinding>()
        val regions = ArrayList<Region>()
        val big = res.clusters.filter { it.blocks >= 4 }
        for (c in big.take(5)) {
            regions += Region(offX + c.x, offY + c.y, c.w, c.h, (c.meanError / max(res.p90, 0.5f) / 6f).coerceIn(0.2f, 1f),
                "Error level %.1f vs %.1f typical (%d blocks)".format(c.meanError, res.p90, c.blocks))
        }
        val flaggedBlocks = big.sumOf { it.blocks }
        val flaggedPct = flaggedBlocks.toFloat() / (res.blocksX * res.blocksY)
        val passed: Boolean; val conf: Float
        when {
            res.median > 8f -> {
                // Heavily degraded / very noisy: everything is high, so relative comparison is meaningless
                passed = true; conf = 0.45f
                findings += ReceiptFinding("ELA", "Image is heavily compressed or noisy (median error %.1f); ELA is weak evidence here".format(res.median), 0.2f)
            }
            big.isNotEmpty() && flaggedPct in 0.002f..0.35f -> {
                val strong = big.first().meanError >= 6f && big.first().meanError >= res.p90 * 4f
                passed = false; conf = if (strong) 0.25f else 0.4f
                findings += ReceiptFinding("ELA", "${big.size} area(s) with a compression error level clearly different from the rest of the image (%.1f%% of blocks). Typical of pasted or retouched content, but re-saved screenshots can do this too.".format(flaggedPct * 100f), if (strong) 0.7f else 0.5f)
            }
            else -> { passed = true; conf = 0.8f }
        }
        val heat = runCatching { heatmap(res) }.getOrNull()
        return LayerOut(
            LayerResult("ELA", passed, conf, findings.map { it.description }, true,
                "JPEG quality ~$q, ${res.blocksX * res.blocksY} blocks analysed, median error %.2f. $note".format(res.median).trim()),
            findings, regions, heat,
        )
    }

    private fun heatmap(res: ElaCore.Result): Bitmap {
        val scale = max(res.max, 4f)
        val px = IntArray(res.blocksX * res.blocksY) { i ->
            val t = (res.blockError[i] / scale).coerceIn(0f, 1f)
            if (t < 0.08f) Color.argb(255, 20, 24, 40)
            else Color.argb(255, (60 + 195 * t).toInt(), (200 * (1f - abs(t - 0.5f) * 2f)).toInt().coerceIn(0, 255), (120 * (1f - t)).toInt())
        }
        val small = Bitmap.createBitmap(px, res.blocksX, res.blocksY, Bitmap.Config.ARGB_8888)
        val s = (480 / res.blocksX).coerceIn(2, 8)
        val big = Bitmap.createScaledBitmap(small, res.blocksX * s, res.blocksY * s, false)
        if (big !== small) small.recycle()
        return big
    }

    // ── Layers 2 + 3: Template and text (require supplied text) ────────────

    private class TemplateOut(
        val layer: LayerResult,
        val findings: List<ReceiptFinding>,
        val template: PaymentTemplates.PaymentTemplate?,
        val fields: Map<String, String>,
    )

    private const val NO_TEXT = "Not evaluated: this build has no OCR engine. Paste the receipt's text to enable this check."

    private fun templateLayer(text: String?): TemplateOut {
        if (text == null) return TemplateOut(LayerResult("Template", true, 0.5f, emptyList(), false, NO_TEXT), emptyList(), null, emptyMap())
        val template = PaymentTemplates.matchTemplate(text)
            ?: return TemplateOut(LayerResult("Template", true, 0.5f, emptyList(), false, "Not evaluated: the text does not match any of the ${PaymentTemplates.ALL_TEMPLATES.size} known provider formats"), emptyList(), null, emptyMap())

        val validations = PaymentTemplates.validateFields(text, template)
        val valid = validations.count { it.isValid }
        val total = validations.size.coerceAtLeast(1)
        val ratio = valid.toFloat() / total
        val fields = validations.filter { it.isValid }.associate { it.field to it.message.substringAfter(": ", it.message) }
        val findings = ArrayList<ReceiptFinding>()
        val layer = when {
            ratio >= 0.7f -> LayerResult("Template", true, 0.8f, emptyList(), true, "Matches ${template.name} format ($valid/$total fields valid)")
            else -> {
                val note = "Partial ${template.name} format ($valid of $total fields). The message may be abbreviated."
                findings += ReceiptFinding("Template",note,0.2f)
                LayerResult("Template",true,0.5f,emptyList(),false,note)
            }
        }
        return TemplateOut(layer, findings, template, fields)
    }

    private val AMOUNT = Regex("""(?i)(?:[\$€£]|\bGH[CS₵¢]|\b(?:amount|amt)[: ]+)\s*(\d[\d,]*(?:\.\d{1,2})?)""")
    private val DATE_SLASH = Regex("""\b(\d{1,2})/(\d{1,2})/(\d{4})\b""")
    private val DATE_ISO = Regex("""\b(\d{4})-(\d{2})-(\d{2})\b""")
    private val ZERO_WIDTH = Regex("[\\u200B-\\u200F\\u202A-\\u202E\\u2060-\\u2064\\uFEFF]")

    internal enum class SlashDate { FINE, FUTURE, IMPOSSIBLE }
    /**
     * "08/06/2026" is June 8 in most of the world and August 6 in the US, and a receipt does not say which. So it is in the future only
     * when both readings are, and impossible only when neither is a day of the calendar. [last]: the latest day that is fine.
     */
    internal fun slashDate(a: Int, b: Int, year: Int, last: java.time.LocalDate): SlashDate {
        val read = listOf(a to b, b to a).mapNotNull { (m, d) -> runCatching { java.time.LocalDate.of(year, m, d) }.getOrNull() }
        return when { read.isEmpty() -> SlashDate.IMPOSSIBLE; read.all { it.isAfter(last) } -> SlashDate.FUTURE; else -> SlashDate.FINE }
    }

    internal fun paymentWarnings(text: String, walletOnly: Boolean = false): List<String> {
        val sample = text.take(12_000)
        val plain = Canon.plain(sample)
        if (walletOnly) {
            val direct = ScamWorld.walletProofs(plain)
            if (direct.isNotEmpty() || !ReceiptSignals.needsMoreChecks(plain)) return direct.map { it.text }
        }
        return ScamWorld.reason(plain, emptyList())
            .filter { it.id in setOf("walletfee","walletgoods","walletprompt","reversal","ussdpin","code") }
            .filterNot { walletOnly && it.id == "code" }
            .filterNot { it.id == "reversal" && ReceiptSignals.caution(sample) }
            .distinctBy { it.id }.map { it.text }
    }

    internal const val VERIFY_PAYMENT = "A sender name, transaction ID or screenshot cannot confirm payment. Check your balance and transaction history in your own wallet or bank app before releasing goods. Do not send money back directly. Use the provider’s official reversal process."

    private fun textLayer(text: String?, template: PaymentTemplates.PaymentTemplate?): LayerOut {
        if (text == null) return notRunLayer("Text", NO_TEXT)
        val findings = ArrayList<ReceiptFinding>()

        // A scam request can accompany a genuine receipt. It does not establish image forgery.
        paymentWarnings(text).forEach { findings += ReceiptFinding("Payment request", it, 0.75f) }
        if (ReceiptSignals.unsettled(text)) findings += ReceiptFinding("Payment status",
            "This message describes a pending, failed or reversed payment. Do not treat it as money received.", 0.3f)
        if (ReceiptSignals.simulated(text)) findings += ReceiptFinding("Payment status",
            "The text identifies a sample, simulated or fabricated payment. It is not proof of a deposit.", 0.75f)

        // Dates in the future (real clock, full date)
        val tomorrow = Calendar.getInstance().apply { add(Calendar.DAY_OF_YEAR, 1) }
        fun check(y: Int, m: Int, d: Int, raw: String) {
            if (m !in 1..12 || d !in 1..31) { findings += ReceiptFinding("Text", "Impossible date: $raw", 0.7f); return }
            val c = Calendar.getInstance().apply { clear(); isLenient = false; set(y, m - 1, d) }
            if (runCatching { c.timeInMillis }.isFailure) {
                findings += ReceiptFinding("Text", "Impossible date: $raw", 0.7f)
                return
            }
            if (c.after(tomorrow)) findings += ReceiptFinding("Text", "Date in the future: $raw", 0.9f)
        }
        DATE_ISO.findAll(text).take(5).forEach { check(it.groupValues[1].toInt(), it.groupValues[2].toInt(), it.groupValues[3].toInt(), it.value) }
        DATE_SLASH.findAll(text).take(5).forEach {
            when (slashDate(it.groupValues[1].toInt(), it.groupValues[2].toInt(), it.groupValues[3].toInt(), java.time.LocalDate.now().plusDays(1))) {
                SlashDate.IMPOSSIBLE -> findings += ReceiptFinding("Text", "Impossible date: ${it.value}", 0.7f)
                SlashDate.FUTURE -> findings += ReceiptFinding("Text", "Date in the future: ${it.value}", 0.9f)
                SlashDate.FINE -> Unit
            }
        }

        // Round amounts are common in scams but also in real payments: informational only
        val roundAmounts = AMOUNT.findAll(text).take(10).map { it.groupValues[1].replace(",", "") }
            .filter { v -> !v.contains('.') && (v.toDoubleOrNull() ?: 0.0) >= 100.0 }.toList()
        if (roundAmounts.isNotEmpty()) findings += ReceiptFinding("Text", "Round amount without cents (${roundAmounts.first()}): common in fake receipts, but also in real ones", 0.2f)

        // Missing fields in previews and forwarded messages cannot establish tampering.
        val digitSystems = listOf(Regex("[0-9]"), Regex("[٠-٩]"), Regex("[０-９]")).count { it.containsMatchIn(text) }
        if (digitSystems > 1) findings += ReceiptFinding("Text", "Mixed digit character sets (possible copy-paste manipulation)", 0.7f)
        val hidden = ZERO_WIDTH.findAll(text).count()
        if (hidden > 0) findings += ReceiptFinding("Text", "Hidden Unicode control characters in the text ($hidden)", 0.6f)

        val critical = findings.any { it.severity >= 0.7f }
        val conf = when { findings.none { it.severity >= 0.5f } -> 0.8f; critical -> 0.25f; else -> 0.55f }
        return LayerOut(LayerResult("Text", !critical, conf, findings.map { it.description }, true), findings)
    }

    // ── Layer 4: Metadata ──────────────────────────────────────────────────

    private val EDITORS = listOf(
        "photoshop", "gimp", "canva", "pixlr", "snapseed", "picsart", "lightroom", "affinity", "illustrator",
        "figma", "inkscape", "krita", "paint.net", "mspaint", "fotor", "photopea", "adobe express", "faceapp", "remini",
    )

    private fun metadataLayer(bytes: ByteArray?, format: Format, bitmap: Bitmap?): LayerOut {
        if (bytes == null) return notRunLayer("Metadata", "Not evaluated: the original file is needed to read its metadata")
        val findings = ArrayList<ReceiptFinding>()
        val notes = ArrayList<String>()

        // 1) Editing software named anywhere in EXIF, XMP or PNG text chunks
        val haystacks = ArrayList<String>()
        var exif: ExifInterface? = null
        if (format == Format.JPEG || format == Format.PNG || format == Format.WEBP) {
            exif = runCatching { ExifInterface(ByteArrayInputStream(bytes)) }.getOrNull()
            exif?.getAttribute(ExifInterface.TAG_SOFTWARE)?.let { haystacks += it }
        }
        // XMP packet / PNG tEXt/iTXt chunks are plain text inside the file: scan the header region
        val headLen = min(bytes.size, 256 * 1024)
        val head = String(bytes, 0, headLen, Charsets.ISO_8859_1).lowercase()
        Regex("""(?:creatortool|software|producer)["'=>\s:]{1,6}([^<"'\n\r]{2,60})""").findAll(head).take(5).forEach { haystacks += it.groupValues[1] }
        if ("photoshop" in head && ("adobe" in head || "8bim" in head)) haystacks += "Adobe Photoshop"
        val editor = haystacks.firstNotNullOfOrNull { h -> if (EDITORS.any { it in h.lowercase() }) h.trim() else null }
        if (editor != null) findings += ReceiptFinding("Metadata", "File metadata names an image editor: \"${editor.take(50)}\"", 0.85f)
        else if (haystacks.isNotEmpty()) notes += "Created by: ${haystacks.first().trim().take(40)}"

        // 2) Timestamps: modified after capture
        if (exif != null) {
            val orig = exif.getAttribute(ExifInterface.TAG_DATETIME_ORIGINAL)
            val mod = exif.getAttribute(ExifInterface.TAG_DATETIME)
            if (orig != null && mod != null && orig != mod) findings += ReceiptFinding("Metadata", "Modified after capture (captured $orig, last changed $mod)", 0.6f)
            if (orig != null) notes += "Captured $orig"

            // 3) Stale embedded thumbnail: editors often rewrite the picture but leave the original thumbnail
            runCatching {
                if (exif.hasThumbnail()) {
                    val thumb = exif.thumbnailBitmap
                    val main = bitmap ?: BitmapFactory.decodeByteArray(bytes, 0, bytes.size, BitmapFactory.Options().apply { inSampleSize = 4 })
                    if (thumb != null && main != null) {
                        val ta = thumb.width.toFloat() / thumb.height; val ma = main.width.toFloat() / main.height
                        if (abs(ta - ma) / ma < 0.05f) {
                            val d = meanLumaDiff(thumb, main)
                            if (d > 28f) findings += ReceiptFinding("Metadata", "Embedded thumbnail does not match the image (difference ${d.toInt()}/255): the picture was changed after the camera/OS saved it", 0.8f)
                            else notes += "Embedded thumbnail matches image"
                        }
                        thumb.recycle()
                    }
                }
            }
            if (exif.getAttribute(ExifInterface.TAG_GPS_LATITUDE) != null) findings += ReceiptFinding("Metadata", "Contains GPS coordinates (unusual for a payment screenshot)", 0.3f)
        }

        if (format == Format.UNKNOWN) findings += ReceiptFinding("Metadata", "Unrecognised image container", 0.3f)

        val hasMetaAtAll = haystacks.isNotEmpty() || exif?.getAttribute(ExifInterface.TAG_DATETIME_ORIGINAL) != null
        val critical = findings.any { it.severity >= 0.7f }
        val conf = when { critical -> 0.2f; findings.isNotEmpty() -> 0.5f; hasMetaAtAll -> 0.75f; else -> 0.6f }
        if (!hasMetaAtAll && findings.isEmpty()) notes += "No creator/timestamp metadata present (normal for screenshots)"
        return LayerOut(LayerResult("Metadata", !critical, conf, findings.map { it.description }, true, notes.joinToString("; ")), findings)
    }

    private fun meanLumaDiff(a: Bitmap, b: Bitmap): Float {
        val n = 32
        val sa = Bitmap.createScaledBitmap(a, n, n, true); val sb = Bitmap.createScaledBitmap(b, n, n, true)
        val pa = IntArray(n * n); val pb = IntArray(n * n)
        sa.getPixels(pa, 0, n, 0, 0, n, n); sb.getPixels(pb, 0, n, 0, 0, n, n)
        if (sa !== a) sa.recycle()
        if (sb !== b) sb.recycle()
        fun l(p: Int) = 0.299f * Color.red(p) + 0.587f * Color.green(p) + 0.114f * Color.blue(p)
        var sum = 0f
        for (i in pa.indices) sum += abs(l(pa[i]) - l(pb[i]))
        return sum / pa.size
    }

    // ── Recommendation ─────────────────────────────────────────────────────

    private fun buildRecommendation(
        authenticity: Authenticity,
        findings: List<ReceiptFinding>,
        template: PaymentTemplates.PaymentTemplate?,
        notRun: List<LayerResult>,
    ): String {
        val provider = template?.name ?: "payment"
        val missing = if (notRun.isEmpty()) "" else " Checks that could not run: ${notRun.joinToString(", ") { it.name }}."
        val top = findings.sortedByDescending { it.severity }.take(2).joinToString("; ") { it.description }
        val requests = findings.filter { it.layer == "Payment request" || it.layer == "Payment status" }
        if (requests.isNotEmpty()) return requests.joinToString(" ") { it.description } + " " + VERIFY_PAYMENT
        return when (authenticity) {
            Authenticity.FORGED ->
                "This $provider receipt shows strong signs of tampering. $top. Do NOT release goods or services. Confirm the payment inside your own $provider account or bank statement."
            Authenticity.LIKELY_FORGED ->
                "This $provider receipt shows several signs of tampering ($top). Verify the transaction in your own $provider app or statement before proceeding; a screenshot is never proof of payment."
            Authenticity.SUSPICIOUS ->
                "This $provider receipt has suspicious elements ($top). $VERIFY_PAYMENT"
            Authenticity.AUTHENTIC ->
                "No signs of tampering were found by the checks that ran.$missing That does not prove the payment happened: a convincing fake can be made from scratch. Always confirm the money in your own account."
            Authenticity.INCONCLUSIVE ->
                "Payment is unverified.$missing $VERIFY_PAYMENT"
        }
    }
}
