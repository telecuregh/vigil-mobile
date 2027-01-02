package app.vigil.security.receipt

import android.content.ClipboardManager
import android.content.Context
import android.graphics.Bitmap
import android.graphics.BitmapFactory
import android.net.Uri
import android.os.Handler
import android.os.Looper
import app.vigil.security.VigilApp
import app.vigil.security.core.EventKind
import app.vigil.security.core.EventLog
import app.vigil.security.core.Notifier
import app.vigil.security.core.Prefs
import app.vigil.security.core.Severity
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.serialization.Serializable
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.File
import java.util.concurrent.Executors

/**
 * Integration layer: hooks receipt verification into notification listener,
 * share intents, and clipboard monitoring.
 */
object ReceiptScanner {

    // An exception escaping a pool thread would kill the process: contain everything here.
    private val exec = Executors.newSingleThreadExecutor { r ->
        Thread {
            try { r.run() } catch (t: Throwable) { runCatching { app.vigil.security.core.CrashReporter.recordCaught("ReceiptScanner.worker", t) } }
        }.apply { name = "vigil-receipt"; isDaemon = true }
    }
    private val json = Json { ignoreUnknownKeys = true; encodeDefaults = true }
    private lateinit var ctx: Context
    private lateinit var historyFile: File

    private val _history = MutableStateFlow<List<ScanRecord>>(emptyList())
    val history: StateFlow<List<ScanRecord>> get() = _history

    private val _stats = MutableStateFlow(ScanStats())
    val stats: StateFlow<ScanStats> get() = _stats

    // Rate limiting: don't scan the same image twice
    private val recentHashes = object : LinkedHashMap<Int, Long>(64, 0.75f, true) {
        override fun removeEldestEntry(eldest: MutableMap.MutableEntry<Int, Long>?) = size > 100
    }

    fun init(context: Context) {
        ctx = context.applicationContext
        historyFile = File(ctx.filesDir, "receipt_scan_history.json")
        loadHistory()
        loadStats()
    }

    // ── Public scanning APIs ────────────────────────────────────────────────

    /** Manual paste. Only the transient result contains extracted fields. */
    fun scanTextResult(text: String): Result<ReceiptVerifier.ReceiptVerdict> = runCatching {
        require(text.isNotBlank() && text.length <= 12_000) { "Enter payment text up to 12,000 characters." }
        ReceiptVerifier.verifyText(text).also { record(it, "text") }
    }

    /**
     * Scan a receipt image from a share intent or manual selection.
     * Returns the verdict synchronously (call from a background thread).
     */
    fun scanUri(context: Context, uri: Uri): ReceiptVerifier.ReceiptVerdict? = scanUriResult(context, uri, null, "share").getOrNull()

    /**
     * Full scan of a picked/shared image: reads the ORIGINAL file bytes (ELA and metadata need them),
     * runs every layer that applies, persists the result to history and stats. [text] is the optional
     * receipt text (no OCR engine ships with this build). Failures come back as a readable message.
     */
    fun scanUriResult(context: Context, uri: Uri, text: String?, source: String): Result<ReceiptVerifier.ReceiptVerdict> = try {
        val bytes = context.contentResolver.openInputStream(uri)?.use { input ->
            val out = ByteArrayOutputStream(); val buf = ByteArray(32 * 1024); var total = 0
            while (true) {
                val n = input.read(buf); if (n < 0) break
                total += n
                if (total > ReceiptVerifier.MAX_BYTES) throw IllegalArgumentException("File is larger than ${ReceiptVerifier.MAX_BYTES / 1024 / 1024} MB")
                out.write(buf, 0, n)
            }
            out.toByteArray()
        } ?: throw IllegalArgumentException("Could not open the selected file")
        if (bytes.size < 64) throw IllegalArgumentException("The selected file is empty or too small to be an image")
        // Cheap decode check so a non-image gives a clear message instead of an empty report
        val bounds = BitmapFactory.Options().apply { inJustDecodeBounds = true }
        BitmapFactory.decodeByteArray(bytes, 0, bytes.size, bounds)
        if (bounds.outWidth <= 0 || bounds.outHeight <= 0) throw IllegalArgumentException("The selected file is not a readable image")
        val verdict = ReceiptVerifier.verifyBytes(bytes, text)
        record(verdict, source)
        Result.success(verdict)
    } catch (e: Throwable) {
        if (e is OutOfMemoryError) Result.failure(IllegalStateException("Image too large for this device's memory"))
        else Result.failure(e)
    }

    /** Scan a Bitmap directly (e.g., from notification image extraction). */
    fun scanBitmap(bitmap: Bitmap, source: String = "notification"): ReceiptVerifier.ReceiptVerdict? {
        return doScan(bitmap, null, 0, source)
    }

    /** Scan from a file path. */
    fun scanFile(path: String): ReceiptVerifier.ReceiptVerdict? {
        val file = File(path)
        if (!file.exists()) return null
        val bitmap = BitmapFactory.decodeFile(path) ?: return null
        val inputStream = file.inputStream()
        return doScan(bitmap, inputStream, file.length(), "file")
    }

    /**
     * Called by VigilNotificationListener when a messaging app notification
     * contains an image. Runs the pre-filter first, then full analysis if
     * the image looks like a receipt.
     */
    fun scanNotificationImage(context: Context, bitmap: Bitmap, appName: String, sender: String) {
        if (!Prefs.receiptAutoScan) return

        exec.execute {
            try {
            // Rate limit: skip if we've seen this exact image recently
            val hash = bitmapHash(bitmap)
            synchronized(recentHashes) {
                val last = recentHashes[hash]
                if (last != null && System.currentTimeMillis() - last < 60_000) return@execute
                recentHashes[hash] = System.currentTimeMillis()
            }

            // Pre-filter: is this image likely a receipt?
            if (!ReceiptVerifier.looksLikeReceipt(bitmap)) return@execute

            val verdict = doScan(bitmap, null, 0, "auto:$appName")

            if (verdict != null && verdict.authenticity != ReceiptVerifier.Authenticity.AUTHENTIC) {
                val severityLevel = when (verdict.authenticity) {
                    ReceiptVerifier.Authenticity.FORGED -> Severity.CRITICAL
                    ReceiptVerifier.Authenticity.LIKELY_FORGED -> Severity.HIGH
                    ReceiptVerifier.Authenticity.SUSPICIOUS -> Severity.MEDIUM
                    else -> Severity.LOW
                }
                if (verdict.authenticity == ReceiptVerifier.Authenticity.INCONCLUSIVE) return@execute
                // Automatic checks only interrupt you for clear tampering. "Suspicious" stays in the log and the Receipt screen.
                if (verdict.authenticity == ReceiptVerifier.Authenticity.SUSPICIOUS ||
                    (verdict.authenticity == ReceiptVerifier.Authenticity.LIKELY_FORGED && verdict.confidence < 0.75f)) {
                    EventLog.add(EventKind.MESSAGE, Severity.LOW, "Receipt checked (not alerted): ${verdict.authenticity.name.lowercase().replace('_', ' ')}",
                        "Source: $appName\nSender: $sender\nFindings: ${verdict.findings.joinToString("; ") { it.description }}", sender, verdict.confidence, listOf("receipt"))
                    return@execute
                }

                val title = when (verdict.authenticity) {
                    ReceiptVerifier.Authenticity.FORGED -> "Strong signs of receipt tampering"
                    ReceiptVerifier.Authenticity.LIKELY_FORGED -> "Receipt may be forged"
                    ReceiptVerifier.Authenticity.SUSPICIOUS -> "Suspicious receipt"
                    else -> "Receipt scanned"
                }

                val providerHint = if (verdict.provider != null) " (${verdict.provider})" else ""
                val adviceText = when (verdict.authenticity) {
                    ReceiptVerifier.Authenticity.FORGED, ReceiptVerifier.Authenticity.LIKELY_FORGED ->
                        "A payment receipt$providerHint from $sender via $appName appears tampered. " +
                        "Do NOT send any goods. ${verdict.recommendation}"
                    ReceiptVerifier.Authenticity.SUSPICIOUS ->
                        "A payment receipt$providerHint from $sender via $appName has suspicious elements. " +
                        verdict.recommendation
                    else -> verdict.recommendation
                }

                EventLog.add(EventKind.MESSAGE, severityLevel, title,
                    "Source: $appName\nSender: $sender\nProvider: ${verdict.provider ?: "unknown"}\n" +
                    "Confidence: ${String.format("%.0f%%", verdict.confidence * 100)}\n" +
                    "Findings: ${verdict.findings.joinToString("; ") { it.description }}",
                    sender, verdict.confidence, listOf("receipt", verdict.authenticity.name.lowercase()))

                Notifier.alert(ctx, title, adviceText, VigilApp.CH_ALERTS, severityLevel, route = "receipt")
            }
            } catch (t: Throwable) {
                app.vigil.security.core.CrashReporter.recordCaught("ReceiptScanner.scanNotificationImage", t)
            }
        }
    }

    // ── Automatic scan of incoming SMS / chat / email text ──────────────────

    private val recentTexts = object : LinkedHashMap<Int, Long>(64, 0.75f, true) {
        override fun removeEldestEntry(eldest: MutableMap.MutableEntry<Int, Long>?) = size > 100
    }
    private val EMAIL_ADDR = Regex("""[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}""")
    private val PAY_WORDS = Regex("""(?i)\b(receipt|payment|paid|transfer(?:red)?|deposit(?:ed)?|remittance|invoice|refund|received|credited|sent|overpaid|mistake|momo|wallet|mobile money|m[- ]?pesa|reversal|zelle|venmo|cash ?app|paypal|wire|ach|confirmation)\b""")
    private val PHONE_RX = Regex("""(?:\+?1[\s.-]?)?\(?\d{3}\)?[\s.-]\d{3}[\s.-]\d{4}""")
    private val CALL_RX = Regex("""(?i)\b(call|contact|dial|text)\b.{0,40}(support|us|number|immediately|now|to (?:cancel|dispute|refund))""")
    private val URGENT_RX = Regex("""(?i)(did(?:n't| not) (?:authorize|make|order)|unauthori[sz]ed|charged|will be charged|auto-?renew|cancel (?:within|now|today)|suspicious (?:charge|activity)|dispute)""")
    private val BRAND_RX = Regex("""(?i)\b(geek ?squad|norton|mcafee|paypal|amazon|apple|best ?buy|coinbase|cash ?app|zelle|venmo|microsoft|pc ?matic|lifelock)\b""")
    private val ATTACH_RX = Regex("""(?i)(attached|see attachment|invoice\.pdf|receipt\.pdf|\.pdf|\.docx?)""")
    private val LINK_RX = Regex("""(?i)https?://\S+|\bwww\.\S+""")
    private val SENT_RX = Regex("""(?i)(i (?:have )?(?:sent|paid|transferred)|payment (?:sent|made|done)|see (?:the )?(?:screenshot|receipt|proof)|proof of payment)""")

    /** Use exactly the same untruncated body, channel and conversation as MessageScreener.report. */
    internal fun firstNotice(kind: String, appName: String, sender: String, text: String, scope: String): Boolean =
        app.vigil.security.core.AlertDedup.firstMessage(if (kind == "Message") "$appName message" else kind,
            sender, text, if (kind == "SMS") "" else scope)

    /**
     * Scans the text of an incoming SMS, chat message or email notification for fake-receipt and
     * fake-invoice scams (the "I paid you" proof, the "your $499 renewal went through, call us" email).
     * On-device only. Email attachments cannot be read from a notification, so the alert says so.
     */
    fun scanMessageText(context: Context, text: String, sender: String, appName: String, kind: String, scope: String = "") {
        if (!Prefs.receiptAutoScan || text.length < 20) return
        val ctx = context.applicationContext
        exec.execute {
            try {
                val h = listOf(scope, kind, appName, sender, text).hashCode()
                synchronized(recentTexts) {
                    val last = recentTexts[h]
                    if (last != null && System.currentTimeMillis() - last < 600_000) return@execute
                    recentTexts[h] = System.currentTimeMillis()
                }
                val sample = text.take(12_000)
                // A saved name or a copied transaction ID does not validate a refund request.
                val requests = ReceiptVerifier.paymentWarnings(sample, walletOnly = true)
                if (requests.isNotEmpty()) {
                    if (!firstNotice(kind, appName, sender, text, scope)) return@execute
                    val title = "Check this payment request"
                    val advice = requests.joinToString(" ") + " " + ReceiptVerifier.VERIFY_PAYMENT
                    EventLog.add(EventKind.MESSAGE, Severity.HIGH, title, advice, sender, 0.8f, listOf("receipt", "payment_request"))
                    Notifier.alert(ctx, title, advice, VigilApp.CH_ALERTS, Severity.HIGH, route = "receipt")
                    return@execute
                }
                if (!PAY_WORDS.containsMatchIn(sample)) return@execute
                val brandName = BRAND_RX.find(sample)?.value
                if (brandName == null && ReceiptSignals.amountIn(sample) == null) return@execute
                if (kind == "SMS" && runCatching { app.vigil.security.screening.NumberIntel.assess(ctx, sender).inContacts }.getOrDefault(false)) return@execute
                val senderDom = EMAIL_ADDR.find(sender)?.value?.substringAfter('@')?.lowercase()
                    ?.let { app.vigil.security.ml.UrlFeaturizer.registeredDomain(it) }
                val senderTrusted = senderDom != null && senderDom in app.vigil.security.ml.UrlFeaturizer.KNOWN_GOOD

                // 2. What does it actually ask you to do, and where do its links really go?
                val v = app.vigil.security.ml.ScamAnalyzer.analyze(ctx, text, senderDomain = senderDom)
                // Only receipt/billing proof here; links, code requests and gift cards are reported by the message/email checks.
                val why = ArrayList(v.evidence.filter { it.startsWith("Claims a charge") || it.startsWith("Says bank") })
                if (senderTrusted && v.urls.none { it.severity >= Severity.HIGH }) return@execute
                // Claims to be a brand, but every link goes somewhere that is not that brand or any well-known company.
                if (brandName != null && v.urls.isNotEmpty() && v.urls.all { it.reputationTier == "UNKNOWN" && it.severity >= Severity.MEDIUM })
                    why += "Says it is from ${brandName.trim()} but its links go to ${v.urls.first().displayHost}"
                if (SENT_RX.containsMatchIn(sample) && ReceiptSignals.simulated(sample))
                    why += "The text identifies a simulated or fabricated payment"
                if (why.isEmpty()) return@execute
                if (!firstNotice(kind, appName, sender, text, scope)) return@execute
                val sev = if (why.size >= 2) Severity.CRITICAL else Severity.HIGH
                val title = if (kind == "Email") "Possible fake invoice or receipt email" else "Possible fake receipt or payment scam"
                val advice = (if (kind == "Email")
                    "This email from $sender looks like a billing scam. Do not call the number or open links. ShieldLark cannot read email attachments automatically: share the attachment to ShieldLark to check it. "
                else
                    "This message from $sender looks like a fake receipt or payment scam. Do NOT send goods or money and do not call numbers in it. Check your bank or payment app directly. ") +
                    "Why: " + why.joinToString(", ") + "."
                EventLog.add(EventKind.MESSAGE, sev, title,
                    "Source: $appName ($kind)\nSender: $sender\nSignals: ${why.joinToString("; ")}", sender, 0.8f, listOf("receipt", "text"))
                Notifier.alert(ctx, title, advice, VigilApp.CH_ALERTS, sev, route = "receipt")
            } catch (t: Throwable) {
                app.vigil.security.core.CrashReporter.recordCaught("ReceiptScanner.scanMessageText", t)
            }
        }
    }

    // ── Clipboard monitoring ────────────────────────────────────────────────

    private var clipboardListener: ClipboardManager.OnPrimaryClipChangedListener? = null


    fun stopClipboardMonitoring(context: Context) {
        clipboardListener?.let {
            (context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager)
                .removePrimaryClipChangedListener(it)
            clipboardListener = null
        }
    }

    // ── Internal ────────────────────────────────────────────────────────────

    private fun doScan(bitmap: Bitmap, inputStream: java.io.InputStream?, fileSize: Long, source: String): ReceiptVerifier.ReceiptVerdict? {
        return try {
            val verdict = try { ReceiptVerifier.verify(bitmap, inputStream, fileSize) } finally { runCatching { inputStream?.close() } }
            record(verdict, source)
            verdict
        } catch (e: Throwable) {
            if (e is OutOfMemoryError) null else { runCatching { app.vigil.security.core.CrashReporter.recordCaught("ReceiptScanner.doScan", e) }; null }
        }
    }

    /** Persist one verdict to the on-disk history and the running stats. */
    private fun record(verdict: ReceiptVerifier.ReceiptVerdict, source: String) {
        if (!::historyFile.isInitialized) return
        val rec = ScanRecord(
            timestamp = System.currentTimeMillis(),
            provider = verdict.provider,
            authenticity = verdict.authenticity.name,
            confidence = verdict.confidence,
            findingCount = verdict.findings.size,
            source = source,
            topFinding = verdict.findings.maxByOrNull { it.severity }?.layer.orEmpty(),
            recommendation = ReceiptVerifier.VERIFY_PAYMENT,
            layers = verdict.verificationResult?.layers?.map { l ->
                LayerSummary(l.name, l.evaluated, l.passed, l.confidence, "")
            } ?: emptyList(),
            fields = emptyMap(),
        )
        addToHistory(rec)
        updateStats(verdict)
        if (source != "auto" && !source.startsWith("auto:") && verdict.authenticity != ReceiptVerifier.Authenticity.AUTHENTIC) {
            runCatching {
                EventLog.add(EventKind.MESSAGE,
                    when (verdict.authenticity) { ReceiptVerifier.Authenticity.FORGED -> Severity.CRITICAL; ReceiptVerifier.Authenticity.LIKELY_FORGED -> Severity.HIGH; ReceiptVerifier.Authenticity.SUSPICIOUS -> Severity.MEDIUM; else -> Severity.INFO },
                    "Receipt checked: ${verdict.authenticity.name.lowercase().replace('_', ' ')}", ReceiptVerifier.VERIFY_PAYMENT,
                    "", verdict.confidence, listOf("receipt"))
            }
        }
    }

    private fun loadBitmap(context: Context, uri: Uri): Bitmap? {
        return try {
            context.contentResolver.openInputStream(uri)?.use { stream ->
                // Downsample large images to avoid OOM
                val opts = BitmapFactory.Options().apply { inJustDecodeBounds = true }
                val bytes = stream.readBytes()
                BitmapFactory.decodeByteArray(bytes, 0, bytes.size, opts)
                val maxDim = 2000
                var sampleSize = 1
                while (opts.outWidth / sampleSize > maxDim || opts.outHeight / sampleSize > maxDim) sampleSize *= 2
                val decodeOpts = BitmapFactory.Options().apply { inSampleSize = sampleSize }
                BitmapFactory.decodeByteArray(bytes, 0, bytes.size, decodeOpts)
            }
        } catch (_: Exception) { null }
    }

    private fun bitmapHash(bitmap: Bitmap): Int {
        // Fast perceptual hash: downsample to 8x8, compute hash from luminance
        val small = Bitmap.createScaledBitmap(bitmap, 8, 8, true)
        val pixels = IntArray(64)
        small.getPixels(pixels, 0, 8, 0, 0, 8, 8)
        small.recycle()
        var hash = 0
        val avg = pixels.map { (android.graphics.Color.red(it) + android.graphics.Color.green(it) + android.graphics.Color.blue(it)) / 3 }.average()
        for (i in 0 until 64) {
            val lum = (android.graphics.Color.red(pixels[i]) + android.graphics.Color.green(pixels[i]) + android.graphics.Color.blue(pixels[i])) / 3
            if (lum > avg) hash = hash or (1 shl (i % 32))
        }
        return hash
    }

    // ── History & stats persistence ─────────────────────────────────────────

    @Serializable
    data class ScanRecord(
        val timestamp: Long,
        val provider: String?,
        val authenticity: String,
        val confidence: Float,
        val findingCount: Int,
        val source: String,
        val topFinding: String,
        val recommendation: String,
        val layers: List<LayerSummary> = emptyList(),
        val fields: Map<String, String> = emptyMap(),
    )

    @Serializable
    data class LayerSummary(
        val name: String,
        val evaluated: Boolean,
        val passed: Boolean,
        val confidence: Float,
        val note: String,
    )

    @Serializable
    data class ScanStats(
        var totalScanned: Int = 0,
        var forgedCaught: Int = 0,
        var suspiciousCaught: Int = 0,
        var authenticConfirmed: Int = 0,
        var inconclusive: Int = 0,
    )

    private fun loadHistory() {
        try {
            if (historyFile.exists()) {
                _history.value = json.decodeFromString<List<ScanRecord>>(historyFile.readText())
            }
        } catch (_: Exception) { _history.value = emptyList() }
    }

    @Synchronized
    private fun addToHistory(record: ScanRecord) {
        val list = (_history.value + record).takeLast(200)  // keep last 200
        _history.value = list
        try {
            historyFile.writeText(json.encodeToString(list))
        } catch (e: Exception) {
            android.util.Log.e("ReceiptScanner", "Failed to write scan history", e)
        }
    }

    private fun loadStats() {
        val statsFile = File(ctx.filesDir, "receipt_scan_stats.json")
        try {
            if (statsFile.exists()) _stats.value = json.decodeFromString<ScanStats>(statsFile.readText())
        } catch (_: Exception) {}
    }

    @Synchronized
    private fun updateStats(verdict: ReceiptVerifier.ReceiptVerdict) {
        val s = _stats.value.copy()
        s.totalScanned++
        when (verdict.authenticity) {
            ReceiptVerifier.Authenticity.FORGED, ReceiptVerifier.Authenticity.LIKELY_FORGED -> s.forgedCaught++
            ReceiptVerifier.Authenticity.SUSPICIOUS -> s.suspiciousCaught++
            ReceiptVerifier.Authenticity.AUTHENTIC -> s.authenticConfirmed++
            ReceiptVerifier.Authenticity.INCONCLUSIVE -> s.inconclusive++
        }
        _stats.value = s
        try {
            File(ctx.filesDir, "receipt_scan_stats.json").writeText(json.encodeToString(s))
        } catch (e: Exception) {
            android.util.Log.e("ReceiptScanner", "Failed to write scan stats", e)
        }
    }

    @Synchronized
    fun clearHistory() {
        _history.value = emptyList()
        _stats.value = ScanStats()
        if (::historyFile.isInitialized) historyFile.delete()
        if (::ctx.isInitialized) File(ctx.filesDir, "receipt_scan_stats.json").delete()
    }
}
