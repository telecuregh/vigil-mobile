package app.vigil.security.email

import app.vigil.security.core.Severity
import app.vigil.security.core.WarningBasis
import app.vigil.security.files.FileScanner
import app.vigil.security.files.DocumentLinks
import app.vigil.security.files.FileHash
import app.vigil.security.threatintel.IntelBand
import app.vigil.security.threatintel.ThreatIntelEngine
import java.io.ByteArrayOutputStream
import app.vigil.security.ml.UrlAnalyzer
import app.vigil.security.proof.Proofs
import java.util.Base64
import java.util.zip.ZipInputStream
import javax.mail.internet.MimeUtility
import javax.mail.internet.ParameterList

/** Per-import limits are independent of the number of MIME nesting levels. No
 * provider fetch, file write, URL opening or online reputation check is made. */
internal class MailAttachments(var partial: Boolean = false) {
    private var parts = 0
    private var count = 0
    private var inspected = 0
    var remainingBytes = MAX_TOTAL_BYTES
        private set
    val remainingFiles get() = (MAX_FILES - count).coerceAtLeast(0)
    private var expandedLeft = 4_000_000
    private var entriesLeft = 256
    private val inlineSources = mutableSetOf<String>()
    private val inlineNames = mutableListOf<String>()

    fun canFetch(size: Long) = remainingFiles > 0 && size in 1L..minOf(MAX_FILE_BYTES, remainingBytes).toLong()

    fun nextName(type: String): String = placeholder(type, count + 1)
    private val risks = mutableListOf<Pair<Severity, String>>()
    val images = MailFileChecks.Images()

    fun permitPart(): Boolean {
        if (++parts <= 128) return true
        partial = true
        return false
    }

    fun read(type: String, encoding: String, body: String, name: String, declaredSize: Long? = null) {
        val limit = minOf(MAX_FILE_BYTES, remainingBytes)
        val bytes = if (limit <= 0 || remainingFiles == 0 || body.length > 1_500_000 || body.isBlank()) null
        else try {
            when (val format = encoding.trim().lowercase()) {
                "base64", "base64url" -> {
                    val data = if (format == "base64") body.filterNot(Char::isWhitespace) else body
                    val padding = when { data.endsWith("==") -> 2; data.endsWith("=") -> 1; else -> 0 }
                    if ((data.length - padding) * 3 / 4 > limit) null
                    else (if (format == "base64url") Base64.getUrlDecoder() else Base64.getDecoder()).decode(data)
                }
                "quoted-printable" -> if (body.length > limit) null else
                    MimeUtility.decode(body.byteInputStream(), "quoted-printable").use { it.readBytes() }
                "", "7bit", "8bit" -> body.takeIf { it.length <= limit && it.all { c -> c.code < 128 } }?.toByteArray()
                else -> null
            }
        } catch (_: Exception) { null }
        readBytes(type, bytes, name, declaredSize)
    }

    fun readBytes(type: String, data: ByteArray?, name: String, declaredSize: Long? = null) {
        val allowed = data != null && canFetch(data.size.toLong())
        count++
        if (!allowed) {
            if (isImage(type, name)) images.read(null)
            return
        }
        remainingBytes -= data.size
        val label = clean(name).takeLast(256).ifBlank { placeholder(type, count) }
        try {
            val complete = inspect(label, label, type, data, 0)
            if (complete && (declaredSize == null || declaredSize == data.size.toLong())) inspected++
        } catch (_: Exception) { partial = true }
    }

    /** Only images physically present in HTML. CID references already have their
     * own MIME parts. No external URL is resolved, and repeated data are ignored. */
    fun inlineHtml(html: String?) {
        if (html.isNullOrBlank() || !html.contains("data:image/", true)) return
        if (html.length > 1_650_000) { images.read(null); partial = true; return }
        try {
            for (element in org.jsoup.Jsoup.parse(html).select("img[src]")) {
                val src = element.attr("src").trim()
                if (!src.startsWith("data:image/", true) || src in inlineSources) continue
                if (remainingFiles == 0 || remainingBytes == 0) { images.read(null); partial = true; break }
                inlineSources += src
                val head = src.substringBefore(',').lowercase()
                val type = head.substringAfter("data:").substringBefore(';')
                val data = if (head.endsWith(";base64")) src.substringAfter(',', "") else ""
                val name = "Inline image ${inlineNames.size + 1}"
                inlineNames += name
                read(type, "base64", data, name)
            }
        } catch (_: Exception) { partial = true }
    }

    private fun isImage(type: String, name: String) =
        type.startsWith("image/", true) || name.substringAfterLast('.', "").lowercase() in imageTypes

    private fun warn(root: String, severity: Severity, detail: String) {
        val warning = severity to "Risky attachment ($root). $detail"
        if (warning !in risks) risks += warning
    }

    private fun inspect(root: String, name: String, type: String, data: ByteArray, depth: Int): Boolean {
        val ext = name.substringAfterLast('.', "").lowercase()
        if (ext in programs && name.substringBeforeLast('.', "").substringAfterLast('.', "").lowercase() in documentTypes)
            warn(root, Severity.CRITICAL, if (depth == 0) "A program has a document or picture extension before its real extension."
                else "An archive contains a disguised program.")
        if (data.size >= 4 && data[0] == 80.toByte() && data[1] == 75.toByte() &&
            ((data[2].toInt() == 3 && data[3].toInt() == 4) || (data[2].toInt() == 5 && data[3].toInt() == 6))) {
            if (ext in disguisedZip) warn(root, Severity.CRITICAL, "An archive is disguised as a document or picture.")
            if (isImage(type, name)) images.read(null)
            if (depth > 2) return false
            return archive(root, name, data, depth)
        }
        val file = FileScanner.scanBytes(null, name, data)
        // Verdict.type is a display label ("PDF document", ".bin text file"),
        // not the scanner's internal format code. Bind PDF extraction to bytes.
        if (data.size >= 5 && data[0] == '%'.code.toByte() && data[1] == 'P'.code.toByte() &&
            data[2] == 'D'.code.toByte() && data[3] == 'F'.code.toByte() && data[4] == '-'.code.toByte()) images.pdf(data)
        val textFile = file.type.endsWith("text file", true)
        val image = isImage(type, name) || file.type in raster
        if (image) images.read(data, file.sha256)
        val html = type.startsWith("text/html", true) || file.type == "HTML" || ext in webTypes ||
            textFile && data.toString(Charsets.UTF_8).contains("<form", true)
        if (html) {
            val text = data.toString(Charsets.UTF_8)
            if (passwordForm(text)) warn(root, Severity.HIGH, "A password form submits to a website.")
            inlineHtml(text)
        }
        // The dedicated form check binds the destination to its own fields.
        val hit = file.findings.firstOrNull { !it.supporting && it.severity >= Severity.MEDIUM &&
            !it.text.startsWith("Local web page with a password form") }
        if (hit != null && !(depth > 0 && hit.text.startsWith("Script file") && hit.severity == Severity.MEDIUM)) {
            val detail = if (depth == 0) clean(hit.text).take(240) else when {
                hit.text.startsWith("Double file name") -> "An archive contains a disguised program."
                hit.text.contains("document link", true) -> "An archived document contains a suspicious link."
                else -> "A file inside an archive raised a warning. Keep the archive closed."
            }
            warn(root, hit.severity, detail)
        }
        // A printable prefix does not make an arbitrary binary format plain text.
        if (textFile && !html && ext !in textTypes && !type.startsWith("text/", true)) return false
        // Some providers rename compressed files as generic binary parts.
        if (file.type == "7Z" || file.type == "RAR" || ext in archiveTypes || type.startsWith("message/", true)) return false
        return !file.partial && file.type != "UNKNOWN" &&
            file.findings.none { it.text.startsWith("Some document links could not be checked") }
    }

    /** Walk ZIP and Office packages once. All levels draw on the same entry
     * and byte budgets. Never call nextEntry until the current stream is fully
     * accounted for: that call can implicitly inflate unread entry data. */
    private fun archive(root: String, name: String, data: ByteArray, depth: Int): Boolean {
        val hash = FileHash.sha256(data.inputStream())
        if (hash != null && ThreatIntelEngine.checkFile(hash)?.band == IntelBand.PROOF)
            warn(root, Severity.CRITICAL, "An archive matches a local malware list.")
        if (data.size < 22 || entriesLeft <= 0 || expandedLeft <= 0) return false
        val declared = zipEntries(data)
        val document = mutableListOf<FileScanner.Finding>()
        val links = DocumentLinks(null, document)
        var complete = declared >= 0
        var entries = 0
        var manifest = false
        var dex = false
        var project = false
        var program = false
        var executable = false
        var files = 0
        val buffer = ByteArray(8192)
        try {
            ZipInputStream(data.inputStream()).use { zip ->
                while (true) {
                    val entry = zip.nextEntry ?: break
                    if (entriesLeft <= 0) { complete = false; break }
                    entries++
                    entriesLeft--
                    val path = entry.name.replace('\\', '/').lowercase()
                    val leaf = clean(path.substringAfterLast('/')).takeLast(256)
                    val ext = leaf.substringAfterLast('.', "")
                    if (!entry.isDirectory) {
                        files++
                        if (leaf in projectMarkers) project = true
                        if (ext in programs) {
                            program = true
                            if (ext in runnable) executable = true
                            if (leaf.substringBeforeLast('.', "").substringAfterLast('.', "") in documentTypes)
                                warn(root, Severity.CRITICAL, "An archive contains a disguised program.")
                        }
                        if (path == "androidmanifest.xml") manifest = true
                        if (ext == "dex") dex = true
                    }
                    val office = path.startsWith("word/") || path.startsWith("xl/") || path.startsWith("ppt/")
                    if (office) when {
                        path.endsWith("vbaproject.bin") || "/macrosheets/" in path ->
                            warn(root, Severity.HIGH, "An Office document contains macros.")
                        "/activex/" in path || "oleobject" in path || "/embeddings/" in path ->
                            warn(root, Severity.MEDIUM, "An Office document contains an embedded object.")
                    }
                    val out = ByteArrayOutputStream()
                    var oversized = false
                    while (expandedLeft > 0) {
                        val n = zip.read(buffer, 0, minOf(buffer.size, expandedLeft))
                        if (n < 0) break
                        if (n == 0) return false
                        expandedLeft -= n
                        if (!oversized && n <= MAX_FILE_BYTES - out.size()) out.write(buffer, 0, n)
                        else oversized = true
                    }
                    if (expandedLeft == 0) { complete = false; break }
                    if (oversized) { complete = false; continue }
                    if (entry.isDirectory) {
                        if (out.size() != 0) complete = false
                        continue
                    }
                    if (out.size() == 0) continue
                    val content = out.toByteArray()
                    if (office && ext in setOf("xml", "rels")) {
                        val xml = content.toString(Charsets.UTF_8)
                        if (ext == "rels") links.office(xml)
                        if (xml.contains("instrText", true) && dde.containsMatchIn(xml))
                            warn(root, Severity.HIGH, "An Office document contains a DDE command field.")
                    }
                    // A sibling with an unsupported format must not mask a later warning.
                    val done = try { inspect(root, leaf, "", content, depth + 1) }
                        catch (_: Exception) { false }
                    if (!done) complete = false
                }
            }
        } catch (_: Exception) { complete = false }
        if (manifest && dex || name.endsWith(".apk", true))
            warn(root, Severity.MEDIUM, "The archive contains an Android app. Verify its source before installing.")
        if (program && !project && files <= 15)
            warn(root, if (executable && complete && declared == entries) Severity.HIGH else Severity.MEDIUM,
                "An archive contains a program or script.")
        for (finding in document) {
            if (finding.supporting || finding.incomplete) complete = false
            else if (finding.severity >= Severity.MEDIUM) warn(root, finding.severity, finding.text)
        }
        return complete && entries == declared
    }

    // A local file header alone is insufficient. Truncated, multipart and ZIP64
    // records are left partial, even when the complete entries were readable.
    private fun zipEntries(bytes: ByteArray): Int {
        fun u16(pos: Int) = (bytes[pos].toInt() and 255) or ((bytes[pos + 1].toInt() and 255) shl 8)
        for (i in bytes.size - 22 downTo maxOf(0, bytes.size - 65_557)) {
            if (u16(i) != 0x4b50 || u16(i + 2) != 0x0605 || i + 22 + u16(i + 20) != bytes.size) continue
            if (u16(i + 4) != 0 || u16(i + 6) != 0 || u16(i + 8) != u16(i + 10)) return -1
            return u16(i + 10)
        }
        return -1
    }

    private fun passwordForm(text: String): Boolean {
        if (!text.contains("password", true)) return false
        return org.jsoup.Jsoup.parse(text).select("form[action]").any {
            val action = it.attr("action").trim()
            (action.startsWith("https://", true) || action.startsWith("http://", true) || action.startsWith("//")) &&
                it.select("input[type=password]").isNotEmpty()
        }
    }

    fun finish(report: EmailReport): EmailReport {
        val existing = report.links.associateBy { it.url }
        val links = images.links.map { existing[it] ?: UrlAnalyzer.analyze(null, it) }
        val threats = links.filter { it.severity >= Severity.MEDIUM }
        val file = risks.maxOfOrNull { it.first } ?: Severity.INFO
        val qr = threats.maxOfOrNull { it.severity } ?: Severity.INFO
        val highest = maxOf(file, qr)
        val warnings = risks + threats.map { link ->
            val host = link.displayHost.takeIf { h -> h.length in 1..253 &&
                h.all { c -> c.isLetterOrDigit() || c in ".-:" } }
            link.severity to when (link.basis) {
                WarningBasis.PARTIAL -> "Link in QR code could not be fully checked."
                WarningBasis.POLICY -> "Link in QR code restricted by your organization."
                else -> "Risky link in QR code" + (host?.let { " ($it)" } ?: "")
            }
        }
        val evidence = warnings.map { it.second }
        val hard = warnings.filter { it.first >= Severity.HIGH }.map { it.second }
        val leads = highest >= Severity.MEDIUM && highest >= report.severity && report.basis != WarningBasis.DOMAIN
        val fileLeads = file >= qr
        val fileScore = when (file) {
            Severity.CRITICAL -> 0.92f
            Severity.HIGH -> 0.8f
            Severity.MEDIUM -> 0.55f
            else -> 0f
        }
        val fileNote = buildString {
            if (count > 0) append("Local file checks completed for $inspected of $count attachment(s). These checks cannot prove a file is safe.")
            if (inspected < count || partial) append(" Some content was unavailable, unsupported or outside scan limits.")
        }.trim()
        return report.copy(
            fileInspection = fileNote, qr = images.summary(),
            attachments = report.attachments + inlineNames,
            links = (report.links + links).distinctBy { it.url },
            findings = (report.findings + evidence).distinct(), evidence = (report.evidence + evidence).distinct(),
            source = report.source?.let { it.copy(hard = it.hard + hard) },
            basis = if (!leads) report.basis else if (fileLeads) WarningBasis.FILE else Proofs.linkBasis(threats),
            riskySites = (report.riskySites + threats.map { it.host }).distinct(),
            severity = maxOf(report.severity, highest),
            score = maxOf(report.score, fileScore, threats.maxOfOrNull { it.score } ?: 0f),
            verdictStage = if (!leads) report.verdictStage else if (fileLeads) "email-attachment" else "email-qr",
            summary = when {
                !leads && report.severity < Severity.MEDIUM && (partial || inspected < count) ->
                    "Attachment checks incomplete. Verify the files with the sender before opening."
                !leads && report.severity < Severity.MEDIUM && images.incomplete ->
                    "Image checks incomplete. Verify unexpected QR codes independently."
                !leads -> report.summary
                fileLeads -> "File warning. Keep the attachment closed and verify the source."
                threats.all { it.basis == WarningBasis.PARTIAL } -> "QR link check incomplete. Verify the destination independently."
                threats.all { it.basis == WarningBasis.POLICY } -> "Your organization restricts this QR destination."
                else -> "Risky QR destination. Do not scan."
            },
            lookTwice = report.lookTwice && warnings.isEmpty(),
            vouched = report.vouched && warnings.isEmpty() && !partial && inspected == count && !images.incomplete)
    }

    companion object {
        const val MAX_FILE_BYTES = 1_125_000
        const val MAX_TOTAL_BYTES = 3_000_000
        const val MAX_FILES = 12

        fun placeholder(type: String, number: Int) =
            if (type.startsWith("image/", true)) "Embedded image $number" else "Unnamed attachment $number"

        private val imageTypes = setOf("jpg", "jpeg", "png", "gif", "bmp", "webp")
        private val runnable = setOf("exe", "scr", "bat", "cmd", "js", "jse", "vbs", "vbe", "wsf", "hta", "lnk", "ps1", "com", "pif", "cpl")
        private val programs = runnable + setOf("apk", "apks", "msi", "msix", "dll", "jar", "iso", "img", "sh", "url", "vhd", "vhdx")
        private val documentTypes = setOf("pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "txt", "jpg", "jpeg", "png", "gif", "csv")
        private val projectMarkers = setOf("readme", "readme.md", "readme.txt", "license", "license.txt", "license.md",
            "package.json", "makefile", "cmakelists.txt", "build.gradle", "build.gradle.kts", "pom.xml", "setup.py",
            "pyproject.toml", "requirements.txt", "cargo.toml", "go.mod", ".gitignore", "composer.json", "gemfile", "dockerfile")
        private val dde = Regex("""(?i)\bDDE(?:AUTO)?\b""")
        private val raster = setOf("JPEG image", "PNG image", "GIF image")
        private val webTypes = setOf("htm", "html", "xhtml", "shtml")
        private val textTypes = setOf("txt", "csv", "xml", "rels", "md", "json", "js", "vbs", "bat", "cmd", "ps1", "sh")
        private val archiveTypes = setOf("zip", "7z", "rar", "tar", "gz", "xz", "bz2", "tgz", "docx", "xlsx", "pptx", "apk")
        private val disguisedZip = setOf("pdf", "jpg", "jpeg", "png", "gif", "txt", "doc", "xls", "mp3", "mp4")
        private val active = setOf("exe", "scr", "bat", "cmd", "js", "vbs", "jar", "apk", "msi", "hta", "iso", "img",
            "lnk", "docm", "xlsm", "pptm", "html", "htm", "shtml", "xhtml", "svg", "ps1", "wsf", "vhd", "vhdx",
            "one", "com", "jse", "vbe", "pif", "cpl", "dll", "sh", "url", "xlam", "dotm", "xlsb", "msix", "apks")
        private val hidden = Regex("[\\p{Cc}\\u202a-\\u202e\\u2066-\\u2069\\u200b-\\u200f\\ufeff]")
        fun clean(value: String) = hidden.replace(value, "").trim().trimEnd('.', ' ')
        fun riskyName(name: String) = clean(name).substringAfterLast('.', "").lowercase() in active
        fun filename(disposition: String, type: String): String? {
            fun read(header: String, key: String): String? {
                val params = header.substringAfter(';', "").take(4096)
                if (params.isBlank()) return null
                val value = runCatching { ParameterList(";$params").get(key) }.getOrNull()
                    ?: Regex("""(?i)(?:^|;)\s*$key\s*=\s*"?([^";]+)""").find(params)?.groupValues?.get(1)
                    ?: return null
                val decoded = runCatching { MimeUtility.decodeText(value) }.getOrDefault(value)
                return clean(decoded).takeLast(256).ifBlank { null }
            }
            return read(disposition, "filename") ?: read(type, "name")
        }
    }
}


/** Put flagged files first so a display cap cannot hide the only warning. The
 * same name is shown in both places. A familiar suffix never verifies a file. */
internal fun EmailReport.attachmentRows(limit: Int): List<Pair<String, Boolean>> {
    val names = findings.filter { it.startsWith("Risky attachment type: ") }
        .mapTo(hashSetOf()) { it.removePrefix("Risky attachment type: ") }
    val content = findings.filter { it.startsWith("Risky attachment (") }
    val bad = ArrayList<Pair<String, Boolean>>()
    val other = ArrayList<Pair<String, Boolean>>()
    for (raw in attachments) {
        val name = MailAttachments.clean(raw).takeLast(256)
        if (name in names || content.any { it.startsWith("Risky attachment ($name). ") }) {
            bad += name to true
            if (bad.size >= limit) break
        } else if (other.size < limit) other += name to false
    }
    return (bad + other).take(limit)
}
