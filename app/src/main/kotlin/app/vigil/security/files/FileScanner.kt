package app.vigil.security.files

import app.vigil.security.traffic.openObservedConnection

import android.content.Context
import android.net.Uri
import android.provider.OpenableColumns
import app.vigil.security.core.Severity
import app.vigil.security.malware.Eicar
import java.io.ByteArrayInputStream
import java.util.zip.Inflater
import java.util.zip.ZipInputStream

/**
 * Document & file scanner (PDF, Word, Excel, PowerPoint, images, archives, APKs, scripts).
 * Looks inside the file for the tricks real malware uses, all on the phone:
 *  - a file pretending to be another type (an .exe or .apk named "invoice.pdf"), double extensions
 *  - PDF auto-run JavaScript, launch actions, embedded files, forms that submit elsewhere
 *  - Office macros (VBA, Excel 4.0), remote-template injection, DDE auto-run, embedded OLE objects, ActiveX
 *  - images and documents with a program hidden after the end of the picture, SVG with script
 *  - archives with programs or scripts inside, password-protected archives (used to slip past scanners)
 *  - scam text inside the document (fake invoices with call-back numbers, gift-card demands...)
 *  - known-malware fingerprint (SHA-256) looked up on Vigil's server, when online
 *  - the same fingerprint checked against Vigil's signed threat list held on the phone, which also works offline
 * It does not run the file. Verdicts are only "Dangerous" when something concrete was found.
 */
object FileScanner {
    enum class Level { CLEAN, SUSPICIOUS, DANGEROUS }
    /** [supporting]: worth telling the person, but it can't make a file suspicious without another finding. */
    data class Finding(val text: String, val severity: Severity, val supporting: Boolean = false, val incomplete: Boolean = false)
    data class Verdict(
        val name: String, val size: Long, val type: String, val sha256: String,
        val level: Level, val findings: List<Finding>, val knownMalware: String? = null,
    ) {
        val partial: Boolean get() = findings.any { it.incomplete } || sha256.isBlank()
        val summary: String get() = when (level) {
            Level.DANGEROUS -> "Dangerous: ${findings.firstOrNull { it.severity >= Severity.HIGH }?.text ?: findings.firstOrNull()?.text ?: "malware found"}"
            Level.SUSPICIOUS -> "Be careful: ${findings.firstOrNull()?.text ?: "something unusual"}"
            Level.CLEAN -> if (partial) "Not fully checked. Some checks could not finish." else if (weakReport) "No proof of a threat, but: ${findings.first { it.severity > Severity.INFO }.text}" else "No threat detected by the completed checks"
        }
        /** Nothing proves the file is dangerous, but something about it is worth reading. */
        val weakReport: Boolean get() = level == Level.CLEAN && findings.any { it.severity > Severity.INFO }
    }

    /** What the findings amount to. A [Finding.supporting] one never decides it. */
    internal fun levelOf(findings: List<Finding>, knownMalware: Boolean): Level = when {
        knownMalware || findings.any { it.severity >= Severity.HIGH } -> Level.DANGEROUS
        findings.any { it.severity == Severity.MEDIUM && !it.supporting } -> Level.SUSPICIOUS
        else -> Level.CLEAN
    }

    /**
     * The finding for a medium-confidence threat-list entry. One such entry is not proof and must not notify, so alone it
     * is a note; beside a finding that already makes the file suspicious it is listed at the same level as that finding.
     */
    internal fun supportFinding(text: String, others: List<Finding>): Finding =
        Finding(text, if (others.any { it.severity >= Severity.MEDIUM && !it.supporting }) Severity.MEDIUM else Severity.LOW, supporting = true)

    /** How much of a file is looked inside. The fingerprint always covers the whole file. */
    private const val MAX_BYTES = 60L * 1024 * 1024
    /** The largest shared APK that is copied so Android can read its manifest. */
    private const val MAX_COPY = 1024L * 1024 * 1024
    private const val APK_NOTE = "Android app (APK)."
    private const val EICAR_NOTE = "This is the EICAR test file. It is harmless and exists to test whether scanners work, so this scanner works."

    fun nameOf(ctx: Context, uri: Uri): String = runCatching {
        ctx.contentResolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null)?.use { c -> if (c.moveToFirst()) c.getString(0) else null }
    }.getOrNull() ?: uri.lastPathSegment?.substringAfterLast('/') ?: "file"

    /** Blocking. */
    fun scan(ctx: Context, uri: Uri, displayName: String? = null): Verdict {
        val name = displayName ?: nameOf(ctx, uri)
        val read = ctx.contentResolver.openInputStream(uri)?.use { FileHash.read(it, MAX_BYTES) } ?: throw IllegalStateException("Can't open this file")
        val v = scanBytes(ctx, name, read.head, read)
        return if (maybeApk(name, read.head)) withCopy(ctx, uri, read) { withApk(v, ApkReader.read(ctx, it, read.sha256)) } ?: withApk(v, null) else v
    }

    fun scanFile(ctx: Context, f: java.io.File): Verdict {
        val read = f.inputStream().use { FileHash.read(it, MAX_BYTES) }
        val v = scanBytes(ctx, f.name, read.head, read)
        return if (maybeApk(f.name, read.head)) withApk(v, ApkReader.read(ctx, f, read.sha256)) else v
    }

    /** Worth handing to Android's app parser, which has the last word on whether it is an app. */
    private fun maybeApk(name: String, b: ByteArray): Boolean =
        detect(b) == "ZIP" && (name.endsWith(".apk", ignoreCase = true) || lastIndexOf(b, "AndroidManifest.xml".toByteArray()) >= 0)

    /**
     * Android's parser needs a real path, and a shared file has none, so it reads a private copy that is deleted right
     * after. The copy must have the fingerprint that was just checked: the app that shares a file could hand over
     * another one the second time.
     */
    private fun withCopy(ctx: Context, uri: Uri, read: FileHash.Read, block: (java.io.File) -> Verdict): Verdict? = runCatching {
        val sha = read.sha256 ?: return null
        if (read.size > MAX_COPY || ctx.cacheDir.usableSpace < read.size * 2) return null
        val tmp = java.io.File.createTempFile("apkcheck", ".apk", ctx.cacheDir)
        try {
            ctx.contentResolver.openInputStream(uri)?.use { inp ->
                tmp.outputStream().use { out ->
                    val buf = ByteArray(1 shl 16); var left = read.size
                    while (left > 0) { val n = inp.read(buf, 0, minOf(buf.size.toLong(), left).toInt()); if (n < 0) break; out.write(buf, 0, n); left -= n }
                }
            } ?: return null
            if (tmp.inputStream().use { FileHash.sha256(it) } != sha) null else block(tmp)
        } finally { tmp.delete() }
    }.getOrNull()

    /**
     * Adds what the APK's manifest and signer show. When they could be read and nothing concrete stands out, the general
     * APK reminder becomes a note: being an app is not a reason to raise an alarm. When they could not be read, the
     * reminder stays a caution. An update signed by the maker of the app already on this phone (Vigil's included) loses it.
     */
    internal fun withApk(v: Verdict, facts: ApkFacts?): Verdict {
        if (facts == null) return v.copy(findings = v.findings + Finding(
            "Android could not verify this app's permissions and signer. Check the source before installing.",
            Severity.LOW, supporting = true, incomplete = true))
        val (quiet, notes) = ApkRules.notes(facts).partition { it.quiet }.let { (q, n) ->
            q.map { Finding(it.text, Severity.LOW, supporting = true) } to n.map { Finding(it.text, if (it.proof) Severity.CRITICAL else Severity.MEDIUM) } }
        val base = if (facts.sameMaker == SameMaker.YES && facts.installedAs != null)
            trustedUpdate(v, "Update for ${facts.installedAs}, signed by the same developer as the version already on this phone.")
        else v.copy(findings = v.findings.filterNot { it.text.startsWith(APK_NOTE) } +
            if (notes.isEmpty() && quiet.isNotEmpty()) listOf(Finding("$APK_NOTE ShieldLark found nothing known against it. What it can do is listed here. That is normal for some apps and wrong for others, so only install it if that fits what the app is for.", Severity.LOW, supporting = true))
            else if (notes.isEmpty()) listOf(Finding("$APK_NOTE ShieldLark read what it asks for and who signed it, and found no known warning sign. That is not proof that it is safe. Only install apps from stores or makers you trust.", Severity.LOW, supporting = true)) else emptyList())
        val others = notes + base.findings + quiet
        val all = others.map { if (it.supporting && it.text.startsWith("This exact file is")) supportFinding(it.text, others) else it }
        return base.copy(level = levelOf(all, v.knownMalware != null), findings = all.sortedByDescending { it.severity })
    }

    internal fun trustedUpdate(v: Verdict, note: String): Verdict {
        val others = v.findings.filterNot { it.text.startsWith(APK_NOTE) }
        // Without the APK note a threat-list entry may be the only finding left.
        val rest = others.map { if (it.supporting && !it.incomplete) supportFinding(it.text, others) else it }
        return v.copy(level = levelOf(rest, v.knownMalware != null), findings = listOf(Finding(note, Severity.INFO)) + rest)
    }

    fun scanBytes(ctx: Context?, name: String, b: ByteArray): Verdict = scanBytes(ctx, name, b, FileHash.read(ByteArrayInputStream(b), b.size.toLong()))

    /** [b] is the start of the file, or all of it; [read] holds the size and fingerprint of the whole file. */
    internal fun scanBytes(ctx: Context?, name: String, b: ByteArray, read: FileHash.Read): Verdict {
        val f = ArrayList<Finding>()
        val sha = read.sha256.orEmpty()
        val type = detect(b)
        val ext = name.substringAfterLast('.', "").lowercase()
        checkName(name, ext, type, f)
        if (Eicar.isIn(b, read.size)) f += Finding(EICAR_NOTE, Severity.CRITICAL)
        when (type) {
            "PDF" -> pdf(ctx, b, f)
            "ZIP" -> zipBased(b, ext, f, DocumentLinks(ctx, f), depth = 0, whole = read.whole)
            "OLE" -> ole(b, f)
            "RTF" -> rtf(b, f)
            "JPEG", "PNG", "GIF" -> if (read.whole) image(b, type, f)   // needs the real end of the picture
            "SVG", "HTML" -> markup(b, type, f)
            "EXE", "ELF", "MACHO" -> f += Finding("This is a computer program (${type.lowercase()}), not a document. Don't open it unless you know exactly what it is.", if (ext in DOC_EXT) Severity.CRITICAL else Severity.MEDIUM)
            "RAR", "7Z" -> f += Finding("Compressed archive (${type}). ShieldLark can't look inside this kind; only open it if you expected it.", Severity.LOW, incomplete = true)
        }
        if (type == "TEXT" && ext in SCRIPT_EXT) f += when {
            // A script dressed up as a bill or document is the classic email-malware trick; a plain script is often just code.
            LURE_NAME.containsMatchIn(name.substringBeforeLast('.')) -> Finding("Script file (.$ext) named like a document (\"$name\"): a classic malware trick. It runs commands if opened on a computer.", Severity.HIGH)
            ext == "sh" -> Finding("Shell script (.sh): it runs commands if opened on a Mac or Linux computer. Normal if you downloaded code.", Severity.LOW)
            else -> Finding("Script file (.$ext): it runs commands when opened on a computer. Only open it if you expected it.", Severity.MEDIUM)
        }
        // Scam wording inside documents (fake invoices, call-back scams...).
        // Without a context neither consumer runs. Skip otherwise unused PDF
        // inflation and document extraction in the bounded mail scanner.
        if (ctx != null) textOf(b, type)?.takeIf { it.length > 40 }?.let { txt ->
            val ev = runCatching { app.vigil.security.ml.ScamAnalyzer.analyze(ctx, txt.take(20_000), forDocument = true).evidence }.getOrNull().orEmpty()
            ev.take(3).forEach { f += Finding("Scam content: $it", Severity.HIGH) }
            // The AI on this phone reads what the rules passed. A document can quote a scam, so it only asks for care.
            if (ev.isEmpty() && app.vigil.security.ml.ScamJudge.worthAsking(txt)) {
                val shown = txt.take(20_000)
                runCatching { app.vigil.security.ai.AiScamCheck.look(ctx, shown, "document") }.getOrNull()
                    ?.takeIf { it.outcome != app.vigil.security.ml.ScamJudge.Outcome.NONE }?.let { f += Finding(it.evidence, Severity.MEDIUM) }
            }
        }
        if (read.whole && (type != "ZIP" || ext == "apk" && lastIndexOf(b, "AndroidManifest.xml".toByteArray()) >= 0) &&
            app.vigil.security.ml.ThreatSignals.file(ctx, type, ext, b, read.size)) {
            f += supportFinding("This file's byte pattern resembles malware samples. That alone can't confirm malware.", f)
        }
        val reputation = ctx?.takeIf { sha.isNotEmpty() }?.let { FileIntel.ask(it, sha) }
        if (reputation != null && !reputation.answered) f += Finding(
            "Online file reputation was unavailable. Recheck when connected.",
            Severity.LOW, supporting = true, incomplete = true)
        reputation?.hint?.let { f += Finding("Unconfirmed file report: $it", Severity.LOW, supporting = true) }
        val known = reputation?.malware
        if (known != null) f.add(0, Finding("Known malware: $known. This exact file is on a malware list.", Severity.CRITICAL))
        if (ctx != null && sha.isNotEmpty()) app.vigil.security.malware.AppCheck.publishedName(ctx, sha)?.let { f.add(0, Finding(it, Severity.CRITICAL)) }
        // Threat intelligence by SHA-256, answered from memory (no network, no context needed). Proof is treated like a
        // known-malware hit; a weaker listing is a note, or a caution beside another finding. It only ever adds a finding.
        if (sha.isNotEmpty()) runCatching { app.vigil.security.threatintel.ThreatIntelEngine.checkFile(sha) }.getOrNull()?.let { listed ->
            val text = app.vigil.security.threatintel.IntelConsult.fileText(listed)
            when (listed.band) {
                app.vigil.security.threatintel.IntelBand.PROOF -> f.add(0, Finding(text, Severity.CRITICAL))
                app.vigil.security.threatintel.IntelBand.SUPPORT -> f += supportFinding(text, f)
                else -> f += Finding(text, Severity.LOW)
            }
        }
        if (!read.whole) f += Finding(
            if (read.sha256 != null) "Not fully checked: this file is bigger than ${MAX_BYTES shr 20} MB. ShieldLark took the fingerprint of the whole file, but only looked inside the first ${MAX_BYTES shr 20} MB."
            else "Not fully checked: this file is too large for ShieldLark. Only the first ${MAX_BYTES shr 20} MB was looked at, and the file could not be compared with malware lists.",
            Severity.LOW, supporting = true, incomplete = true)
        return Verdict(name, read.size, typeLabel(type, ext), sha, levelOf(f, known != null), f.sortedByDescending { it.severity }, known)
    }

    private val DOC_EXT = setOf("pdf", "doc", "docx", "docm", "xls", "xlsx", "xlsm", "ppt", "pptx", "pptm", "rtf", "txt", "jpg", "jpeg", "png", "gif", "csv", "odt", "mp3", "mp4")
    private val EXEC_EXT = setOf("exe", "scr", "com", "pif", "bat", "cmd", "msi", "apk", "jar", "js", "jse", "vbs", "vbe", "wsf", "hta", "lnk", "ps1", "dll", "cpl", "iso", "img", "sh")
    private val SCRIPT_EXT = setOf("js", "jse", "vbs", "vbe", "wsf", "hta", "ps1", "bat", "cmd", "sh")
    /** Files that mark an archive as a software project rather than a malware drop. */
    private val PROJECT_MARKERS = setOf("readme", "readme.md", "readme.txt", "license", "license.txt", "license.md", "package.json",
        "makefile", "cmakelists.txt", "build.gradle", "build.gradle.kts", "pom.xml", "setup.py", "pyproject.toml", "requirements.txt",
        "cargo.toml", "go.mod", ".gitignore", "composer.json", "gemfile", "dockerfile")
    /** Names that dress a file up as a bill, delivery note or document: the lure in malware emails. */
    private val LURE_NAME = Regex("(?<![a-z])(invoice|payment|receipt|order|statement|document|scan|fax|voicemail|contract|shipping|delivery|tax|refund|bank|remittance|purchase|quote|bill)", RegexOption.IGNORE_CASE)

    private fun typeLabel(t: String, ext: String) = when (t) {
        "ZIP" -> when (ext) { "docx", "docm" -> "Word document"; "xlsx", "xlsm" -> "Excel workbook"; "pptx", "pptm" -> "PowerPoint"; "apk" -> "Android app (APK)"; else -> "ZIP archive" }
        "OLE" -> when (ext) { "doc" -> "Word document (old format)"; "xls" -> "Excel workbook (old format)"; "ppt" -> "PowerPoint (old format)"; else -> "Office file (old format)" }
        "PDF" -> "PDF document"; "JPEG", "PNG", "GIF" -> "$t image"; "EXE" -> "Windows program"; "ELF" -> "Linux/Android program"
        "TEXT" -> if (ext.isNotBlank()) ".$ext text file" else "Text file"; else -> t
    }

    private fun detect(b: ByteArray): String {
        fun s(vararg x: Int) = b.size >= x.size && x.indices.all { (b[it].toInt() and 0xFF) == x[it] }
        return when {
            s(0x25, 0x50, 0x44, 0x46) -> "PDF"
            s(0x50, 0x4B, 0x03, 0x04) || s(0x50, 0x4B, 0x05, 0x06) -> "ZIP"
            s(0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1) -> "OLE"
            s(0x7B, 0x5C, 0x72, 0x74, 0x66) -> "RTF"
            s(0xFF, 0xD8, 0xFF) -> "JPEG"
            s(0x89, 0x50, 0x4E, 0x47) -> "PNG"
            s(0x47, 0x49, 0x46, 0x38) -> "GIF"
            s(0x4D, 0x5A) -> "EXE"
            s(0x7F, 0x45, 0x4C, 0x46) -> "ELF"
            s(0xCF, 0xFA, 0xED, 0xFE) || s(0xFE, 0xED, 0xFA, 0xCF) -> "MACHO"
            s(0x52, 0x61, 0x72, 0x21) -> "RAR"
            s(0x37, 0x7A, 0xBC, 0xAF) -> "7Z"
            else -> {
                val head = String(b, 0, minOf(b.size, 1024), Charsets.ISO_8859_1).trimStart().lowercase()
                when { head.startsWith("<svg") || (head.startsWith("<?xml") && "<svg" in head) -> "SVG"; head.startsWith("<!doctype html") || head.startsWith("<html") -> "HTML"
                    b.take(2048).all { it in 9..13 || it in 32..126 || it < 0 } -> "TEXT"; else -> "UNKNOWN" }
            }
        }
    }

    private fun checkName(name: String, ext: String, type: String, f: MutableList<Finding>) {
        val parts = name.lowercase().split('.')
        if (parts.size >= 3 && parts[parts.size - 2] in DOC_EXT && ext in EXEC_EXT)
            f += Finding("Double file name \"$name\": it looks like a .${parts[parts.size - 2]} but is really a .$ext program.", Severity.CRITICAL)
        if (Regex("[\\u202E\\u202D\\u200E\\u200F]").containsMatchIn(name)) f += Finding("The file name contains hidden right-to-left characters used to disguise the real file type.", Severity.CRITICAL)
        val mismatch = when (type) {
            "EXE", "ELF" -> ext in DOC_EXT
            "ZIP" -> ext in setOf("pdf", "jpg", "jpeg", "png", "gif", "txt", "doc", "xls", "mp3", "mp4")
            "PDF" -> ext in setOf("exe", "apk", "zip") ; else -> false
        }
        if (mismatch) f += Finding("This file says it is a .$ext but it is really a ${type.lowercase()} file. Disguised files are a classic way to sneak in malware.", Severity.CRITICAL)
    }

    // ---------------- PDF ----------------
    private fun pdf(ctx: Context?, b: ByteArray, f: MutableList<Finding>) {
        val raw = String(b, Charsets.ISO_8859_1)
        val t = decodePdfNames(raw)
        // A word boundary also matches arbitrary bytes and prefixes of a longer
        // PDF name. Only a PDF delimiter or end of input terminates a name.
        val actions = pdfAction.findAll(t).map { it.groupValues[1] }.toSet()
        val js = "JS" in actions || "JavaScript" in actions
        val open = "OpenAction" in actions || "AA" in actions
        if (js && open) f += Finding("PDF contains JavaScript and an automatic action.", Severity.HIGH)
        else if (js) f += Finding("PDF contains JavaScript.", Severity.MEDIUM)
        if ("Launch" in actions) f += Finding("PDF tries to launch a program or command.", Severity.CRITICAL)
        if ("EmbeddedFile" in actions) {
            val exe = Regex("/F\\s*\\(([^)]{1,120})\\)").findAll(t).map { it.groupValues[1].lowercase() }.firstOrNull { n -> EXEC_EXT.any { n.endsWith(".$it") } }
            f += if (exe != null) Finding("PDF has a hidden program attached: \"$exe\".", Severity.CRITICAL) else Finding("PDF has another file attached inside it.", Severity.MEDIUM)
        }
        if ("RichMedia" in actions || "XFA" in actions) f += Finding("PDF uses Flash/XFA forms, often abused by exploits.", Severity.MEDIUM)
        if ("SubmitForm" in actions) f += Finding("PDF form sends what you type to a website.", Severity.MEDIUM)
        // Only actual action names qualify. A MIME type such as application#2Fmsword
        // and unrelated hash sequences in compressed streams are not commands.
        if (t.length != raw.length && actions.isNotEmpty()) {
            val plain = pdfAction.findAll(raw).map { it.groupValues[1] }.toSet()
            if (!plain.containsAll(actions)) f += Finding("PDF uses an encoded action name.", Severity.LOW, supporting = true)
        }
        DocumentLinks(ctx, f).pdf(t)
    }
    private val pdfAction = Regex("""/(JS|JavaScript|OpenAction|AA|Launch|EmbeddedFile|RichMedia|XFA|SubmitForm)(?=$|[\x00\t\n\f\r ()<>\[\]{}/%])""")
    private val encodedPdfName = Regex("/[A-Za-z0-9]*+#[A-Za-z0-9#]*+")
    private val pdfHex = Regex("#([0-9A-Fa-f]{2})")
    private fun decodePdfNames(s: String) = if ('#' !in s) s else encodedPdfName.replace(s) { m ->
        pdfHex.replace(m.value) { it.groupValues[1].toInt(16).toChar().toString() }
    }

    // ---------------- ZIP / Office Open XML / APK ----------------
    private fun zipBased(b: ByteArray, ext: String, f: MutableList<Finding>, links: DocumentLinks, depth: Int, whole: Boolean = true) {
        if (depth == 0 && b.size > 8 && (b[6].toInt() and 1) == 1) f += Finding("The archive is password-protected, so nothing can check what's inside. Malware is often sent this way.", Severity.MEDIUM, incomplete = true)
        val entries = ArrayList<String>(); val small = HashMap<String, String>()
        runCatching {
            ZipInputStream(ByteArrayInputStream(b)).use { z ->
                var e = z.nextEntry; var n = 0
                while (e != null && n < 3000) {
                    n++; val en = e.name; entries += en
                    val lower = en.lowercase()
                    if (!e.isDirectory && (lower.endsWith(".xml") || lower.endsWith(".rels")) && (lower.contains("word/") || lower.contains("xl/") || lower.contains("ppt/") || lower.startsWith("[content_types]")) )
                        small[lower] = String(z.readNBytesCompat(2_000_000), Charsets.UTF_8)
                    else if (depth == 0 && !e.isDirectory && (lower.endsWith(".zip") || lower.endsWith(".docx") || lower.endsWith(".docm") || lower.endsWith(".xlsm")))
                        zipBased(z.readNBytesCompat(20_000_000), lower.substringAfterLast('.'), f, links, depth + 1)
                    else if (!e.isDirectory) z.readNBytesCompat(129).let { if (Eicar.isIn(it, it.size.toLong())) f += Finding(EICAR_NOTE, Severity.CRITICAL) }
                    e = z.nextEntry
                }
                if (e != null) f += Finding("Archive entry limit reached.", Severity.LOW, incomplete = true)
            }
        }.onFailure { f += Finding("Could not finish reading the archive.", Severity.LOW, incomplete = true) }
        val low = entries.map { it.lowercase() }
        val isOffice = low.any { it.startsWith("word/") || it.startsWith("xl/") || it.startsWith("ppt/") }
        val isApk = low.contains("androidmanifest.xml") && low.any { it.endsWith(".dex") }
        if (isOffice) {
            if (low.any { it.endsWith("vbaproject.bin") }) f += Finding("Document contains macros (VBA code that runs on a computer). Most malware in Word and Excel files comes this way.", Severity.HIGH)
            if (low.any { it.contains("/macrosheets/") }) f += Finding("Excel 4.0 macro sheet inside (an old trick to run hidden code).", Severity.HIGH)
            if (low.any { it.contains("activex") }) f += Finding("Contains ActiveX controls (can run code).", Severity.MEDIUM)
            if (low.any { it.contains("oleobject") || it.contains("/embeddings/") && (it.endsWith(".bin") || it.endsWith(".exe")) }) f += Finding("Has another file or program embedded inside it.", Severity.MEDIUM)
            small.filterKeys { it.endsWith(".rels") }.values.forEach(links::office)
            small.values.firstOrNull { Regex("DDEAUTO|\\bDDE\\b", RegexOption.IGNORE_CASE).containsMatchIn(it) && it.contains("instrText", true) }
                ?.let { f += Finding("Uses a DDE field to run a command automatically.", Severity.HIGH) }
            if (ext == "docx" || ext == "xlsx" || ext == "pptx") {
                if (low.any { it.endsWith("vbaproject.bin") }) f += Finding("A .$ext file is not supposed to contain macros; this one was changed to hide them.", Severity.CRITICAL)
            }
        } else if (isApk || ext == "apk") {
            f += Finding("$APK_NOTE Only install apps from stores or makers you trust.", Severity.MEDIUM)
        } else {
            val bad = entries.filter { en -> val e2 = en.substringAfterLast('.', "").lowercase(); e2 in EXEC_EXT }
            if (bad.isNotEmpty()) {
                // Software and source code normally contain scripts. The malware pattern is a small archive (often an
                // "invoice.zip") whose payload is one program or script.
                val files = entries.filter { !it.endsWith("/") }
                // A file too big to read to its end is not a small archive, whatever its first entries are.
                val project = !whole || files.size > 15 || files.any { it.substringAfterLast('/').lowercase() in PROJECT_MARKERS }
                val runnable = bad.any { it.lowercase().let { n -> SCRIPT_EXT.any { e -> e != "sh" && n.endsWith(".$e") } || n.endsWith(".exe") || n.endsWith(".scr") || n.endsWith(".lnk") || n.endsWith(".hta") } }
                val names = bad.take(3).joinToString { it.substringAfterLast('/') }
                f += when {
                    !project && runnable -> Finding("Small archive whose content is a program or script ($names): the way malware is usually sent.", Severity.HIGH)
                    !project -> Finding("Archive contains programs or scripts: $names", Severity.MEDIUM)
                    else -> Finding("Contains programs or scripts ($names), as software and source-code downloads do. Fine if you expected code.", Severity.LOW)
                }
            }
            entries.firstOrNull { en -> val p = en.lowercase().split('.'); p.size >= 3 && p[p.size - 2] in DOC_EXT && p.last() in EXEC_EXT }
                ?.let { f += Finding("Archive has a disguised program: \"${it.substringAfterLast('/')}\"", Severity.CRITICAL) }
        }
    }

    private fun java.io.InputStream.readNBytesCompat(max: Int): ByteArray {
        val out = java.io.ByteArrayOutputStream(); val buf = ByteArray(8192); var t = 0
        while (t < max) { val n = read(buf, 0, minOf(buf.size, max - t)); if (n < 0) break; out.write(buf, 0, n); t += n }
        return out.toByteArray()
    }

    // ---------------- Legacy Office (OLE compound file) ----------------
    private fun ole(b: ByteArray, f: MutableList<Finding>) {
        val s = String(b, Charsets.ISO_8859_1)
        val u = String(b, Charsets.UTF_16LE)
        if (u.contains("_VBA_PROJECT") || u.contains("VBA") && u.contains("PROJECT") || s.contains("Attribute VB_")) f += Finding("Document contains macros (VBA code). Most malware in old Word/Excel files comes this way.", Severity.HIGH)
        if (Regex("Auto_?Open|Document_Open|Workbook_Open|AutoExec", RegexOption.IGNORE_CASE).containsMatchIn(s)) f += Finding("Macro is set to run automatically when the file opens.", Severity.CRITICAL)
        if (Regex("Shell|WScript|powershell|URLDownloadToFile|CreateObject\\(", RegexOption.IGNORE_CASE).containsMatchIn(s)) f += Finding("Macro code can start programs or download files.", Severity.CRITICAL)
        if (u.contains("Ole10Native") || s.contains("Package\u0000")) f += Finding("Has another file or program embedded inside it.", Severity.MEDIUM)
    }

    private fun rtf(b: ByteArray, f: MutableList<Finding>) {
        val s = String(b, Charsets.ISO_8859_1)
        if (s.contains("\\objdata") || s.contains("\\objocx")) f += Finding("RTF file has embedded objects (a common exploit carrier).", Severity.HIGH)
        if (Regex("equation\\.3|0002ce02-0000-0000-c000-000000000046", RegexOption.IGNORE_CASE).containsMatchIn(s)) f += Finding("Targets the Equation Editor flaw used by many document exploits.", Severity.CRITICAL)
    }

    // ---------------- Images ----------------
    private fun image(b: ByteArray, type: String, f: MutableList<Finding>) {
        val end = when (type) {
            "JPEG" -> lastIndexOf(b, byteArrayOf(0xFF.toByte(), 0xD9.toByte())).let { if (it >= 0) it + 2 else -1 }
            "PNG" -> lastIndexOf(b, "IEND".toByteArray()).let { if (it >= 0) it + 8 else -1 }
            "GIF" -> if (b.last().toInt() == 0x3B) b.size else -1
            else -> -1
        }
        if (end in 1 until b.size) {
            val tail = b.copyOfRange(end, b.size)
            val hidden = detect(tail)
            if (tail.size > 512 && hidden in setOf("EXE", "ZIP", "ELF", "PDF", "RAR", "7Z")) f += Finding("A ${hidden.lowercase()} file is hidden after the end of this picture.", Severity.CRITICAL)
            else if (tail.size > 2048) {
                val t = String(tail, Charsets.ISO_8859_1)
                if (Regex("<script|eval\\(|powershell|base64,", RegexOption.IGNORE_CASE).containsMatchIn(t)) f += Finding("Code is hidden after the end of this picture.", Severity.HIGH)
                else f += Finding("Extra data (${tail.size / 1024} KB) is hidden after the end of this picture.", Severity.MEDIUM)
            }
        }
    }
    private fun lastIndexOf(h: ByteArray, n: ByteArray): Int {
        outer@ for (i in h.size - n.size downTo 0) { for (j in n.indices) if (h[i + j] != n[j]) continue@outer; return i }
        return -1
    }

    private fun markup(b: ByteArray, type: String, f: MutableList<Finding>) {
        val s = String(b, Charsets.UTF_8)
        if (type == "SVG" && Regex("<script|on(load|click|error)\\s*=|javascript:", RegexOption.IGNORE_CASE).containsMatchIn(s)) f += Finding("This SVG \"picture\" contains code that runs when opened in a browser.", Severity.HIGH)
        if (type == "HTML") {
            if (Regex("<form[^>]+action=\"https?://", RegexOption.IGNORE_CASE).containsMatchIn(s) && Regex("type=\"password\"", RegexOption.IGNORE_CASE).containsMatchIn(s))
                f += Finding("Local web page with a password form that sends to a website: a typical phishing attachment.", Severity.CRITICAL)
            if (Regex("atob\\(|unescape\\(|eval\\(", RegexOption.IGNORE_CASE).findAll(s).count() >= 2) f += Finding("Page hides its code (obfuscated script).", Severity.MEDIUM)
        }
    }

    // ---------------- Text extraction (for scam wording) ----------------
    private fun textOf(b: ByteArray, type: String): String? = runCatching {
        when (type) {
            "TEXT", "HTML" -> String(b, Charsets.UTF_8).replace(Regex("<[^>]+>"), " ")
            "ZIP" -> {
                val sb = StringBuilder()
                ZipInputStream(ByteArrayInputStream(b)).use { z ->
                    var e = z.nextEntry
                    while (e != null && sb.length < 30_000) {
                        val n = e.name.lowercase()
                        if (n == "word/document.xml" || n == "xl/sharedstrings.xml" || (n.startsWith("ppt/slides/slide") && n.endsWith(".xml")))
                            sb.append(String(z.readNBytesCompat(3_000_000), Charsets.UTF_8).replace(Regex("<[^>]+>"), " ")).append(' ')
                        e = z.nextEntry
                    }
                }
                sb.toString()
            }
            "PDF" -> pdfText(b)
            else -> null
        }?.replace(Regex("\\s+"), " ")
    }.getOrNull()

    /** Rough PDF text: inflate content streams and keep the text-drawing strings. Good enough for scam wording. */
    private fun pdfText(b: ByteArray): String {
        val s = String(b, Charsets.ISO_8859_1); val sb = StringBuilder()
        var idx = 0; var streams = 0
        while (sb.length < 30_000 && streams < 400) {
            val st = s.indexOf("stream", idx); if (st < 0) break
            val dataStart = s.indexOf('\n', st) + 1; val en = s.indexOf("endstream", dataStart); if (dataStart <= 0 || en < 0) break
            streams++; idx = en + 9
            val dict = s.substring(maxOf(0, st - 300), st)
            val data = b.copyOfRange(dataStart, en)
            val plain = if (dict.contains("FlateDecode")) runCatching {
                val inf = Inflater(); inf.setInput(data); val out = java.io.ByteArrayOutputStream(); val buf = ByteArray(65536)
                var guard = 0; while (!inf.finished() && guard++ < 200) { val n = inf.inflate(buf); if (n == 0 && (inf.needsInput() || inf.needsDictionary())) break; out.write(buf, 0, n) }
                inf.end(); String(out.toByteArray(), Charsets.ISO_8859_1)
            }.getOrNull() else if (dict.contains("/Filter")) null else String(data, Charsets.ISO_8859_1)
            plain?.let { p -> Regex("\\(((?:\\\\.|[^\\\\)]){1,400})\\)\\s*T[jJ']|\\[([^\\]]{1,2000})\\]\\s*TJ").findAll(p).forEach { m ->
                val t = m.groupValues[1].ifBlank { Regex("\\(((?:\\\\.|[^\\\\)])*)\\)").findAll(m.groupValues[2]).joinToString("") { it.groupValues[1] } }
                sb.append(t.replace("\\(", "(").replace("\\)", ")")).append(' ')
            } }
        }
        return sb.toString()
    }
}

/** Known-malware lookup by SHA-256 on Vigil's server (MalwareBazaar / VirusTotal behind it). Cached; null if unknown/offline. */
object FileIntel {
    private val cache = java.util.concurrent.ConcurrentHashMap<String, Pair<Long, Answer>>()
    /** [answered] is false when nobody was asked or the server has no malware source, so "no malware" would be a guess. */
    class Answer(val malware: String?, val answered: Boolean, val hint: String? = null)
    private val NOT_ASKED = Answer(null, false)

    fun lookup(ctx: Context, sha: String): String? = ask(ctx, sha).malware

    internal fun parse(j: kotlinx.serialization.json.JsonObject): Answer {
        val raw = j["malware"] as? kotlinx.serialization.json.JsonPrimitive ?: return NOT_ASKED
        if (!raw.isString && raw != kotlinx.serialization.json.JsonNull) return NOT_ASKED
        val name = raw.content.trim().takeIf { it.isNotEmpty() && !it.equals("null", true) }
        // A previously cached result may omit configured. Explicitly unconfigured is never a negative check.
        if (j["configured"] != null && j["configured"] != kotlinx.serialization.json.JsonPrimitive(true)) return NOT_ASKED
        val hint = (j["hint"] as? kotlinx.serialization.json.JsonPrimitive)?.takeIf { it.isString }
            ?.content?.trim()?.takeIf { it.isNotBlank() }?.take(300)
        return Answer(name, true, hint)
    }

    fun ask(ctx: Context, sha: String): Answer {
        cache[sha]?.let { (t, v) -> if (System.currentTimeMillis() - t in 0L until 6 * 3_600_000L) return v }
        if (!app.vigil.security.license.Licensing.has(app.vigil.security.license.Licensing.Feature.FILE_SCAN)) return NOT_ASKED
        val r = runCatching {
            val c = (java.net.URL(app.vigil.security.enterprise.EnterpriseClient.baseUrl() + "/api/files/check").openObservedConnection("File reputation") as java.net.HttpURLConnection).apply {
                requestMethod = "POST"; connectTimeout = 6000; readTimeout = 10000; doOutput = true
                setRequestProperty("Content-Type", "application/json")
                app.vigil.security.enterprise.EnterpriseClient.authHeaders(ctx).forEach { (k, v) -> setRequestProperty(k, v) }
            }
            try {
                c.outputStream.use { it.write("{\"sha256\":\"$sha\"}".toByteArray()) }
                if (c.responseCode != 200) return NOT_ASKED
                val j = kotlinx.serialization.json.Json.parseToJsonElement(c.inputStream.bufferedReader().use { it.readText() })
                parse(j as? kotlinx.serialization.json.JsonObject ?: return NOT_ASKED)
            } finally { c.disconnect() }
        }.getOrNull() ?: return NOT_ASKED
        if (r.answered) cache[sha] = System.currentTimeMillis() to r
        return r
    }
}
