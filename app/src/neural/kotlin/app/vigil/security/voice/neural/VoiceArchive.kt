package app.vigil.security.voice.neural

import app.vigil.security.ai.ModelDownload
import org.apache.commons.compress.archivers.tar.TarArchiveInputStream
import org.apache.commons.compress.compressors.bzip2.BZip2CompressorInputStream
import java.io.File
import java.io.FileOutputStream
import java.io.IOException

/**
 * Takes the wanted files out of the voice archive. No name or path from inside the archive is ever used to write: each
 * wanted name is matched exactly and written to a place decided here. Everything else in the archive, the eSpeak data
 * folder included, is read past and never stored. Each file must have its pinned size and SHA-256.
 */
object VoiceArchive {
    /** Far more than the real archive holds, so that a made-up one cannot keep the phone unpacking for ever. */
    private const val MAX_ENTRIES = 5_000

    /** True when [into] holds every part. False when [keepGoing] said stop. An archive that does not match throws. */
    fun unpack(archive: File, into: File, parts: List<VoicePack.Part>, folder: String, keepGoing: () -> Boolean = { true }, onProgress: (Long) -> Unit = {}): Boolean {
        val temp = File(into.path + ".unpacking")
        temp.deleteRecursively()
        if (!temp.mkdirs()) throw IOException("cannot make the folder")
        try {
            val wanted = parts.associateBy { "$folder/${it.name}" }.toMutableMap()
            var written = 0L
            var entries = 0
            TarArchiveInputStream(BZip2CompressorInputStream(archive.inputStream().buffered(1 shl 17))).use { tar ->
                while (wanted.isNotEmpty()) {
                    val entry = tar.nextEntry ?: break
                    if (++entries > MAX_ENTRIES) throw IOException("too many files")
                    if (!keepGoing()) return false
                    val part = wanted[entry.name] ?: continue
                    if (!entry.isFile || entry.size != part.bytes) throw IOException("not the expected file: ${part.name}")
                    val target = File(temp, part.name)
                    FileOutputStream(target).use { out ->
                        val buf = ByteArray(1 shl 17)
                        var left = part.bytes
                        while (left > 0) {
                            if (!keepGoing()) return false
                            val n = tar.read(buf, 0, minOf(buf.size.toLong(), left).toInt())
                            if (n < 0) throw IOException("cut short: ${part.name}")
                            out.write(buf, 0, n)
                            left -= n
                            written += n
                            onProgress(written)
                        }
                        out.fd.sync()
                    }
                    if (ModelDownload.sha256(target) != part.sha256) throw IOException("changed file: ${part.name}")
                    wanted.remove(entry.name)
                }
            }
            if (wanted.isNotEmpty()) throw IOException("missing: ${wanted.keys}")
            into.deleteRecursively()
            if (!temp.renameTo(into)) throw IOException("cannot move into place")
            return true
        } finally { temp.deleteRecursively() }
    }
}
