package app.vigil.security.knowledge

import kotlinx.serialization.encodeToString
import java.io.File
import java.nio.file.Files
import java.nio.file.StandardCopyOption

/** Where the knowledge in use came from. */
enum class PackSource { SEED, DOWNLOADED, PREVIOUS }

/**
 * The knowledge in use right now: the seed pack overlaid by the newest verified download, with the search index and
 * the compiled wording patterns built once so questions and screening never rebuild them.
 */
class ActiveKnowledge(
    val pack: KnowledgePack,
    /** 0 while only the built-in seed is in use, otherwise the version of the downloaded pack. */
    val version: Int,
    val issuedAt: Long,
    val source: PackSource,
    /** SHA-256 of the downloaded pack's bytes ("" for the seed). The server uses it as the ETag. */
    val sha256: String,
    /** Plain words about a saved update that could not be used, or null when all is well. */
    val note: String?,
) {
    val search: KnowledgeSearch = KnowledgeSearch(pack.playbooks)
    val patterns: PackPatterns = PackPatterns.compile(pack.patterns)

    companion object { val EMPTY = ActiveKnowledge(KnowledgePack(), 0, 0, PackSource.SEED, "", null) }
}

/** How the seed and a downloaded pack become one. */
object PackMerge {
    /**
     * The download is laid over the seed. An item with the same id replaces the seed's (so the server can correct a
     * built-in playbook), and seed items the download does not mention stay, so a small update never removes the
     * knowledge the app shipped with. Totals stay inside [PackLimits], with the download taking priority.
     */
    fun overlay(seed: KnowledgePack?, downloaded: KnowledgePack?): KnowledgePack {
        if (downloaded == null) return seed ?: KnowledgePack()
        if (seed == null) return downloaded
        val playbookIds = downloaded.playbooks.mapTo(HashSet()) { it.id }
        val patternIds = downloaded.patterns.mapTo(HashSet()) { it.id }
        val indicatorKeys = downloaded.indicators.mapTo(HashSet()) { it.type + "|" + it.value }
        return downloaded.copy(
            playbooks = (downloaded.playbooks + seed.playbooks.filter { it.id !in playbookIds }).take(PackLimits.MAX_PLAYBOOKS),
            patterns = (downloaded.patterns + seed.patterns.filter { it.id !in patternIds }).take(PackLimits.MAX_PATTERNS),
            indicators = (downloaded.indicators + seed.indicators.filter { (it.type + "|" + it.value) !in indicatorKeys }).take(PackLimits.MAX_INDICATORS),
        )
    }
}

/**
 * Keeps downloaded knowledge packs on disk, safely.
 *
 * A pack is stored as one file: the signed manifest on the first line, then the exact pack bytes. One file means the
 * pair can be replaced in a single atomic rename, so a crash can never leave a manifest next to the wrong pack. The
 * previous good pack is kept beside it. Every load verifies the signature, size and hash again: a file that was
 * damaged or tampered with on disk is ignored, and the store falls back to the previous pack and then to the seed.
 *
 * Falling back must not reopen the door to old packs. The newest manifest ever accepted is kept in a file of its own
 * ([MARK]), and a pack older than that is refused even when the pack in use is older still. What is kept is the signed
 * manifest, not a bare number, so a damaged mark can't pose as a high version and block updates.
 *
 * Pure Kotlin (files only), so the fallbacks are unit-tested.
 */
class PackStore(
    private val dir: File,
    private val verifier: PackVerifier,
    /** The seed pack's bytes from the app's assets, or null if they cannot be read. */
    private val seed: () -> ByteArray?,
) {
    private val current = File(dir, CURRENT)
    private val previous = File(dir, PREVIOUS)
    private val mark = File(dir, MARK)
    @Volatile private var active: ActiveKnowledge? = null

    /** The knowledge in use, loaded on first call. */
    fun active(): ActiveKnowledge = active ?: load()

    /** Reads the seed and the newest usable download. Never throws: with nothing readable the result is empty. */
    @Synchronized fun load(): ActiveKnowledge {
        val seedPack = runCatching { seed() }.getOrNull()?.let { (PackVerifier.checkSeed(it) as? PackCheck.Accepted)?.pack }
        var note: String? = if (seedPack == null) "The built-in knowledge could not be read." else null
        var chosen: Stored? = null
        var source = PackSource.SEED
        val fromCurrent = read(current)
        if (fromCurrent != null) { chosen = fromCurrent; source = PackSource.DOWNLOADED }
        else {
            val damaged = current.exists()
            val fromPrevious = read(previous)
            if (fromPrevious != null) {
                chosen = fromPrevious
                source = PackSource.PREVIOUS
                if (damaged) note = "The last knowledge update was damaged on this phone, so ShieldLark went back to the one before it."
            } else if (damaged || previous.exists()) {
                note = "A saved knowledge update was damaged, so ShieldLark is using its built-in knowledge until the next update."
            }
        }
        val merged = PackMerge.overlay(seedPack, chosen?.pack)
        return ActiveKnowledge(merged, chosen?.manifest?.version ?: 0, chosen?.manifest?.issuedAt ?: (seedPack?.issuedAt ?: 0), source,
            chosen?.manifest?.sha256.orEmpty(), note).also { active = it }
    }

    /**
     * Verifies [packBytes] against [manifest] and, only if everything checks out, makes it the pack in use. The pack
     * that was in use is kept as the previous one. On any refusal nothing on disk or in memory changes.
     */
    @Synchronized fun install(manifest: PackManifest, packBytes: ByteArray): PackCheck {
        val now = active()
        val check = verifier.checkPack(manifest, packBytes, now.version)
        if (check !is PackCheck.Accepted) return check
        tooOld(manifest)?.let { return it }
        return try {
            dir.mkdirs()
            // The mark goes first: if the phone stops in between, the same pack can still be installed again.
            saveMark(manifest)
            val incoming = File(dir, "$CURRENT.tmp")
            incoming.outputStream().use { out ->
                out.write(PackVerifier.json.encodeToString(manifest).toByteArray(Charsets.UTF_8))
                out.write('\n'.code)
                out.write(packBytes)
                out.fd.sync()
            }
            // Keep the pack in use as "previous" first, so there is always a good file to fall back to.
            if (read(current) != null) {
                val keep = File(dir, "$PREVIOUS.tmp")
                Files.copy(current.toPath(), keep.toPath(), StandardCopyOption.REPLACE_EXISTING)
                move(keep, previous)
            }
            move(incoming, current)
            load()
            check
        } catch (t: Exception) {
            File(dir, "$CURRENT.tmp").delete()
            File(dir, "$PREVIOUS.tmp").delete()
            File(dir, "$MARK.tmp").delete()
            PackCheck.Refused(Refusal.UNREADABLE, "could not save: ${t.javaClass.simpleName}")
        }
    }

    /**
     * Refuses a signed pack that is older than the newest one this phone ever accepted, whatever happened to the files
     * since. The newest one itself may be installed again, which is how a damaged file is repaired. Null means go ahead.
     */
    @Synchronized fun tooOld(manifest: PackManifest): PackCheck.Refused? {
        val newest = newestAccepted() ?: return null
        if (manifest.version > newest.version || (manifest.version == newest.version && manifest.sha256 == newest.sha256)) return null
        return PackCheck.Refused(Refusal.NOT_NEWER, "version ${manifest.version}, already had ${newest.version}")
    }

    /** From the mark, and from the stored packs: a manifest line can be whole and signed while the pack after it is damaged. */
    private fun newestAccepted(): PackManifest? = listOf(mark, current, previous).mapNotNull(::signedManifest).maxByOrNull { it.version }

    private fun signedManifest(file: File): PackManifest? = runCatching {
        if (!file.isFile) return null
        val head = file.inputStream().use { input ->
            val buffer = ByteArray(PackVerifier.MAX_MANIFEST_BYTES + 1); var n = 0
            while (n < buffer.size) { val r = input.read(buffer, n, buffer.size - n); if (r < 0) break; n += r }
            buffer.copyOf(n)
        }
        val split = head.indexOf('\n'.code.toByte())
        verifier.parseManifest(if (split >= 0) head.copyOf(split) else head)?.takeIf(verifier::isSigned)
    }.getOrNull()

    private fun saveMark(manifest: PackManifest) {
        val tmp = File(dir, "$MARK.tmp")
        tmp.outputStream().use { out ->
            out.write(PackVerifier.json.encodeToString(manifest).toByteArray(Charsets.UTF_8))
            out.fd.sync()
        }
        move(tmp, mark)
    }

    private class Stored(val manifest: PackManifest, val pack: KnowledgePack)

    private fun read(file: File): Stored? = runCatching {
        if (!file.isFile || file.length() > PackLimits.MAX_BYTES + PackVerifier.MAX_MANIFEST_BYTES + 1) return null
        val bytes = file.readBytes()
        val split = bytes.indexOf('\n'.code.toByte())
        if (split <= 0 || split > PackVerifier.MAX_MANIFEST_BYTES) return null
        val manifest = verifier.parseManifest(bytes.copyOfRange(0, split)) ?: return null
        val accepted = verifier.recheckStored(manifest, bytes.copyOfRange(split + 1, bytes.size)) as? PackCheck.Accepted ?: return null
        Stored(accepted.manifest, accepted.pack)
    }.getOrNull()

    private fun move(from: File, to: File) {
        try {
            Files.move(from.toPath(), to.toPath(), StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING)
        } catch (_: java.nio.file.AtomicMoveNotSupportedException) {
            Files.move(from.toPath(), to.toPath(), StandardCopyOption.REPLACE_EXISTING)
        }
    }

    companion object {
        const val CURRENT = "pack.vkp"
        const val PREVIOUS = "pack.previous.vkp"
        /** The signed manifest of the newest pack ever accepted. */
        const val MARK = "pack.newest"
    }
}
