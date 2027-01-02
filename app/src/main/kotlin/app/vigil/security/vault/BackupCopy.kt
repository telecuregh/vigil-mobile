package app.vigil.security.vault

import java.io.File
import java.io.InputStream
import java.io.OutputStream
import java.security.MessageDigest

/**
 * Puts a finished backup at the place the person chose, which may be an older backup they agreed to replace. What was there is
 * kept in [put]'s `old` until the new one has been read back and is right, and goes back if it is not. No Android, so it is tested.
 */
internal object BackupCopy {
    interface Place {
        /** Null or an exception when it can't be read. */
        fun input(): InputStream?
        /** As the place itself tells it, or null. */
        fun size(): Long?
        /** Empties the place and writes from the start. */
        fun output(): OutputStream
        fun delete()
    }
    enum class End {
        SAVED,
        /** Written, but this place can't be read, so nobody knows whether it is whole. */
        UNCHECKED,
        /** Nothing was there before, and nothing is there now. */
        FAILED,
        /** The older file is back as it was. */
        OLD_KEPT,
        /** The write failed, and what was there before is, or may be, damaged. */
        OLD_DAMAGED,
        /** The older file could not be set aside, so it was not touched. */
        NO_ROOM,
    }

    private class Print(val size: Long, val hash: ByteArray) { fun same(o: Print) = size == o.size && hash.contentEquals(o.hash) }
    private class TooLarge : Exception()

    private fun copy(from: InputStream, to: OutputStream?, most: Long = Long.MAX_VALUE): Print {
        val md = MessageDigest.getInstance("SHA-256"); val buf = ByteArray(64 * 1024); var n = 0L
        while (true) { val k = from.read(buf); if (k < 0) break; n += k; if (n > most) throw TooLarge(); md.update(buf, 0, k); to?.write(buf, 0, k) }
        to?.flush()
        return Print(n, md.digest())
    }
    /** Null when the place can't be read. */
    private fun look(p: Place): Print? = try { p.input()?.use { copy(it, null) } } catch (_: Exception) { null }
    private fun write(from: File, p: Place) = p.output().use { o -> from.inputStream().use { copy(it, o) } }

    /** [room]: how many bytes [old] may take on this phone. */
    fun put(new: File, p: Place, old: File, room: Long): End {
        val want = new.inputStream().use { copy(it, null) }
        try {
            // Set aside first. A place that can't be read may still hold something: then nothing there is ever deleted.
            val input = try { p.input() } catch (_: Exception) { null }
            var aside = false
            val before = if (input == null) null else input.use { i ->
                try { old.outputStream().use { copy(i, object : OutputStream() {
                    override fun write(b: Int) { aside = true; try { it.write(b) } catch (_: java.io.IOException) { throw TooLarge() } }
                    override fun write(b: ByteArray, off: Int, len: Int) { aside = true; try { it.write(b, off, len) } catch (_: java.io.IOException) { throw TooLarge() } }
                }, room) } }
                catch (_: TooLarge) { return End.NO_ROOM }
                // It began to read and then stopped, so something is there that can't be kept safe.
                catch (_: Exception) { if (aside) return End.NO_ROOM else null }
            }
            // It says it holds something but does not let go of it: then it can't be kept safe either.
            if (before == null && (try { p.size() } catch (_: Exception) { null } ?: 0L) > 0L) return End.NO_ROOM
            val ok = try {
                write(new, p)
                val now = look(p) ?: return End.UNCHECKED
                now.same(want)
            } catch (_: Exception) { false }
            if (ok) return End.SAVED
            if (before == null) return End.OLD_DAMAGED
            if (before.size == 0L) { try { p.delete() } catch (_: Exception) { }; return End.FAILED }
            try { write(old, p) } catch (_: Exception) { }
            return if (look(p)?.same(before) == true) End.OLD_KEPT else End.OLD_DAMAGED   // also right when the place refused every write and nothing changed
        } finally { old.delete() }
    }
}

/**
 * What a backup with files can bring to a vault. Items that are already there are never replaced, but their files can come
 * back: one the item still names and that is gone or damaged here is mended without a question; one the item no longer names may
 * have been removed on purpose, so the person is asked.
 */
internal class RestorePlan(mine: List<VaultItem>, theirs: List<VaultItem>) {
    enum class Use { NEW, MEND, ASK, NONE }
    private val here = mine.associateBy { it.id }
    val named: Set<String> = mine.flatMapTo(HashSet()) { VaultVersions.attachments(it) }
    /** Files of the items that will be added. */
    val added: Set<String> = theirs.filter { it.id !in here }.flatMapTo(HashSet()) { VaultVersions.attachments(it) }
    /** Item to the files it had in the backup and has not here. */
    val offers: Map<String, List<String>> = theirs.filter { it.id in here }.associate { t -> t.id to t.attachments.filter { it !in named }.distinct() }.filterValues { it.isNotEmpty() }
    private val offered = offers.values.flatten().toSet()
    fun use(file: String): Use = when (file) { in named -> Use.MEND; in added -> Use.NEW; in offered -> Use.ASK; else -> Use.NONE }
}

/** What the person is told. */
internal object BackupWords {
    fun saved(end: BackupCopy.End, about: String): String = when (end) {
        BackupCopy.End.SAVED -> {
            val (files, left) = about.split(',').mapNotNull { it.toIntOrNull() }.let { if (it.size == 2) it[0] to it[1] else -1 to 0 }
            when { files < 0 -> "Encrypted backup saved without attached files. You need your master password to restore it."
                left > 0 -> "Encrypted backup saved. Files in it: $files. Files that could not be read on this phone and are not in it: $left."
                else -> "Encrypted backup saved. Files in it: $files. You need your master password to restore it." }
        }
        BackupCopy.End.UNCHECKED -> "The backup was written, but ShieldLark could not read it back to check it. Keep any older backup, and save this one to another place too."
        BackupCopy.End.FAILED -> "The backup could not be saved there. Nothing in your vault has changed. Choose another place."
        BackupCopy.End.OLD_KEPT -> "The backup could not be saved there. The older file you chose to replace is back as it was. Choose another place."
        BackupCopy.End.OLD_DAMAGED -> "The backup could not be saved completely. If the file you chose held something before, it may be damaged now, so do not rely on it. Save the backup to another place now."
        BackupCopy.End.NO_ROOM -> "ShieldLark could not keep a copy of the file you chose to replace, so it did not touch it. Save the backup under a new name."
    }

    fun opened(r: VaultStore.Imported, restored: Boolean, putBack: Boolean): String = listOfNotNull(
        if (putBack) null else if (restored) "Vault restored. Items: ${r.items}." else if (r.items > 0) "Items added: ${r.items}." else if (r.back == 0 && r.offered == 0) "Nothing new to import. Your vault already has every item in this backup." else "Your vault already has every item in this backup.",
        if (r.back > 0) "Files put back: ${r.back}." else if (putBack) "No files were put back." else null,
        if (r.lost > 0) "Files that are not in this backup or could not be read: ${r.lost}. The items are there without them. If you have a backup with files, import it too: it can put them back." else null,
    ).joinToString("\n\n")
}
