package app.vigil.security.vault

import java.io.File

/**
 * Moves the attachment files to a new key when the master password changes. The new copies wait in a folder of their own,
 * so a name the person chose ("notes.new") can never be mistaken for one of them, and an interrupted change can be
 * finished or undone at the next unlock. No Android here, so it is unit tested.
 */
internal object AttachmentRekey {
    class Staged(val original: File, val copy: File)
    /** Files that items name and that cannot be opened. Nothing was changed. */
    class Unreadable(val ids: Set<String>) : Exception("Attached files that cannot be opened: ${ids.size}")

    /**
     * Writes a copy of every attachment sealed with the new key into [stageDir]. [named]: the files the vault's items mention. One of
     * those that can't be read stops everything with [Unreadable], before anything has changed, unless it is in [accepted]. A file no item
     * mentions was cut off while it was being attached, or left by an older version: it is nobody's, so it cannot block the change.
     */
    fun stage(attDir: File, stageDir: File, named: Set<String>, accepted: Set<String>, open: (ByteArray) -> ByteArray, seal: (ByteArray) -> ByteArray): List<Staged> {
        stageDir.deleteRecursively()
        val files = attDir.listFiles().orEmpty().filter { it.isFile }
        if (files.isEmpty()) return emptyList()
        check(stageDir.mkdirs() || stageDir.isDirectory) { "No room to re-encrypt attachments" }
        val unreadable = HashSet<String>()
        val staged = files.mapNotNull { f ->
            // Only a file that does not open is damaged. Too little memory or a read error is a reason to stop.
            val plain = try { open(f.readBytes()) } catch (e: java.security.GeneralSecurityException) { null } catch (e: IllegalArgumentException) { null }
            if (plain == null) { if (f.name in named && f.name !in accepted) unreadable += f.name; return@mapNotNull null }
            val copy = File(stageDir, f.name)
            copy.writeBytes(seal(plain)); plain.fill(0)
            Staged(f, copy)
        }
        if (unreadable.isNotEmpty()) { stageDir.deleteRecursively(); throw Unreadable(unreadable) }
        return staged
    }

    /** The vault file uses the new key now: put the new copies in place. One that can't be moved stays staged for [recover]. */
    fun promote(staged: List<Staged>, stageDir: File) {
        staged.forEach { move(it.copy, it.original) }
        if (stageDir.list().isNullOrEmpty()) stageDir.delete()
    }

    /**
     * At unlock, after a password change that did not finish. Copies the current key opens belong in place; if it opens
     * none, the change never happened and the originals are still right.
     */
    fun recover(attDir: File, stageDir: File, open: (ByteArray) -> ByteArray) {
        for (copy in stageDir.listFiles().orEmpty()) {
            if (runCatching { open(copy.readBytes()).fill(0) }.isFailure) copy.delete()
            else move(copy, File(attDir, copy.name))
        }
        if (stageDir.list().isNullOrEmpty()) stageDir.delete()
    }

    private fun move(from: File, to: File) {
        runCatching { java.nio.file.Files.move(from.toPath(), to.toPath(), java.nio.file.StandardCopyOption.REPLACE_EXISTING) }
    }
}
