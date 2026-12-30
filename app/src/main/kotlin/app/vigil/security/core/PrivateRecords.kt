package app.vigil.security.core

import java.io.File
import java.nio.file.Files
import java.nio.file.StandardCopyOption

/** Replace a legacy JSON file only after decoding and verifying its sealed replacement. */
internal class PrivateRecords(private val file: File) {
    private val alias = "vigil_records_" + file.name
    private val header = "VIGIL1\n".toByteArray()
    private var writable = false
    @Volatile var error = false
        private set

    @Synchronized fun <T> read(decode: (String) -> T): T? {
        writable = false
        error = true
        if (!file.exists()) {
            writable = true
            error = false
            return null
        }
        val bytes = file.readBytes()
        val encrypted = bytes.size >= header.size && header.indices.all { bytes[it] == header[it] }
        val plain = if (encrypted) KeystoreCrypto.open(alias, bytes.copyOfRange(header.size, bytes.size)) else bytes
        try {
            val result = decode(plain.decodeToString(throwOnInvalidSequence = true))
            if (!encrypted) replace(plain)
            writable = true
            error = false
            return result
        } finally { plain.fill(0) }
    }

    @Synchronized fun write(text: String) {
        check(writable) { "Record store could not be opened" }
        error = true
        val plain = text.toByteArray()
        try { replace(plain); error = false } finally { plain.fill(0) }
    }

    private fun replace(plain: ByteArray) {
        val blob = KeystoreCrypto.seal(alias, plain)
        val checkBytes = KeystoreCrypto.open(alias, blob)
        try { check(checkBytes.contentEquals(plain)) } finally { checkBytes.fill(0) }
        val tmp = File.createTempFile("sealed-", ".tmp", file.parentFile)
        try {
            tmp.outputStream().use { it.write(header); it.write(blob); it.fd.sync() }
            Files.move(tmp.toPath(), file.toPath(), StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING)
        } finally { tmp.delete() }
    }
}
