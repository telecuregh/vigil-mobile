package app.vigil.security.ai

import java.io.File
import java.net.InetAddress
import java.net.ServerSocket
import java.security.MessageDigest
import org.junit.After
import org.junit.Assert.*
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

/** Against a real web server on this computer. */
class ModelDownloadTest {
    @get:Rule val folder = TemporaryFolder()
    private val bytes = ByteArray(400_000) { (it % 251).toByte() }
    private val model = AiModels.FAST.copy(file = "m.bin", bytes = bytes.size.toLong(), workBytes = 0,
        sha256 = MessageDigest.getInstance("SHA-256").digest(bytes).joinToString("") { "%02x".format(it) })
    private lateinit var server: ServerSocket
    private var serve = bytes
    private var status = 200
    private val ranges = java.util.Collections.synchronizedList(ArrayList<String?>())

    // Android's unit test classpath has no com.sun.net.httpserver, so the few lines of HTTP needed here are written out.
    @Before fun start() {
        server = ServerSocket(0, 10, InetAddress.getByName("127.0.0.1"))
        Thread {
            while (!server.isClosed) runCatching {
                server.accept().use { socket ->
                    val input = socket.getInputStream().bufferedReader()
                    val headers = generateSequence { input.readLine() }.takeWhile { it.isNotEmpty() }.toList()
                    val range = headers.firstOrNull { it.startsWith("Range:", ignoreCase = true) }?.substringAfter(':')?.trim()
                    ranges.add(range)
                    val from = if (status == 200) range?.removePrefix("bytes=")?.removeSuffix("-")?.toInt() ?: 0 else 0
                    val body = if (status == 200) serve.copyOfRange(from, serve.size) else ByteArray(0)
                    val code = if (status != 200) status else if (range != null) 206 else 200
                    val extra = if (code == 206) "Content-Range: bytes $from-${serve.size - 1}/${serve.size}\r\n" else ""
                    socket.getOutputStream().apply {
                        write("HTTP/1.1 $code X\r\nContent-Length: ${body.size}\r\n${extra}Connection: close\r\n\r\n".toByteArray())
                        write(body)
                        flush()
                    }
                }
            }
        }.apply { isDaemon = true }.start()
    }
    @After fun stop() = server.close()

    private fun run(dir: File, free: Long = Long.MAX_VALUE, keepGoing: () -> Boolean = { true }) =
        ModelDownload(dir) { free }.run(model, "http://127.0.0.1:${server.localPort}/m.bin", emptyMap(), keepGoing) { _, _ -> }

    @Test fun aWholeFileArrivesUnderItsRealName() {
        val dir = folder.newFolder()
        assertEquals(ModelDownload.Result.Done, run(dir))
        assertArrayEquals(bytes, File(dir, "m.bin").readBytes())
        assertFalse(File(dir, "m.bin.part").exists())
    }

    @Test fun itGoesOnFromWhatIsAlreadyThere() {
        val dir = folder.newFolder()
        File(dir, "m.bin.part").writeBytes(bytes.copyOf(100_000))
        assertEquals(ModelDownload.Result.Done, run(dir))
        assertEquals("bytes=100000-", ranges.single())
        assertArrayEquals(bytes, File(dir, "m.bin").readBytes())
    }

    @Test fun aChangedFileNeverGetsTheName() {
        serve = bytes.copyOf().also { it[5] = 99 }
        val dir = folder.newFolder()
        assertEquals(ModelDownload.Result.Refused(ModelDownload.Why.WRONG_FILE), run(dir))
        assertFalse(File(dir, "m.bin").exists())
        assertFalse(File(dir, "m.bin.part").exists())
    }

    @Test fun noRoomNoPlanAndStopAreSaidPlainly() {
        assertEquals(ModelDownload.Result.Refused(ModelDownload.Why.NO_SPACE), run(folder.newFolder(), free = 1000))
        status = 402
        assertEquals(ModelDownload.Result.Refused(ModelDownload.Why.PLAN), run(folder.newFolder()))
        assertEquals(ModelDownload.Result.Paused(ModelDownload.Why.STOPPED, 0), run(folder.newFolder(), keepGoing = { false }))
    }
}
