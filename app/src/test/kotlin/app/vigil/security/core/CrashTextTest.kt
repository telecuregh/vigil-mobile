package app.vigil.security.core

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class CrashTextTest {
    @Test fun personalThingsAreTakenOut() {
        val r = CrashText.redact("bad row for jane.doe@example.com at https://bank.example/reset?t=abc from +1 (876) 555-0199 in /storage/emulated/0/Download/my tax.pdf")
        for (secret in listOf("jane.doe", "bank.example", "555-0199", "my tax")) assertFalse("$secret stayed: $r", secret in r)
    }

    @Test fun stackFramesStayWhole() {
        val trace = "java.lang.IllegalStateException: mail to a@b.com\n\tat app.vigil.security.core.EventLog.load(EventLog.kt:1234567)"
        val r = CrashText.redactTrace(trace)
        assertTrue("EventLog.kt:1234567" in r)
        assertFalse("a@b.com" in r)
    }

    @Test fun onlyEndsThePersonWouldNoticeRaiseTheDialog() {
        assertTrue(CrashText.worthTelling(CrashText.Exit.NATIVE_CRASH, 400))
        assertTrue(CrashText.worthTelling(CrashText.Exit.NOT_RESPONDING, 400))
        assertTrue(CrashText.worthTelling(CrashText.Exit.LOW_MEMORY, 100))
        assertFalse(CrashText.worthTelling(CrashText.Exit.LOW_MEMORY, 400))
        assertFalse(CrashText.worthTelling(CrashText.Exit.ORDINARY, 100))
    }

    @Test fun anrKeepsTheMainThreadAndVigilsThreads() {
        val dump = "----- pid 1 -----\n\n\"main\" prio=5 tid=1 Blocked\n  at app.vigil.security.VigilApp.onCreate(VigilApp.kt:30)\n\n\"other\" prio=5 tid=2\n  at java.lang.Object.wait(Native method)\n\n\"vigil-events\" tid=3\n  at app.vigil.security.core.EventLog.load(EventLog.kt:60)"
        val r = CrashText.anr(dump)
        assertTrue("VigilApp.onCreate" in r && "EventLog.load" in r)
        assertFalse("Object.wait" in r)
    }

    // A small writer for the protocol buffer Android hands over.
    private fun varint(v: Long): ByteArray { var x = v; val out = ArrayList<Byte>(); while (true) { if (x and 0x7f.toLong().inv() == 0L) { out += x.toByte(); return out.toByteArray() }; out += ((x and 0x7f) or 0x80).toByte(); x = x ushr 7 } }
    private fun num(field: Int, v: Long) = varint((field shl 3).toLong()) + varint(v)
    private fun msg(field: Int, b: ByteArray) = varint(((field shl 3) or 2).toLong()) + varint(b.size.toLong()) + b
    private fun str(field: Int, s: String) = msg(field, s.toByteArray())

    @Test fun nativeCrashRecordGivesSignalMessageAndStackOnly() {
        val frame = num(1, 0x1a2b) + str(4, "Java_ai_onnxruntime_OnnxRuntime_run") + str(6, "/data/app/x/lib/arm64/libonnxruntime4j_jni.so")
        val thread = num(1, 77) + str(2, "vigil-voice") + msg(4, frame)
        val record = num(6, 77) + msg(10, str(2, "SIGABRT") + str(4, "SI_TKILL")) + str(14, "JNI DETECTED ERROR: mid == null") +
            msg(16, num(1, 77) + msg(2, thread)) + str(18, "log buffer with a private message")
        val r = CrashText.tombstone(record)
        for (wanted in listOf("SIGABRT", "mid == null", "vigil-voice", "libonnxruntime4j_jni.so pc 1a2b Java_ai_onnxruntime")) assertTrue("$wanted missing: $r", wanted in r)
        assertFalse("private message" in r)
    }

    @Test fun brokenRecordDoesNotThrow() {
        assertEquals("", CrashText.tombstone(byteArrayOf()))
        CrashText.tombstone(ByteArray(200) { (it * 37).toByte() })
    }
}
