package app.vigil.security.deepfakeshield

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayOutputStream
import java.io.DataOutputStream
import java.util.Random

class ReencodeHistoryTest {
    // ── a tiny MP4 writer ────────────────────────────────────────────────────────────────────
    private fun box(type: String, vararg parts: ByteArray): ByteArray {
        val body = ByteArrayOutputStream().also { o -> parts.forEach { o.write(it) } }.toByteArray()
        val out = ByteArrayOutputStream(); val d = DataOutputStream(out)
        d.writeInt(8 + body.size); d.write(type.toByteArray(Charsets.ISO_8859_1)); d.write(body)
        return out.toByteArray()
    }
    private fun bytes(f: DataOutputStream.() -> Unit): ByteArray = ByteArrayOutputStream().also { DataOutputStream(it).f() }.toByteArray()
    private fun fourcc(s: String) = s.toByteArray(Charsets.ISO_8859_1)

    private fun hdlr(kind: String, name: String) = box("hdlr", bytes { writeInt(0); writeInt(0); write(fourcc(kind)); write(ByteArray(12)); write(name.toByteArray()); writeByte(0) })
    private fun mdhd(created: Long, modified: Long, scale: Int, dur: Int) = box("mdhd", bytes { writeInt(0); writeInt(created.toInt()); writeInt(modified.toInt()); writeInt(scale); writeInt(dur); writeInt(0) })
    private fun videoEntry(w: Int, h: Int, compressor: String) = box("stsd", bytes {
        writeInt(0); writeInt(1)
        writeInt(86); write(fourcc("avc1")); write(ByteArray(6)); writeShort(1)
        write(ByteArray(16)); writeShort(w); writeShort(h); writeInt(0x480000); writeInt(0x480000); writeInt(0); writeShort(1)
        val c = ByteArray(32); c[0] = compressor.length.toByte(); compressor.toByteArray().copyInto(c, 1); write(c)
        writeShort(24); writeShort(-1)
    })
    private fun audioEntry(ch: Int, rate: Int) = box("stsd", bytes {
        writeInt(0); writeInt(1)
        writeInt(36); write(fourcc("mp4a")); write(ByteArray(6)); writeShort(1)
        write(ByteArray(8)); writeShort(ch); writeShort(16); writeShort(0); writeShort(0); writeShort(rate); writeShort(0)
    })
    private fun stts(count: Int, delta: Int) = box("stts", bytes { writeInt(0); writeInt(1); writeInt(count); writeInt(delta) })
    private fun stsz(count: Int, size: Int) = box("stsz", bytes { writeInt(0); writeInt(size); writeInt(count) })
    private fun stco(off: Long) = box("stco", bytes { writeInt(0); writeInt(1); writeInt(off.toInt()) })

    private fun track(handler: String, hName: String, entry: ByteArray, created: Long, modified: Long, scale: Int, dur: Int, count: Int, delta: Int, sampleSize: Int, chunk: Long, extra: ByteArray = ByteArray(0)) =
        box("trak", box("mdia", mdhd(created, modified, scale, dur), hdlr(handler, hName), box("minf", box("stbl", entry, stts(count, delta), stsz(count, sampleSize), stco(chunk), extra))))

    private fun ilstTag(tag: ByteArray, text: String) = box(String(tag, Charsets.ISO_8859_1), box("data", bytes { writeInt(1); writeInt(0); write(text.toByteArray()) }))
    private fun udta(encoder: String?) = if (encoder == null) ByteArray(0) else box("udta", box("meta", bytes { writeInt(0) }, hdlr("mdir", ""), box("ilst", ilstTag(byteArrayOf(0xA9.toByte(), 't'.code.toByte(), 'o'.code.toByte(), 'o'.code.toByte()), encoder))))

    private class Spec(
        val sei: String = "", val encoder: String? = null,
        val created: Long = 3_800_000_000L, val modified: Long = 3_800_000_000L,
        val vHandler: String = "VideoHandle", val aHandler: String = "SoundHandle",
        val fps: Double = 30.0, val frames: Int = 300, val frameBytes: Int = 40_000,
        val w: Int = 1920, val h: Int = 1080, val compressor: String = "",
        val audioSeconds: Double = 10.0, val audioRate: Int = 48000, val audioCh: Int = 2, val withAudio: Boolean = true,
        val moovFirst: Boolean = false,
    )

    private fun mp4(s: Spec): ByteArray {
        val ftyp = box("ftyp", fourcc("isom"), bytes { writeInt(0) }, fourcc("isom"))
        val firstSample = (s.sei).toByteArray() + ByteArray(64)
        val mdat = box("mdat", firstSample, ByteArray(256))
        val scale = 30000
        val delta = (scale / s.fps).toInt()
        val vdur = delta * s.frames
        fun moov(mdatStart: Long): ByteArray {
            val v = track("vide", s.vHandler, videoEntry(s.w, s.h, s.compressor), s.created, s.modified, scale, vdur, s.frames, delta, s.frameBytes, mdatStart + 8)
            val a = if (s.withAudio) track("soun", s.aHandler, audioEntry(s.audioCh, s.audioRate), s.created, s.modified, 48000, (s.audioSeconds * 48000).toInt(), 470, 1024, 300, mdatStart + 8) else ByteArray(0)
            val mvhd = box("mvhd", bytes { writeInt(0); writeInt(s.created.toInt()); writeInt(s.modified.toInt()); writeInt(1000); writeInt(10_000); writeInt(0x10000); writeShort(0x100); write(ByteArray(70)) })
            return box("moov", mvhd, v, a, udta(s.encoder))
        }
        return if (s.moovFirst) { val m = moov(0); val m2 = moov(ftyp.size.toLong() + m.size); ftyp + m2 + mdat } else ftyp + mdat + moov(ftyp.size.toLong())
    }

    private fun report(s: Spec, grid: String? = null) = ReencodeHistory.assess(ReencodeHistory.parse(ArraySource(mp4(s))), grid)

    // ── tests ────────────────────────────────────────────────────────────────────────────────

    @Test fun parserReadsTracksAndTags() {
        val info = ReencodeHistory.parse(ArraySource(mp4(Spec(encoder = "Lavf58.76.100", w = 1280, h = 720, audioCh = 1, audioRate = 24000))))
        assertTrue(info.ok)
        assertEquals("isom", info.brand)
        assertEquals(2, info.tracks.size)
        assertEquals(1280, info.video!!.width); assertEquals(720, info.video!!.height)
        assertEquals(1, info.audio!!.channels); assertEquals(24000, info.audio!!.sampleRate)
        assertEquals("avc1", info.video!!.codec)
        assertTrue(info.encoderTags.any { it.startsWith("Lavf") })
        assertFalse(info.moovBeforeMdat)
    }

    @Test fun cameraLikeFileHasNoSigns() {
        val r = report(Spec())
        assertEquals(ReencodeHistory.Level.NONE_FOUND, r.level)
        assertTrue(r.signs.isEmpty())
    }

    @Test fun softwareEncoderBannerAndEditorNameAreLikelyReencoded() {
        val r = report(Spec(sei = "x264 - core 164 r3095 - H.264/MPEG-4 AVC codec - options: cabac=1 crf=23.0", encoder = "Lavf58.76.100", vHandler = "VideoHandler", aHandler = "SoundHandler"))
        assertEquals(ReencodeHistory.Level.LIKELY, r.level)
        assertTrue(r.signs.any { "x264" in it && "CRF" in it })
        assertTrue(r.signs.any { "Lavf" in it })
    }

    @Test fun ffmpegDefaultHandlerNamesAloneAreOneSign() {
        val r = report(Spec(vHandler = "VideoHandler", aHandler = "SoundHandler"))
        assertEquals(ReencodeHistory.Level.SOME, r.level)
        assertEquals(1, r.signs.size)
    }

    @Test fun blankTimestampsAreASign() {
        val r = report(Spec(created = 0, modified = 0))
        assertTrue(r.signs.any { "blank" in it })
    }

    @Test fun savedLongAfterCreationIsASign() {
        val r = report(Spec(created = 3_800_000_000L, modified = 3_800_000_000L + 7200))
        assertTrue(r.signs.any { "saved again" in it })
    }

    @Test fun nonStandardFrameRateIsASign() {
        assertTrue(report(Spec(fps = 29.0)).signs.any { "frame rate" in it })
        assertTrue(report(Spec(fps = 30.0)).signs.none { "frame rate" in it })
        assertTrue(report(Spec(fps = 29.97)).signs.none { "frame rate" in it })
    }

    @Test fun veryHardCompressionIsASign() {
        assertTrue(report(Spec(frameBytes = 1500)).signs.any { "compressed very hard" in it })
        assertTrue(report(Spec(frameBytes = 40_000)).signs.none { "compressed very hard" in it })
    }

    @Test fun soundThatDoesNotMatchThePictureLengthIsReported() {
        val r = report(Spec(audioSeconds = 8.0))
        assertTrue(r.avFacts.any { "shorter than the picture" in it })
        assertTrue(report(Spec(audioSeconds = 10.0)).avFacts.none { "shorter" in it || "longer" in it })
    }

    @Test fun monoSpeechRateSoundIsNotedAsAHintOnly() {
        val r = report(Spec(audioRate = 24000, audioCh = 1))
        assertTrue(r.avFacts.any { "speech-synthesis" in it && "hint" in it })
        assertTrue(report(Spec(audioRate = 48000, audioCh = 2)).avFacts.none { "speech-synthesis" in it })
    }

    @Test fun videoWithNoSoundSaysSo() {
        assertTrue(report(Spec(withAudio = false)).avFacts.any { "no sound track" in it })
    }

    @Test fun indexBeforeDataStillParses() {
        val info = ReencodeHistory.parse(ArraySource(mp4(Spec(moovFirst = true))))
        assertTrue(info.ok); assertTrue(info.moovBeforeMdat); assertEquals(2, info.tracks.size)
    }

    @Test fun softwareBannerIsFoundAtTheFirstSampleEvenWhenIndexIsFirst() {
        val info = ReencodeHistory.parse(ArraySource(mp4(Spec(sei = "x264 - core 157 options: crf=20", moovFirst = true))))
        assertTrue(info.encoderStrings.any { it.startsWith("x264") })
    }

    @Test fun nonVideoAndTruncatedFilesAreUnreadableNotCrashes() {
        assertEquals(ReencodeHistory.Level.UNREADABLE, ReencodeHistory.assess(ReencodeHistory.parse(ArraySource(ByteArray(2000) { 7 }))).level)
        assertEquals(ReencodeHistory.Level.UNREADABLE, ReencodeHistory.assess(ReencodeHistory.parse(ArraySource(ByteArray(0)))).level)
        val whole = mp4(Spec())
        val cut = ReencodeHistory.parse(ArraySource(whole.copyOf(whole.size / 2)))   // must not throw
        assertNotNull(cut)
    }

    @Test fun gridFindingCountsAsAStrongSign() {
        val r = report(Spec(), grid = "The compression block grid is offset.")
        assertEquals(ReencodeHistory.Level.SOME, r.level)          // one 2-point sign alone is SOME, not LIKELY
        assertTrue(r.signs.any { "block grid" in it })
    }

    // ── block grid ───────────────────────────────────────────────────────────────────────────

    /** A picture made of 8x8 blocks with slightly different flat levels, like heavily compressed video, then cropped by [cropX], [cropY]. */
    private fun blocky(w: Int, h: Int, cropX: Int, cropY: Int, seed: Long, blockStrength: Int = 12): IntArray {
        val r = Random(seed)
        val bw = (w + cropX + 7) / 8 + 1; val bh = (h + cropY + 7) / 8 + 1
        val level = Array(bh) { IntArray(bw) { 128 + r.nextInt(2 * blockStrength + 1) - blockStrength } }
        return IntArray(w * h) { i ->
            val x = i % w + cropX; val y = i / w + cropY
            (level[y / 8][x / 8] + r.nextInt(3) - 1).coerceIn(0, 255)
        }
    }

    @Test fun uncroppedBlockGridSitsOnTheCorner() {
        val g = ReencodeHistory.blockGrid(blocky(256, 192, 0, 0, 1), 256, 192)
        assertEquals(0, g.xOffset); assertEquals(0, g.yOffset)
        assertNull(ReencodeHistory.gridNote(listOf(g, g, g)))
    }

    @Test fun croppedBlockGridIsOffsetFromTheCorner() {
        val g = ReencodeHistory.blockGrid(blocky(256, 192, 3, 5, 2), 256, 192)
        assertEquals((8 - 3) % 8, g.xOffset); assertEquals((8 - 5) % 8, g.yOffset)
        assertNotNull(ReencodeHistory.gridNote(listOf(g, g, g)))
    }

    @Test fun pictureWithoutBlockingHasNoGrid() {
        val r = Random(3)
        val noise = IntArray(256 * 192) { 128 + r.nextInt(41) - 20 }
        val g = ReencodeHistory.blockGrid(noise, 256, 192)
        assertNull(g.xOffset); assertNull(g.yOffset)
    }

    @Test fun oneOffFrameDoesNotTriggerTheGridNote() {
        val shifted = ReencodeHistory.Grid(5, 2.0, 5, 2.0); val ok = ReencodeHistory.Grid(0, 2.0, 0, 2.0)
        assertNull(ReencodeHistory.gridNote(listOf(shifted, ok, ok)))
        assertNotNull(ReencodeHistory.gridNote(listOf(shifted, shifted, ok)))
    }
}
