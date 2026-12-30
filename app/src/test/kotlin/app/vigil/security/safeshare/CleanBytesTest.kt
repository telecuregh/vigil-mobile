package app.vigil.security.safeshare

import org.junit.Assert.*
import org.junit.Test
import java.io.ByteArrayOutputStream
import java.util.zip.CRC32

class CleanBytesTest {
    /** A real JPEG and PNG (white, 64 x 48, a black block), and a small JPEG, saved by an ordinary image library. */
    private val jpg = java.util.Base64.getDecoder().decode("/9j/4AAQSkZJRgABAQAAAQABAAD/2wBDAAgGBgcGBQgHBwcJCQgKDBQNDAsLDBkSEw8UHRofHh0aHBwgJC4nICIsIxwcKDcpLDAxNDQ0Hyc5PTgyPC4zNDL/2wBDAQkJCQwLDBgNDRgyIRwhMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjL/wAARCAAwAEADASIAAhEBAxEB/8QAHwAAAQUBAQEBAQEAAAAAAAAAAAECAwQFBgcICQoL/8QAtRAAAgEDAwIEAwUFBAQAAAF9AQIDAAQRBRIhMUEGE1FhByJxFDKBkaEII0KxwRVS0fAkM2JyggkKFhcYGRolJicoKSo0NTY3ODk6Q0RFRkdISUpTVFVWV1hZWmNkZWZnaGlqc3R1dnd4eXqDhIWGh4iJipKTlJWWl5iZmqKjpKWmp6ipqrKztLW2t7i5usLDxMXGx8jJytLT1NXW19jZ2uHi4+Tl5ufo6erx8vP09fb3+Pn6/8QAHwEAAwEBAQEBAQEBAQAAAAAAAAECAwQFBgcICQoL/8QAtREAAgECBAQDBAcFBAQAAQJ3AAECAxEEBSExBhJBUQdhcRMiMoEIFEKRobHBCSMzUvAVYnLRChYkNOEl8RcYGRomJygpKjU2Nzg5OkNERUZHSElKU1RVVldYWVpjZGVmZ2hpanN0dXZ3eHl6goOEhYaHiImKkpOUlZaXmJmaoqOkpaanqKmqsrO0tba3uLm6wsPExcbHyMnK0tPU1dbX2Nna4uPk5ebn6Onq8vP09fb3+Pn6/9oADAMBAAIRAxEAPwD3+iivgCgD7/or4AooA+/6K5/wJ/yTzw1/2CrX/wBFLXQUAFFFFABXwBX3/XP/APCCeD/+hU0P/wAF0P8A8TQB8QUV9v8A/CCeD/8AoVND/wDBdD/8TR/wgng//oVND/8ABdD/APE0AHgT/knnhr/sFWv/AKKWugqOCCG1t4re3ijhgiQJHHGoVUUDAAA4AA4xUlABRRRQAUUUUAFFFFABRRRQAUUUUAf/2Q==")
    private val png = java.util.Base64.getDecoder().decode("iVBORw0KGgoAAAANSUhEUgAAAEAAAAAwCAIAAAAuKetIAAAAZ0lEQVR4Xu3XwQmAQAwAQSP23/KJBfhTB2GnghwbCDdrre3P9j8Pf+kBWgW0CmjH3QAz89Rsr56aVkirgFYBrQJaBbQKaBXQKqDNq7+ND7RCWgW0CmgV0CqgVUCrgFYBrQJaBbQKaCdZgQlbnDJncgAAAABJRU5ErkJggg==")
    private val small = java.util.Base64.getDecoder().decode("/9j/4AAQSkZJRgABAQAAAQABAAD/2wBDAAgGBgcGBQgHBwcJCQgKDBQNDAsLDBkSEw8UHRofHh0aHBwgJC4nICIsIxwcKDcpLDAxNDQ0Hyc5PTgyPC4zNDL/2wBDAQkJCQwLDBgNDRgyIRwhMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjL/wAARCAAMABADASIAAhEBAxEB/8QAHwAAAQUBAQEBAQEAAAAAAAAAAAECAwQFBgcICQoL/8QAtRAAAgEDAwIEAwUFBAQAAAF9AQIDAAQRBRIhMUEGE1FhByJxFDKBkaEII0KxwRVS0fAkM2JyggkKFhcYGRolJicoKSo0NTY3ODk6Q0RFRkdISUpTVFVWV1hZWmNkZWZnaGlqc3R1dnd4eXqDhIWGh4iJipKTlJWWl5iZmqKjpKWmp6ipqrKztLW2t7i5usLDxMXGx8jJytLT1NXW19jZ2uHi4+Tl5ufo6erx8vP09fb3+Pn6/8QAHwEAAwEBAQEBAQEBAQAAAAAAAAECAwQFBgcICQoL/8QAtREAAgECBAQDBAcFBAQAAQJ3AAECAxEEBSExBhJBUQdhcRMiMoEIFEKRobHBCSMzUvAVYnLRChYkNOEl8RcYGRomJygpKjU2Nzg5OkNERUZHSElKU1RVVldYWVpjZGVmZ2hpanN0dXZ3eHl6goOEhYaHiImKkpOUlZaXmJmaoqOkpaanqKmqsrO0tba3uLm6wsPExcbHyMnK0tPU1dbX2Nna4uPk5ebn6Onq8vP09fb3+Pn6/9oADAMBAAIRAxEAPwCf4ieJfitp/jvUrXw1b6q+kJ5X2cwaSsyHMSFsOYzn5i3fjpXsnhqa+ufCukT6oJBqEllC90JI9jCUoC+VwNp3Z4wMVqUUAf/Z")
    /** The picture's pixels. Java's own decoder is on the build computer but not in Android's list of classes, so it is called by name. */
    private fun pixels(b: ByteArray): List<Int> {
        val i = Class.forName("javax.imageio.ImageIO").getMethod("read", java.io.InputStream::class.java).invoke(null, b.inputStream())!!; val c = Class.forName("java.awt.image.BufferedImage")
        val get = c.getMethod("getRGB", Int::class.java, Int::class.java)
        return (0 until 48).flatMap { y -> (0 until 64).map { x -> get.invoke(i, x, y) as Int } }
    }
    private fun part(marker: Int, data: ByteArray): ByteArray = byteArrayOf(-1, marker.toByte(), ((data.size + 2) shr 8).toByte(), (data.size + 2).toByte()) + data
    private fun has(b: ByteArray, s: String) = s in String(b, Charsets.ISO_8859_1)

    /** A real JPEG with everything a phone and an editor put into one. */
    private fun loaded(): ByteArray {
        val j = jpg; val thumb = small
        val extra = part(0xE1, "Exif\u0000\u0000MM\u0000*GPSLatitude 42.1 SM-S901U 2026:12:29".toByteArray(Charsets.ISO_8859_1) + thumb) +
            part(0xE1, "http://ns.adobe.com/xap/1.0/\u0000<x:xmpmeta MotionPhoto='1'/>".toByteArray()) + part(0xE2, "ICC_PROFILE\u0000\u0001\u0001made by Jane".toByteArray()) + part(0xE2, "MPF\u0000MM\u0000*".toByteArray()) +
            part(0xED, "Photoshop 3.0\u00008BIM caption Jane Doe".toByteArray()) + part(0xFE, "my comment".toByteArray())
        return j.copyOfRange(0, 2) + extra + j.copyOfRange(2, j.size) + "....ftypmp42 trailer video GAINMAP".toByteArray() + thumb
    }

    @Test fun everythingHiddenIsGoneAndThePictureIsTheSame() {
        val dirty = loaded(); assertTrue(CleanBytes.leftovers(dirty).size >= 6)
        val clean = CleanBytes.cleanJpeg(dirty)
        assertEquals(emptyList<String>(), CleanBytes.leftovers(clean))
        for (s in listOf("GPS", "SM-S901U", "2026", "Exif", "xmp", "ICC", "Jane", "comment", "ftyp", "GAINMAP", "MPF", "8BIM")) assertFalse(s, has(clean, s))
        assertEquals(pixels(dirty), pixels(clean)); assertEquals(-0x1000000, pixels(clean)[12 * 64 + 16])
        assertEquals(1, Regex("\u00ff\u00d8\u00ff").findAll(String(clean, Charsets.ISO_8859_1)).count())
    }
    @Test fun eachHiddenPartIsNamed() = assertEquals(setOf(HiddenParts.Hidden.EDITS, HiddenParts.Hidden.CAPTION, HiddenParts.Hidden.COMMENT, HiddenParts.Hidden.MORE_PICTURES, HiddenParts.Hidden.VIDEO), HiddenParts.picture(loaded()))
    @Test fun oneSmuggledPartFailsTheCheck() {
        val clean = CleanBytes.cleanJpeg(jpg)
        assertEquals(listOf("part e1"), CleanBytes.leftovers(clean.copyOfRange(0, 2) + part(0xE1, "Exif\u0000\u0000".toByteArray()) + clean.copyOfRange(2, clean.size)))
        assertEquals(listOf("data after the end"), CleanBytes.leftovers(clean + byteArrayOf(0)))
        assertEquals(1, CleanBytes.leftovers(clean.copyOf(clean.size / 2)).size); assertEquals(1, CleanBytes.leftovers(ByteArray(0)).size)
        // The size part may not carry a small picture.
        assertEquals(listOf("part e0"), CleanBytes.leftovers(clean.copyOfRange(0, 2) + part(0xE0, "JFXX\u0000\u0010thumb".toByteArray()) + clean.copyOfRange(2, clean.size)))
    }
    @Test fun damagedFilesDoNotCrash() { val b = loaded(); for (n in 0..b.size step 37) { CleanBytes.leftovers(b.copyOf(n)); HiddenParts.picture(b.copyOf(n)) } }

    private fun four(v: Long) = byteArrayOf((v shr 24).toByte(), (v shr 16).toByte(), (v shr 8).toByte(), v.toByte())
    private fun chunk(name: String, data: ByteArray): ByteArray = four(data.size.toLong()) + name.toByteArray() + data + four(CRC32().apply { update(name.toByteArray()); update(data) }.value)
    @Test fun pngs() {
        val p = png; val dirty = p.copyOfRange(0, 33) + chunk("tEXt", "Author\u0000Jane".toByteArray()) + chunk("eXIf", "MM GPS".toByteArray()) + chunk("iTXt", "XML:com.adobe.xmp....".toByteArray()) + p.copyOfRange(33, p.size) + "secret".toByteArray()
        assertEquals(listOf("tEXt", "eXIf", "iTXt", "data after the end"), CleanBytes.leftovers(dirty)); assertEquals(setOf(HiddenParts.Hidden.COMMENT, HiddenParts.Hidden.EDITS), HiddenParts.picture(dirty))
        val clean = CleanBytes.cleanPng(dirty); assertEquals(emptyList<String>(), CleanBytes.leftovers(clean)); assertFalse(has(clean, "Jane")); assertFalse(has(clean, "secret"))
        assertEquals(pixels(p), pixels(clean))
    }
    @Test fun webpEdits() { val x = "<x:xmpmeta/>".toByteArray(); val b = "RIFF____WEBPXMP ".toByteArray() + byteArrayOf(x.size.toByte(), 0, 0, 0) + x; assertEquals(setOf(HiddenParts.Hidden.EDITS), HiddenParts.picture(b)); HiddenParts.picture("RIFF____WEBPVP8 ".toByteArray() + ByteArray(4) { -1 }) }

    private fun pdf(pages: Int): ByteArray { val o = ByteArrayOutputStream(); val w = CleanBytes.PdfWriter(o); repeat(pages) { w.page(CleanBytes.cleanJpeg(jpg), 64, 48, 612f, 792f) }; w.end(); return o.toByteArray() }
    @Test fun thePdfHoldsPicturesOnly() {
        val b = pdf(3); assertEquals(emptyList<String>(), CleanBytes.pdfLeftovers(b.inputStream(), 3)); assertEquals(listOf("3 of 4 pages"), CleanBytes.pdfLeftovers(b.inputStream(), 4))
        for (s in listOf("Info", "Author", "Producer", "CreationDate", "Font", "Metadata", "/ID")) assertFalse(s, has(b, s))
    }
    @Test fun thePdfTablePointsAtItsParts() {
        val b = pdf(2); val s = String(b, Charsets.ISO_8859_1); val at = Regex("startxref\n(\\d+)").find(s)!!.groupValues[1].toInt(); assertTrue(s.startsWith("xref\n0 9\n", at))
        Regex("(\\d{10}) 00000 n").findAll(s).forEachIndexed { i, m -> assertTrue(s.startsWith("${i + 1} 0 obj\n", m.groupValues[1].toInt())) }
    }
    @Test fun anythingElseInAPdfFails() {
        val s = String(pdf(1), Charsets.ISO_8859_1); fun check(t: String) = CleanBytes.pdfLeftovers(t.toByteArray(Charsets.ISO_8859_1).inputStream(), 1)
        assertTrue(check(s.replace("/Root 1 0 R", "/Root 1 0 R /Info 9 0 R")).isNotEmpty()); assertTrue(check(s.replace("/Type /Catalog", "/Type /Catalog /OpenAction 5 0 R")).isNotEmpty())
        assertTrue(check(s + s).isNotEmpty()); assertTrue(check(s.replace("%%EOF\n", "")).isNotEmpty()); assertTrue(check("hello").isNotEmpty()); assertTrue(check(s.replace("endobj\n1 0 obj", "endobj\n% Jane\n1 0 obj")).isNotEmpty())
    }
    @Test fun whatAnOldPdfHides() {
        val h = HiddenParts.pdf("%PDF-1.4 <</Author (Jane) /CreationDate (D:2026) /Producer (Word)>> <</Annots [1 0 R]>> stream\n /JavaScript /EmbeddedFile \nendstream %%EOF <</Prev 1>> %%EOF")
        assertEquals(setOf(HiddenParts.Hidden.AUTHOR, HiddenParts.Hidden.DATES, HiddenParts.Hidden.PROGRAM, HiddenParts.Hidden.NOTES, HiddenParts.Hidden.OLDER), h)
        assertEquals(emptySet<HiddenParts.Hidden>(), HiddenParts.pdf("%PDF-1.7 <</Author ()>> xx /JS\nendstream %%EOF".replace(" xx /JS", ""))); HiddenParts.pdf("")
    }

    @Test fun onlyOtherAppsFilesAreOpened() {
        val own = "app.vigil.security"
        assertTrue(SafeSource.allowed("content", "com.google.android.apps.photos.contentprovider", own)); assertTrue(SafeSource.allowed("content", "app.vigil.securityother", own))
        for ((s, a) in listOf("file" to "", "content" to null, "content" to "$own.files", "content" to "0@$own.files", "content" to "$own.passwords", "content" to own, "content" to "App.Vigil.Security.files", null to "x", "android.resource" to "x", "https" to "example.com"))
            assertFalse("$s $a", SafeSource.allowed(s, a, own))
    }
}
