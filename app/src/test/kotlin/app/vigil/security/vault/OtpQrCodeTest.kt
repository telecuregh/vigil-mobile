package app.vigil.security.vault

import app.vigil.security.vault.TotpManager.Algorithm
import app.vigil.security.vault.TotpManager.TotpEntry
import com.google.zxing.BinaryBitmap
import com.google.zxing.RGBLuminanceSource
import com.google.zxing.common.HybridBinarizer
import com.google.zxing.qrcode.QRCodeReader
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * "Show setup QR code", end to end without a phone: the pixels Vigil draws are read back with ZXing's own QR
 * reader, and what comes out must be the same authenticator code. Needs only ZXing core, which the app ships.
 */
class OtpQrCodeTest {
    private fun read(picture: OtpQrCode.Picture): String {
        val source = RGBLuminanceSource(picture.side, picture.side, picture.pixels)
        return QRCodeReader().decode(BinaryBitmap(HybridBinarizer(source))).text
    }

    private fun roundTrip(entry: TotpEntry) {
        val uri = OtpUri.build(entry)
        val picture = OtpQrCode.draw(uri, 720)
        assertNotNull("the code fits in a QR code", picture)
        val scanned = read(picture!!)
        assertEquals(uri, scanned)
        val result = OtpScan.read(scanned)
        assertTrue(result is OtpScan.Result.Code)
        val back = (result as OtpScan.Result.Code).entry
        assertArrayEquals(entry.secret, back.secret)
        assertEquals(entry.issuer, back.issuer); assertEquals(entry.account, back.account)
        for (t in listOf(59_000L, 1234567890_000L)) assertEquals(TotpManager.generateCode(entry, t), TotpManager.generateCode(back, t))
    }

    @Test fun an_ordinary_code_survives_draw_and_scan() {
        roundTrip(TotpEntry(id = "x", secret = "12345678901234567890".toByteArray(), issuer = "GitHub", account = "octocat"))
    }

    @Test fun the_largest_realistic_code_still_fits_and_scans() {
        // A 64-byte key, SHA-512, 8 digits, and names at the length limit with characters that need escaping.
        val issuer = "Müller & Söhne GmbH ".repeat(6).trim()
        val account = "jürgen.müller+vault@" + "sub.".repeat(20) + "example.de"
        assertTrue(issuer.length <= OtpUri.MAX_NAME && account.length <= OtpUri.MAX_NAME)
        roundTrip(TotpEntry(id = "x", secret = ByteArray(64) { (it * 5).toByte() }, algorithm = Algorithm.SHA512, digits = 8, period = 60, issuer = issuer, account = account))
    }

    @Test fun the_picture_is_square_black_on_white_with_a_quiet_zone() {
        val p = OtpQrCode.draw(OtpUri.build(TotpEntry(id = "x", secret = ByteArray(20) { it.toByte() }, issuer = "Example", account = "alice")), 720)!!
        assertEquals(720, p.side)
        assertEquals(p.side * p.side, p.pixels.size)
        assertTrue(p.pixels.all { it == OtpQrCode.BLACK || it == OtpQrCode.WHITE })
        // The border is white on all four sides (the quiet zone scanners need on a dark screen).
        val last = p.side - 1
        for (i in 0 until p.side) {
            assertEquals(OtpQrCode.WHITE, p.pixels[i]); assertEquals(OtpQrCode.WHITE, p.pixels[last * p.side + i])
            assertEquals(OtpQrCode.WHITE, p.pixels[i * p.side]); assertEquals(OtpQrCode.WHITE, p.pixels[i * p.side + last])
        }
        assertTrue(p.pixels.any { it == OtpQrCode.BLACK })
    }

    @Test fun text_that_can_not_fit_gives_null_instead_of_throwing() {
        assertNull(OtpQrCode.draw("A".repeat(8000), 720))
    }
}
