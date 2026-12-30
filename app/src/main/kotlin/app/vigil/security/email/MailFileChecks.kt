package app.vigil.security.email

import android.graphics.BitmapFactory
import com.google.zxing.BinaryBitmap
import com.google.zxing.RGBLuminanceSource
import com.google.zxing.common.HybridBinarizer
import com.google.zxing.qrcode.QRCodeReader
import org.bouncycastle.cms.CMSProcessableByteArray
import org.bouncycastle.cms.CMSSignedData
import org.bouncycastle.cms.jcajce.JcaSimpleSignerInfoVerifierBuilder
import java.util.Base64

/** Local checks for imported messages. No URL is opened and no embedded certificate is trusted. */
internal object MailFileChecks {
    const val UNKNOWN = "Signature could not be verified. Confirm with the sender independently."

    fun signature(type:String, boundary:String?, raw:String): String {
        if (!type.startsWith("multipart/signed", true)) return if (type.contains("pkcs7",true)) UNKNOWN else ""
        if (boundary.isNullOrBlank() || boundary.length > 70 || !type.contains("pkcs7-signature",true)) return UNKNOWN
        return runCatching {
            val payload = raw.substringAfter("\r\n\r\n","")
            val split = ("\r\n"+payload).split("\r\n--$boundary",limit=4)
            require(split.size == 4 && split[3].startsWith("--") && split[1].startsWith("\r\n"))
            val signed = split[1].removePrefix("\r\n")
            require(signed.all { it.code in 1..127 })
            val sig = split[2].substringAfter("\r\n\r\n","")
            require(sig.length in 1..131072 && split[2].substringBefore("\r\n\r\n").contains("pkcs7-signature",true))
            val data = CMSSignedData(CMSProcessableByteArray(signed.toByteArray(Charsets.US_ASCII)),
                Base64.getDecoder().decode(sig.filterNot(Char::isWhitespace)))
            require(data.isDetachedSignature)
            val signer = data.signerInfos.signers.single()
            val cert = data.certificates.getMatches(null).single { signer.sid.match(it) }
            require(signer.verify(JcaSimpleSignerInfoVerifierBuilder().build(cert)))
            "Signed part matches the included certificate. Certificate trust and sender identity remain unverified."
        }.getOrDefault(UNKNOWN)
    }

    class Images {
        private var attempts = 0
        private var scanned = 0
        private var codes = 0
        val links = mutableListOf<String>()
        fun read(type:String, encoding:String, content:String) {
            if (!type.startsWith("image/",true) || attempts >= 3) return
            attempts++
            if (!encoding.trim().equals("base64",true) || content.length > 1500000) return
            runCatching {
                val bytes = Base64.getDecoder().decode(content.filterNot(Char::isWhitespace))
                val options = BitmapFactory.Options().apply { inJustDecodeBounds = true }
                BitmapFactory.decodeByteArray(bytes,0,bytes.size,options)
                if (options.outWidth !in 1..2048 || options.outHeight !in 1..2048 ||
                    options.outWidth * options.outHeight > 2_000_000) return
                val image = BitmapFactory.decodeByteArray(bytes,0,bytes.size) ?: return
                val (w,h) = image.width to image.height
                val pixels = IntArray(w*h)
                try { image.getPixels(pixels,0,w,0,0,w,h) } finally { image.recycle() }
                scanned++
                val result = QRCodeReader().decode(BinaryBitmap(HybridBinarizer(RGBLuminanceSource(w,h,pixels)))).text
                codes++
                if (result.length <= 2048 && (result.startsWith("https://",true) || result.startsWith("http://",true)))
                    links += result
            }
        }
        fun summary() = when {
            codes > 0 -> "QR code detected. ${links.size} web destinations extracted. Confirm independently before scanning."
            attempts == 0 -> ""
            scanned == 0 -> "Image data unavailable or outside scan limits"
            else -> "Checked $scanned embedded image(s). No QR code decoded. Other images may be unchecked."
        }
    }
}
