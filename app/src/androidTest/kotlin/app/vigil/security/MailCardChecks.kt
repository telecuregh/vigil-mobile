package app.vigil.security

import android.app.Instrumentation
import android.content.Intent
import android.graphics.Bitmap
import android.os.Bundle
import android.view.accessibility.AccessibilityNodeInfo
import androidx.activity.compose.setContent
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Surface
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import app.vigil.security.core.Prefs
import app.vigil.security.email.memory.MailPresentation
import app.vigil.security.email.memory.MailRow
import app.vigil.security.email.memory.MailAsk
import app.vigil.security.email.memory.MailItem
import app.vigil.security.ui.MainActivity
import app.vigil.security.ui.screens.MailCards
import app.vigil.security.ui.screens.SenderCenter
import app.vigil.security.email.EmailScanner
import app.vigil.security.proof.Proofs
import app.vigil.security.ui.theme.VigilTheme

internal fun Instrumentation.checkMailCards(log: Bundle, sender: Boolean = false, requests: Boolean = false) {
    check(android.os.Build.HARDWARE.startsWith("ranchu"))
    val old = Prefs.onboarded
    val view = if (requests) {
        val mail = MailItem("new","work@example.net","North Studio","billing@example.org","","Invoice #INV-9321",
            "Our bank details have changed. Please pay the invoice to the new account below.",System.currentTimeMillis(),risk=1)
        val sent = mail.copy(id="sent", address=mail.account,to=mail.address,subject="Site materials",
            body="Please send invoice INV-9321",risk=0,sent=true,providerSent=true,at=mail.at-86400000)
        MailPresentation("Requests in new mail",listOf(MailAsk.contextRow(mail,emptyList(),listOf(sent),true))).also {
            val spoken = MailAsk.spoken(it,"One request.")
            check("Sent folder" in spoken && "9321" !in spoken && "@" !in spoken) { "Synthetic invoice review failed: $spoken" }
        }
    } else MailPresentation("3 messages across 2 accounts", listOf(
        MailRow.create("New sign-in on Android","Account team","alerts@example.org","work@example.net","Jun 12, 10:41 AM",true,risk=1),
        MailRow.create("Your monthly invoice","North Studio","billing@example.org","home@example.net","Jun 12, 9:08 AM",true),
        MailRow.create("Meeting moved to Thursday","Sam Lee","sam@example.org","work@example.net","Jun 11, 4:30 PM",false)
    ))
    val rows = if (!sender) emptyList() else {
        val auth = "mx.google.com; spf=pass smtp.mailfrom=alerts@vendor.example; dkim=pass header.d=vendor.example; dmarc=pass header.from=vendor.example"
        val report = EmailScanner.scanMail(null,"Re: Invoice","Microsoft Security <alerts@vendor.example>",
            "Please use the new bank details for this invoice.",auth=auth,mailbox="work@example.net")
        val checks = Proofs.mail(null,report).verification
        check(checks.count { it.good } == 3 && checks.first().bad)
        val file = EmailScanner.scanEml(targetContext, "From: alerts@vendor.example\r\nAuthentication-Results: $auth\r\nSubject: Example\r\n\r\nHello")
        check(Proofs.mail(null,file).verification.none { it.good })
        val matrix = com.google.zxing.qrcode.QRCodeWriter().encode("https://example.org/test",com.google.zxing.BarcodeFormat.QR_CODE,256,256)
        val bitmap = Bitmap.createBitmap(256,256,Bitmap.Config.ARGB_8888)
        for (x in 0..255) for (y in 0..255) bitmap.setPixel(x,y,if (matrix[x,y]) android.graphics.Color.BLACK else android.graphics.Color.WHITE)
        val buffer = java.io.ByteArrayOutputStream()
        bitmap.compress(Bitmap.CompressFormat.PNG,100,buffer)
        bitmap.recycle()
        val encoded = android.util.Base64.encodeToString(buffer.toByteArray(),android.util.Base64.NO_WRAP)
        val image = EmailScanner.scanEml(targetContext,"From: test@example.org\r\nContent-Type: multipart/mixed; boundary=sample\r\n\r\n--sample\r\nContent-Type: image/png\r\nContent-Transfer-Encoding: base64\r\n\r\n$encoded\r\n--sample--\r\n")
        check(image.qr.contains("detected") && image.links.any { it.host == "example.org" }) { image.qr }
        log.putString("verification","Authenticated request, imported headers and embedded QR passed")
        checks
    }
    var activity: MainActivity? = null
    try {
        Prefs.onboarded = true
        val screen = startActivitySync(Intent(targetContext,MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)) as MainActivity
        activity = screen
        runOnMainSync {
            screen.setContent { VigilTheme { Surface(Modifier.fillMaxSize()) {
                Column(Modifier.safeDrawingPadding().verticalScroll(rememberScrollState()).padding(16.dp)) { if (sender) SenderCenter(rows) else MailCards(view) }
            } } }
        }
        fun text(n: AccessibilityNodeInfo?): String = if (n == null) "" else n.text.toString() +
            (0 until n.childCount).joinToString { text(n.getChild(it)) }
        val labels = if (requests) listOf("What they want","Stated reason","How it fits your history","Sent folder","How to verify","saved before","work@example.net")
            else if (sender) listOf("Sender Verification Center","alerts@vendor.example","work@example.net","Payment details") else listOf("alerts@example.org","work@example.net","billing@example.org","home@example.net","Needs review","Bills & payments")
        for (i in 1..80) {
            Thread.sleep(250)
            val shown = text(uiAutomation.rootInActiveWindow)
            if (labels.all { it in shown }) {
                // Draw only the synthetic preview, with the app's window protections intact.
                waitForIdleSync()
                lateinit var shot: Bitmap
                runOnMainSync {
                    val root = screen.window.decorView.findViewById<android.view.View>(android.R.id.content)
                    shot = Bitmap.createBitmap(root.width, root.height, Bitmap.Config.ARGB_8888)
                    root.draw(android.graphics.Canvas(shot))
                }
                targetContext.openFileOutput(if (requests) "request-preview.png" else if (sender) "sender-preview.png" else "mail-preview.png",0).use { check(shot.compress(Bitmap.CompressFormat.PNG,100,it)) }
                shot.recycle()
                if (requests) log.putString("requests","Action, reason, Sent history and independent verification visible")
                else if (!sender) log.putString("mailCards","Both sender and mailbox pairs visible")
                return
            }
        }
        error("Missing mail card labels")
    } finally {
        runOnMainSync { activity?.finish() }
        Prefs.onboarded = old
    }
}
