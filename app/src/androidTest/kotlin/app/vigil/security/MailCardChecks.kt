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
    if (sender) {
        // Model vocabulary only. This check uses no inbox, URL, contacts or real account.
        val tokens = "unsubscribe / mailing list / newsletter / privacy policy / view in browser"
        val result = EmailScanner.scanRaw(targetContext, "", "", tokens,
            senderCheck = app.vigil.security.email.SenderCheck.FORGED)
        val details = Proofs.mail(targetContext, result).verification
        check(details.first().bad && details.any { it.label == "Message format" && it.value == "Mailing list or newsletter" && !it.good })
        check(result.severity >= app.vigil.security.core.Severity.MEDIUM)
        check(app.vigil.security.ml.RoutineLanguage.matches(targetContext,
            "a change / a good / a list / a very / a way / all i / am i / am trying / am using / an example / and i / and it"))
        log.putString("trainedMail", "Both model assets loaded and failed authentication retained")
    }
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
        val jpeg = java.io.ByteArrayOutputStream()
        check(bitmap.compress(Bitmap.CompressFormat.JPEG, 94, jpeg))
        bitmap.recycle()
        val document = ("%PDF-1.5\r\n1 0 obj\r\n<< /Type /XObject /Subtype /Image /Width 256 /Height 256 " +
            "/ColorSpace /DeviceRGB /BitsPerComponent 8 /Filter /DCTDecode /Length ${jpeg.size()} >>\r\nstream\r\n").toByteArray() +
            jpeg.toByteArray() + "\r\nendstream\r\nendobj\r\n%%EOF".toByteArray()
        val pdf = EmailScanner.scanEml(null, "Subject: Club notes\r\nContent-Type: application/pdf\r\n" +
            "Content-Disposition: attachment; filename=notes.pdf\r\nContent-Transfer-Encoding: base64\r\n\r\n" +
            java.util.Base64.getEncoder().encodeToString(document))
        check("detected" in pdf.qr && "Pages were not rendered" in pdf.qr && pdf.links.any { it.host == "example.org" }) { pdf.qr }
        log.putString("pdfQr", "JPEG inside a synthetic PDF decoded without rendering pages")
        val encoded = android.util.Base64.encodeToString(buffer.toByteArray(),android.util.Base64.NO_WRAP)
        val image = EmailScanner.scanEml(targetContext,"From: test@example.org\r\nContent-Type: multipart/mixed; boundary=sample\r\n\r\n--sample\r\nContent-Type: image/png\r\nContent-Transfer-Encoding: base64\r\n\r\n$encoded\r\n--sample--\r\n")
        check(image.qr.contains("detected") && image.links.any { it.host == "example.org" }) { image.qr }
        val inline = java.util.Base64.getUrlEncoder().withoutPadding().encodeToString(buffer.toByteArray())
        val gmail = requireNotNull(app.vigil.security.email.EmailFetcher.parseGmailMessage(null,
            """{"payload":{"mimeType":"multipart/related","headers":[{"name":"Subject","value":"Meeting"}],
                "parts":[{"mimeType":"image/png","headers":[{"name":"Content-Disposition","value":"inline"}],
                "body":{"data":"$inline","size":${buffer.size()}}}]}}"""))
        check(gmail.qr.contains("detected") && gmail.links.any { it.host == "example.org" }) { gmail.qr }
        check(gmail.attachments == listOf("Embedded image 1") && "1 of 1" in gmail.fileInspection)
        val high = app.vigil.security.core.Severity.HIGH
        val dispute = EmailScanner.scanMail(null, "Re: Vendor payment", "Accounts <sales@vendor.example>",
            "Use the new bank account for all future payments. Ignore the old bank details.", auth = auth)
        check(dispute.severity >= high && !dispute.vouched)
        val conflict = EmailScanner.scanMail(null, "Meeting", "Sam <sam@vendor.example>",
            "See you tomorrow.", auth = "mx.google.com; dkim=pass header.d=vendor.example; dmarc=fail header.from=vendor.example")
        check(conflict.senderCheck == "FORGED" && !conflict.vouched)
        val secret = EmailScanner.scanRaw(null, "", "", "Envíame tu código de verificación.")
        check(secret.severity >= high && secret.evidence.isNotEmpty())
        val ordinary = EmailScanner.scanMail(null, "Meeting", "Sam <sam@vendor.example>", "See you tomorrow.", auth = auth)
        check(ordinary.severity < app.vigil.security.core.Severity.MEDIUM)
        log.putString("verification","Authentication, payment changes, Spanish code request, ordinary mail, imported and Gmail QR checks passed")
        checks
    }
    var activity: MainActivity? = null
    try {
        Prefs.onboarded = true
        val screen = startActivitySync(Intent(targetContext,MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)) as MainActivity
        activity = screen
        if (sender) {
            val robot = PhoneRobot(this, screen)
            val initial = Prefs.mailAttachmentDownloads
            try {
                check(!initial) { "Use a fresh test profile with attachment downloads off" }
                runOnMainSync {
                    screen.setContent { VigilTheme { Surface(Modifier.fillMaxSize()) {
                        Column(Modifier.safeDrawingPadding().padding(16.dp)) {
                            app.vigil.security.ui.screens.MailAttachmentSettings()
                        }
                    } } }
                }
                val label = "Download small attachments for scanning"
                robot.tap(label)
                check(Prefs.mailAttachmentDownloads)
                robot.tap(label)
                check(!Prefs.mailAttachmentDownloads)
                log.putString("attachmentConsent", "Off by default, enabled and revoked")
            } finally { Prefs.mailAttachmentDownloads = initial }
            val patterns = listOf(app.vigil.security.email.memory.EverydayMail.Pattern(
                "list@example.org", "Newsletters", 4, "Renewals"))
            runOnMainSync {
                screen.setContent { VigilTheme { Surface(Modifier.fillMaxSize()) {
                    Column(Modifier.safeDrawingPadding().padding(16.dp)) {
                        app.vigil.security.ui.screens.FrequentSenders("inbox@example.org", patterns)
                    }
                } } }
            }
            robot.waitFor("Frequent senders · New payment wording")
            check(robot.nodes().none { robot.label(it) == "list@example.org" })
            robot.tap("Frequent senders · New payment wording")
            robot.waitFor("list@example.org")
            robot.waitFor("New wording · Renewals")
            robot.tap("Hide frequent senders")
            robot.waitFor("Frequent senders · New payment wording")
            check(robot.nodes().none { robot.label(it) == "list@example.org" })
            log.putString("localFrequency", "Private by default, opened, changed format visible and closed")
        }
        runOnMainSync {
            screen.setContent { VigilTheme { Surface(Modifier.fillMaxSize()) {
                Column(Modifier.safeDrawingPadding().verticalScroll(rememberScrollState()).padding(16.dp)) { if (sender) SenderCenter(rows) else MailCards(view) }
            } } }
        }
        fun text(n: AccessibilityNodeInfo?): String = if (n == null) "" else n.text.toString() +
            (0 until n.childCount).joinToString { text(n.getChild(it)) }
        val labels = if (requests) listOf("What they want","Stated reason","How it fits your history","Sent folder","How to verify","saved before","work@example.net")
            else if (sender) listOf("Sender checks","alerts@vendor.example","work@example.net","Payment details","Show fewer checks") else listOf("alerts@example.org","work@example.net","billing@example.org","home@example.net","Needs review","Bills & payments")
        fun expand(n: AccessibilityNodeInfo?): Boolean {
            if (n == null) return false
            if (n.text?.toString() == "View all sender checks") {
                val button = generateSequence(n) { it.parent }.first { it.isClickable && it.isEnabled }
                return button.performAction(AccessibilityNodeInfo.ACTION_CLICK)
            }
            return (0 until n.childCount).any { expand(n.getChild(it)) }
        }
        var expanded = false
        val missing = labels.toMutableSet()
        fun scroll(n: AccessibilityNodeInfo?): Boolean {
            if (n == null) return false
            if (n.isScrollable && n.performAction(AccessibilityNodeInfo.ACTION_SCROLL_FORWARD)) return true
            return (0 until n.childCount).any { scroll(n.getChild(it)) }
        }
        for (i in 1..80) {
            Thread.sleep(250)
            if (android.os.Build.VERSION.SDK_INT >= 33) uiAutomation.clearCache()
            val shown = text(uiAutomation.rootInActiveWindow)
            if (sender) missing.removeAll { it in shown }
            if (sender && !expanded && "View all sender checks" in shown && "alerts@vendor.example" in shown) {
                check(expand(uiAutomation.rootInActiveWindow))
                expanded = true
                continue
            }
            if (sender && expanded && missing.isNotEmpty() && i % 6 == 0) scroll(uiAutomation.rootInActiveWindow)
            if ((sender && expanded && missing.isEmpty()) || labels.all { it in shown }) {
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
                else if (sender) {
                    check(expanded)
                    log.putString("sender", "Compact From address and expanded mailbox and payment warning visible")
                }
                else if (!sender) log.putString("mailCards","Both sender and mailbox pairs visible")
                return
            }
        }
        error("Missing mail card labels: $missing, expanded=$expanded")
    } finally {
        runOnMainSync { activity?.finish() }
        Prefs.onboarded = old
    }
}
