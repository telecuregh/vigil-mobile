package app.vigil.security.ml

import org.junit.Assert.*
import org.junit.Test

class DefensiveContextTest {
    @Test fun syntheticRequests() {
        val cases = mapOf(
            "Your parcel is on hold. Pay a redelivery fee now by gift card." to "giftpay",
            "I am bank support. Read me your verification code now to stop a transfer." to "code",
            "This is your manager. Buy gift cards and send me the codes. Keep it secret." to "giftpay",
            "To receive your refund, install remote access and share your screen." to "remote",
            "Please read your security code aloud to the claims agent." to "code",
            "Pay the outstanding balance with gift cards and send us the numbers." to "giftpay",
            "To finish your refund, install the remote access app and share your screen." to "remote",
            "Please wire this month’s rent to a different account instead." to "bankchange",
            "Scan this QR code to restore account access before your next shift." to "qrlogin",
            "Deposit a clearance fee to withdraw your earnings from the job board." to "advancefee"
        )
        val missed = cases.filter { (line, id) -> MessageContext.evidence(line)?.id != id }
        assertTrue(missed.keys.joinToString(), missed.isEmpty())
    }

    @Test fun syntheticControls() {
        for (line in listOf(
            "Your parcel is delayed. Check tracking in the store app.",
            "Your bank will never ask you to share a verification code.",
            "Payroll changes must be made through the staff portal.",
            "Your refund is complete. No action is needed.",
            "Our claims agents will never ask you to read your security code aloud.",
            "Your gift card balance is shown on your receipt.",
            "Your refund was issued without a remote access session.",
            "Call the landlord on a known number before accepting any change to rent payment details.",
            "The QR code on your shift schedule opens the staff cafeteria menu.",
            "The job board deducted its standard service fee from your earnings."
        )) assertNull(line, MessageContext.evidence(line))
    }
}
