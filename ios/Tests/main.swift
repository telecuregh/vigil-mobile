import Foundation
func require(_ ok: Bool, _ message: String) {
    if !ok { fatalError(message) }
}
let test = Inspection("Urgent! Buy a gift card and share your verification code. https://bit.ly/example")
require(test.hosts.contains("bit.ly"), "Host extraction failed")
require(Set(test.signals.map { $0.title }) == ["Private information", "Payment request", "Pressure to act", "Shortened link", "Possible phishing request"], "Combined SMS and rule checks")
require(Inspection("Lunch tomorrow at noon?").signals.isEmpty, "Unexpected warning")
require(Inspection("URGENT! Urgent!").signals.count == 1, "Duplicate warnings")
require(Inspection("h\u{200B}ello").signals.count == 1, "Hidden formatting")
require(Inspection("http://example.org/path").signals.contains { $0.title == "Unencrypted link" }, "HTTP")
require(Inspection("https://example.org/").signals.isEmpty, "Unexpected HTTPS warning")
require(Inspection("Please send me your OTP.").signals.contains { $0.title == "Private information" }, "OTP")
require(Inspection("Scan this QR code to restore account access.").signals.contains { $0.title == "QR sign-in request" }, "QR")
require(Inspection("Scan the QR code for today's menu.").signals.isEmpty, "Menu")
require(Inspection("Wire the balance to the replacement account.").signals.contains { $0.title == "Payment request" }, "Redirect")
print("Eleven checks passed")
