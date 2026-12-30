import Foundation
func require(_ ok: Bool, _ message: String) {
    if !ok { fatalError(message) }
}
let test = Inspection("Urgent! Buy a gift card and share your verification code. https://bit.ly/example")
require(test.hosts.contains("bit.ly"), "Host extraction failed")
require(test.signals.count == 4, "Expected four distinct signals")
require(Inspection("Lunch tomorrow at noon?").signals.isEmpty, "Unexpected warning")
require(Inspection("URGENT! Urgent!").signals.count == 1, "Duplicate warnings")
require(Inspection("h\u{200B}ello").signals.count == 1, "Hidden formatting")
require(Inspection("http://example.org/path").signals.contains { $0.title == "Unencrypted link" }, "HTTP")
require(Inspection("https://example.org/").signals.isEmpty, "Unexpected HTTPS warning")
print("Seven checks passed")
