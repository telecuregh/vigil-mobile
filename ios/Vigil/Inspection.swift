import Foundation

struct Inspection {
    struct Signal: Equatable {
        let title: String
        let advice: String
    }
    let signals: [Signal]
    let hosts: [String]
    var heading: String {
        if signals.count >= 2 { return "Pause before acting" }
        return signals.isEmpty ? "No common signs found" : "Check before responding"
    }
    var summary: String {
        signals.first?.advice ?? "This check can miss scams. Verify the sender independently before sharing information or paying."
    }

    init(_ input: String) {
        let text = String(input.prefix(12000))
        let lower = text.lowercased()
        var flags = [Signal]()
        func flag(_ title: String, _ advice: String) {
            if !flags.contains(where: { $0.title == title }) {
                flags.append(Signal(title: title, advice: advice))
            }
        }
        func has(_ terms: [String]) -> Bool { terms.contains { lower.contains($0) } }
        if has(["one-time", "one time code", "verification code", "your password", "login code", "your pin", "security code", "recovery phrase"]) {
            flag("Private information", "Keep codes and passwords private. Open the official app yourself to check the request.")
        }
        if has(["gift card", "wire transfer", "bitcoin", "crypto wallet", "send money", "processing fee", "new bank details", "release fee"]) {
            flag("Payment request", "Confirm the request by calling a number you already trust before paying.")
        }
        if has(["urgent", "immediately", "final notice", "act now", "account suspended", "will be closed", "within 24 hours", "last chance"]) {
            flag("Pressure to act", "Take your time. Check the claim through a separate, trusted channel.")
        }
        if has(["screen sharing", "remote access", "anydesk", "teamviewer", "share your screen"]) {
            flag("Remote access", "Do not let an unexpected caller take control of your device.")
        }
        if has(["don't tell", "do not tell", "keep this secret", "keep this between us"]) {
            flag("Secrecy", "Talk to someone you trust before making a decision.")
        }
        if text.unicodeScalars.contains(where: { (0x202A...0x202E).contains(Int($0.value)) || (0x2066...0x2069).contains(Int($0.value)) || $0.value == 0x200B }) {
            flag("Hidden formatting", "Invisible characters can disguise an address. Type the known website yourself.")
        }
        var found = [String]()
        if let detector = try? NSDataDetector(types: NSTextCheckingResult.CheckingType.link.rawValue) {
            for match in detector.matches(in: text, range: NSRange(text.startIndex..., in: text)) {
                guard let url = match.url, let host = url.host?.lowercased(), ["http","https"].contains(url.scheme?.lowercased() ?? "") else { continue }
                if !found.contains(host) { found.append(host) }
                if url.user != nil || url.password != nil {
                    flag("Misleading address", "The name before the @ sign is not the destination. Check the host shown below.")
                }
                if host.contains("xn--") || host.contains(":") || host.allSatisfy({ $0.isNumber || $0 == "." }) {
                    flag("Unusual host", "This address uses an encoded name or a numeric host. Check the intended address independently.")
                }
                if ["bit.ly","tinyurl.com","t.co","is.gd","shorturl.at","ow.ly"].contains(host) {
                    flag("Shortened link", "The final destination is hidden. Ask the sender for the full address.")
                }
                let original = (text as NSString).substring(with: match.range)
                if original.lowercased().hasPrefix("http://") {
                    flag("Unencrypted link", "Avoid entering personal or payment information on this connection.")
                }
            }
        }
        signals = flags
        hosts = found
    }
}
