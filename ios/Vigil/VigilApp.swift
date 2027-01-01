import SwiftUI
import PhotosUI
import Vision
import AVFoundation

@main
struct VigilApp: App {
    @Environment(\.colorScheme) private var scheme
    @Environment(\.scenePhase) private var phase
    var body: some Scene {
        WindowGroup {
            TabView {
                CheckView().tabItem { Label("Check", systemImage: "shield.lefthalf.filled") }
                GuideView().tabItem { Label("Next steps", systemImage: "list.bullet.clipboard") }
                PrivacyView().tabItem { Label("Privacy", systemImage: "hand.raised") }
            }
            .opacity(phase == .active ? 1 : 0)
            .overlay {
                if phase != .active {
                    ZStack {
                        Color(.systemBackground).ignoresSafeArea()
                        Label("ShieldLark", systemImage: "shield.fill").font(.title.bold())
                    }
                }
            }
            .tint(scheme == .dark ? Color.cyan : Color(red: 0.07, green: 0.31, blue: 0.82))
        }
    }
}

private enum ScanError: Error { case noText }

private func recognize(_ data: Data) throws -> String {
    let request = VNRecognizeTextRequest()
    request.recognitionLevel = .accurate
    request.usesLanguageCorrection = false
    try VNImageRequestHandler(data: data, options: [:]).perform([request])
    let words = request.results?.map { $0.topCandidates(1).first?.string ?? "" }.joined(separator: "\n") ?? ""
    guard !words.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else { throw ScanError.noText }
    return words
}

private struct CheckView: View {
    @Environment(\.colorScheme) private var scheme
    @State private var text = ""
    @State private var result: Inspection?
    @State private var image: PhotosPickerItem?
    @State private var importing = false
    @State private var notice = ""
    @State private var speaker = AVSpeechSynthesizer()
    @FocusState private var typing: Bool
    @Environment(\.scenePhase) private var scene
    private var invalid: Bool { importing || text.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty || text.count > 12000 }

    var body: some View {
        NavigationStack {
            ScrollViewReader { reader in
                ScrollView {
                    VStack(alignment: .leading, spacing: 16) {
                        VigilHeader(icon: "shield.lefthalf.filled", label: "ON THIS IPHONE",
                                    title: "Check a message",
                                    detail: "Paste text or select a screenshot. Links stay closed.")
                        HStack {
                            Text("Message or link").font(.headline)
                            Spacer()
                            if !text.isEmpty { Button("Clear") { text = ""; notice = ""; typing = false } }
                        }
                        TextEditor(text: $text)
                            .focused($typing).frame(minHeight: 142, maxHeight: 280)
                            .autocorrectionDisabled().textInputAutocapitalization(.never)
                            .scrollContentBackground(.hidden).padding(10)
                            .background(Color(.secondarySystemGroupedBackground), in: RoundedRectangle(cornerRadius: 16))
                            .overlay(RoundedRectangle(cornerRadius: 16).stroke(typing ? Color.accentColor : Color.secondary.opacity(0.35), lineWidth: typing ? 2 : 1))
                            .overlay(alignment: .topLeading) {
                                if text.isEmpty {
                                    Text("Paste or type here").foregroundStyle(.secondary).padding(16)
                                        .allowsHitTesting(false).accessibilityHidden(true)
                                }
                            }
                            .accessibilityLabel("Message or link")
                            .disabled(importing)
                        if text.isEmpty {
                            ViewThatFits {
                                HStack { importButton; Spacer(); pasteButton }
                                VStack(alignment: .leading, spacing: 12) { importButton; pasteButton }
                            }.disabled(importing)
                        }
                        if importing { ProgressView("Reading screenshot…") }
                        if !notice.isEmpty { Text(notice).font(.footnote) }
                        if text.count > 12000 { Text("Shorten this to 12,000 characters or fewer.").foregroundStyle(.red) }
                        if let report = result {
                            Button {
                                typing = false
                                withAnimation { reader.scrollTo("result", anchor: .top) }
                            } label: {
                                Label("View findings", systemImage: report.signals.isEmpty ? "info.circle" : "exclamationmark.triangle")
                                    .frame(maxWidth: .infinity)
                            }.buttonStyle(.borderedProminent).controlSize(.large)
                            findings(report).id("result")
                        } else if !invalid {
                            ProgressView("Checking on this iPhone…")
                        }
                        Text("Leave out passwords, one-time codes and full payment details.").font(.footnote).foregroundStyle(.secondary)
                    }.frame(maxWidth: 680).padding(20).frame(maxWidth: .infinity)
                }
                .background(Color(.systemGroupedBackground))
                .navigationTitle("ShieldLark").navigationBarTitleDisplayMode(.inline)
                .scrollDismissesKeyboard(.interactively)
                .toolbar { ToolbarItemGroup(placement: .keyboard) { Spacer(); Button("Done") { typing = false } } }
            }
        }
        .onChange(of: text) { _, _ in result = nil; speaker.stopSpeaking(at: .immediate) }
        .onChange(of: scene) { _, value in if value != .active { speaker.stopSpeaking(at: .immediate) } }
        .onDisappear { speaker.stopSpeaking(at: .immediate) }
        .task(id: text) {
            let input = text
            guard !input.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty, input.count <= 12000 else { return }
            do { try await Task.sleep(for: .milliseconds(450)) } catch { return }
            let check = await Task.detached(priority: .userInitiated) { Inspection(input) }.value
            guard !Task.isCancelled, input == text else { return }
            result = check
        }
        .task(id: image) {
            guard let selected = image else { return }
            importing = true
            defer { importing = false; image = nil }
            do {
                guard let data = try await selected.loadTransferable(type: Data.self) else { throw ScanError.noText }
                let words = try await Task.detached(priority: .userInitiated) { try recognize(data) }.value
                guard !Task.isCancelled else { return }
                text = words
                notice = "Correct any recognition errors. Results update automatically."
            } catch { notice = "Couldn’t read this image. Try a clearer screenshot or type the text." }
        }
    }
    private var importButton: some View {
        PhotosPicker(selection: $image, matching: .images) { Label("Screenshot", systemImage: "photo") }
    }
    private var pasteButton: some View {
        PasteButton(payloadType: String.self) { values in
            if let first = values.first { text = first; notice = "" }
        }
    }
    private func findings(_ check: Inspection) -> some View {
        VStack(alignment: .leading, spacing: 14) {
            Label(check.heading, systemImage: check.signals.isEmpty ? "info.circle" : "exclamationmark.triangle.fill")
                .font(.title3.bold())
                .foregroundStyle(check.signals.isEmpty ? Color.primary : (scheme == .dark ? Color.orange : Color(red: 0.6, green: 0.23, blue: 0.03)))
                .accessibilityAddTraits(.isHeader)
            if check.signals.isEmpty { Text(check.summary) }
            ForEach(check.signals, id: \.title) { signal in
                Divider()
                Text(signal.title).font(.headline)
                Text(signal.advice).lineSpacing(3).fixedSize(horizontal: false, vertical: true)
            }
            if !check.hosts.isEmpty {
                Text("Domains in this message").font(.headline)
                ForEach(check.hosts, id: \.self) { host in Text(verbatim: host).font(.body.monospaced()).textSelection(.enabled) }
            }
            Text("These clues don’t verify who sent the message or prove fraud.").font(.footnote).foregroundStyle(.secondary)
            ViewThatFits {
                HStack { voiceButtons(check) }
                VStack(alignment: .leading) { voiceButtons(check) }
            }
        }.padding().background(Color(.secondarySystemGroupedBackground), in: RoundedRectangle(cornerRadius: 18))
    }
    @ViewBuilder private func voiceButtons(_ report: Inspection) -> some View {
        Button { speaker.stopSpeaking(at: .immediate)
            let message = AVSpeechUtterance(string: report.heading + ". " + report.summary)
            message.voice = AVSpeechSynthesisVoice(language: "en-US")
            speaker.speak(message)
        } label: { Label("Read advice", systemImage: "speaker.wave.2") }
        Button("Stop") { speaker.stopSpeaking(at: .immediate) }
    }
}

private struct VigilHeader: View {
    let icon: String
    let label: String
    let title: String
    let detail: String
    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack(spacing: 10) {
                Image("VigilShield").resizable().scaledToFit()
                    .frame(width: 34, height: 39).accessibilityHidden(true)
                Label(label, systemImage: icon).font(.caption.bold()).tracking(1.1)
                    .foregroundStyle(Color(red: 0.38, green: 0.91, blue: 1))
                    .fixedSize(horizontal: false, vertical: true)
            }
            Text(title).font(.title2.bold()).accessibilityAddTraits(.isHeader)
            Text(detail).font(.subheadline).lineSpacing(3).fixedSize(horizontal: false, vertical: true)
        }
        .frame(maxWidth: .infinity, alignment: .leading).padding(20).foregroundStyle(.white)
        .background(LinearGradient(colors: [Color(red: 0.024, green: 0.086, blue: 0.216),
                                           Color(red: 0.05, green: 0.20, blue: 0.51)],
                                   startPoint: .topLeading, endPoint: .bottomTrailing),
                    in: RoundedRectangle(cornerRadius: 18, style: .continuous))
    }
}

private struct GuideView: View {
    var body: some View {
        NavigationStack {
            List {
                VigilHeader(icon: "lifepreserver.fill", label: "RESPONSE GUIDE",
                            title: "What happened?", detail: "Sent money? Contact your provider immediately.")
                    .listRowInsets(EdgeInsets()).listRowBackground(Color.clear)
                Section("If you sent money") {
                    Text("Contact your bank or payment provider immediately using the number on your card or its official app. Ask if the transfer can be stopped. Keep receipts and messages.")
                }
                DisclosureGroup("If you shared a password") {
                    Text("Open the official app directly. Change the password and any reused copies. Review active sessions, sign out unknown devices and turn on two-step verification.")
                }
                DisclosureGroup("If someone took control") {
                    Text("Disconnect the session. Use another trusted device to reach your bank and change passwords. Ask official support to review your device settings.")
                }
                DisclosureGroup("If you haven’t responded") {
                    Text("Avoid the links and phone numbers in the message. Contact the sender using details you already had. Report spam in the original app.")
                }
            }.listSectionSpacing(18).navigationTitle("Next steps").navigationBarTitleDisplayMode(.inline)
        }
    }
}

private struct PrivacyView: View {
    var body: some View {
        NavigationStack {
            List {
                VigilHeader(icon: "hand.raised.fill", label: "PRIVACY",
                            title: "You choose what to share", detail: "Checks run on your iPhone. ShieldLark keeps no check history.")
                    .listRowInsets(EdgeInsets()).listRowBackground(Color.clear)
                DisclosureGroup("What ShieldLark can see") {
                    Text("ShieldLark only sees the text or screenshot you provide. This version has no account, ads or analytics.")
                    Text("Clear removes the text and result from this screen. Picking a photo gives ShieldLark access to that selection. Photos may retrieve it from iCloud.")
                    Text("Read advice speaks the guidance, never the message itself. Anyone nearby may hear it.")
                }
                DisclosureGroup("What checks can miss") { Text("ShieldLark uses English-language rules and an on-device SMS model. A legitimate message can trigger warnings, and scams can slip through. It cannot authenticate the sender, inspect other apps or scan iOS for malware.") }
                Section("Model sources") {
                    DisclosureGroup("SMS model credits") {
                        Text(verbatim: VigilSMS.credits).font(.footnote)
                    }
                }
                DisclosureGroup("Support and privacy") {
                    Text("AMDAN HOLDINGS LLC")
                    Link("iPhone privacy policy", destination: URL(string: "https://shieldlark.holysteps.org/iphone/privacy.html")!)
                    Link("iPhone support", destination: URL(string: "https://shieldlark.holysteps.org/iphone/support.html")!)
                    Link("Contact ShieldLark", destination: URL(string: "mailto:vigil@getonthejob.com")!)
                    Text("Please leave personal messages and sensitive information out of feedback.")
                }
            }.listSectionSpacing(18).navigationTitle("Privacy").navigationBarTitleDisplayMode(.inline)
        }
    }
}
