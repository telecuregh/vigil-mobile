import SwiftUI
import PhotosUI
import Vision
import AVFoundation

@main
struct VigilApp: App {
    var body: some Scene {
        WindowGroup {
            TabView {
                CheckView().tabItem { Label("Check", systemImage: "shield.lefthalf.filled") }
                GuideView().tabItem { Label("Next steps", systemImage: "list.bullet.clipboard") }
                PrivacyView().tabItem { Label("Privacy", systemImage: "hand.raised") }
            }
            .tint(Color(red: 0.03, green: 0.52, blue: 0.39))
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
    @State private var text = ""
    @State private var result: Inspection?
    @State private var image: PhotosPickerItem?
    @State private var importing = false
    @State private var notice = ""
    @State private var speaker = AVSpeechSynthesizer()
    @FocusState private var typing: Bool
    @Environment(\.scenePhase) private var scene
    private let example = "Urgent! Your account will be closed. Share your verification code at https://bit.ly/example"
    private var invalid: Bool { importing || text.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty || text.count > 12000 }

    var body: some View {
        NavigationStack {
            ScrollViewReader { reader in
                ScrollView {
                    VStack(alignment: .leading, spacing: 16) {
                        VStack(alignment: .leading, spacing: 9) {
                            Label("ON THIS IPHONE", systemImage: "checkmark.shield.fill")
                                .font(.caption.bold()).foregroundStyle(.mint)
                            Text("Something feel off?").font(.title.bold())
                            Text("Check a message, email or link before you respond. Vigil won’t open the link.")
                                .font(.subheadline)
                        }
                        .frame(maxWidth: .infinity, alignment: .leading).padding(20)
                        .foregroundStyle(.white).background(Color(red: 0.04, green: 0.19, blue: 0.18), in: RoundedRectangle(cornerRadius: 22))
                        HStack {
                            Text("What did you receive?").font(.headline)
                            Spacer()
                            if !text.isEmpty { Button("Clear") { text = ""; notice = ""; typing = false } }
                        }
                        TextEditor(text: $text)
                            .focused($typing).frame(minHeight: 142)
                            .autocorrectionDisabled().textInputAutocapitalization(.never)
                            .scrollContentBackground(.hidden).padding(10)
                            .background(Color(.secondarySystemGroupedBackground), in: RoundedRectangle(cornerRadius: 16))
                            .accessibilityLabel("Message or link")
                            .disabled(importing)
                        if text.isEmpty {
                            ViewThatFits {
                                HStack { importButton; Spacer(); exampleButton }
                                VStack(alignment: .leading, spacing: 12) { importButton; exampleButton }
                            }.disabled(importing)
                        }
                        if importing { ProgressView("Reading screenshot…") }
                        if !notice.isEmpty { Text(notice).font(.footnote) }
                        if text.count > 12000 { Text("Shorten this to 12,000 characters or fewer.").foregroundStyle(.red) }
                        Button {
                            typing = false
                            speaker.stopSpeaking(at: .immediate)
                            result = Inspection(text)
                            Task { @MainActor in
                                await Task.yield()
                                withAnimation { reader.scrollTo("result", anchor: .top) }
                            }
                        } label: {
                            Label("Check for warning signs", systemImage: "magnifyingglass").frame(maxWidth: .infinity)
                        }.buttonStyle(.borderedProminent).controlSize(.large).disabled(invalid)
                        if let report = result { findings(report).id("result") }
                        Text("Checks run locally. Never paste passwords, one-time codes or full payment details.").font(.footnote).foregroundStyle(.secondary)
                    }.padding()
                }
                .background(Color(.systemGroupedBackground))
                .navigationTitle("Vigil").navigationBarTitleDisplayMode(.inline)
                .scrollDismissesKeyboard(.interactively)
                .toolbar { ToolbarItemGroup(placement: .keyboard) { Spacer(); Button("Done") { typing = false } } }
            }
        }
        .onChange(of: text) { _, _ in result = nil; speaker.stopSpeaking(at: .immediate) }
        .onChange(of: scene) { _, value in if value != .active { speaker.stopSpeaking(at: .immediate) } }
        .onDisappear { speaker.stopSpeaking(at: .immediate) }
        .task(id: image) {
            guard let selected = image else { return }
            importing = true
            defer { importing = false; image = nil }
            do {
                guard let data = try await selected.loadTransferable(type: Data.self) else { throw ScanError.noText }
                let words = try await Task.detached(priority: .userInitiated) { try recognize(data) }.value
                guard !Task.isCancelled else { return }
                text = words
                notice = "Check the extracted text for mistakes before continuing."
            } catch { notice = "Couldn’t read this image. Try a clearer screenshot or type the text." }
        }
    }
    private var importButton: some View {
        PhotosPicker(selection: $image, matching: .images) { Label("Screenshot", systemImage: "photo") }
    }
    private var exampleButton: some View { Button("Try an example") { text = example; notice = "Example message" } }
    private func findings(_ check: Inspection) -> some View {
        VStack(alignment: .leading, spacing: 14) {
            Label(check.heading, systemImage: check.signals.isEmpty ? "info.circle" : "exclamationmark.triangle.fill")
                .font(.title3.bold())
            if check.signals.isEmpty { Text(check.summary) }
            ForEach(check.signals, id: \.title) { signal in
                Divider()
                Text(signal.title).font(.headline)
                Text(signal.advice)
            }
            if !check.hosts.isEmpty {
                Text("Link hosts").font(.headline)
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

private struct GuideView: View {
    var body: some View {
        NavigationStack {
            List {
                Section("If you shared a password") {
                    Text("Open the official app directly. Change the password and any reused copies. Review active sessions, sign out unknown devices and turn on two-step verification.")
                }
                Section("If you sent money") {
                    Text("Contact your bank or payment provider immediately using the number on your card or its official app. Ask if the transfer can be stopped. Keep receipts and messages.")
                }
                Section("If someone took control") {
                    Text("Disconnect the session. Use another trusted device to reach your bank and change passwords. Ask official support to review your device settings.")
                }
                Section("If you haven’t responded") {
                    Text("Avoid the links and phone numbers in the message. Contact the sender using details you already had. Report spam in the original app.")
                }
            }.navigationTitle("Next steps")
        }
    }
}

private struct PrivacyView: View {
    var body: some View {
        NavigationStack {
            List {
                Section("Your data") {
                    Text("This iPhone version checks text and selected screenshots locally. It has no account, ads, analytics or saved check history. It does not read your inbox or monitor other apps.")
                    Text("Clear removes the text and result from this screen. Picking a photo gives Vigil access to that selection. Photos may retrieve it from iCloud.")
                    Text("Read advice speaks the guidance, never the message itself. Anyone nearby may hear it.")
                }
                Section("Limits") { Text("Vigil uses English-language rules. A legitimate message can trigger warnings, and scams can slip through. It cannot authenticate the sender, inspect other apps or scan iOS for malware.") }
                Section("Support") {
                    Text("AMDAN HOLDINGS LLC")
                    Link("Contact Vigil", destination: URL(string: "mailto:vigil@getonthejob.com")!)
                    Text("Please leave personal messages and sensitive information out of feedback.")
                }
            }.navigationTitle("Privacy")
        }
    }
}
