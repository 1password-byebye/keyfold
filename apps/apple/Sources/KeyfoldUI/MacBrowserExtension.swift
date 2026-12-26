#if os(macOS)
import AppKit
import CryptoKit
import KeyfoldCore
import SwiftUI

enum MacExtensionBrowser: String, CaseIterable {
    case safari = "Safari"
    case chrome = "Google Chrome"
    case edge = "Microsoft Edge"
    case brave = "Brave Browser"
    case chromium = "Chromium"

    var bundleID: String {
        switch self {
        case .safari: "com.apple.Safari"
        case .chrome: "com.google.Chrome"
        case .edge: "com.microsoft.edgemac"
        case .brave: "com.brave.Browser"
        case .chromium: "org.chromium.Chromium"
        }
    }

    @MainActor var application: URL? {
        NSWorkspace.shared.urlForApplication(withBundleIdentifier: bundleID)
    }

    @MainActor static var preferred: Self {
        guard let web = URL(string: "https://example.com"),
              let app = NSWorkspace.shared.urlForApplication(toOpen: web),
              let bundleID = Bundle(url: app)?.bundleIdentifier else { return .safari }
        return allCases.first { $0.bundleID == bundleID } ?? .safari
    }

    var supportFolder: String {
        switch self {
        case .chrome: "Google/Chrome"
        case .edge: "Microsoft Edge"
        case .brave: "BraveSoftware/Brave-Browser"
        case .chromium: "Chromium"
        case .safari: ""
        }
    }

    var extensionsPage: String {
        switch self {
        case .edge: "edge://extensions/"
        case .brave: "brave://extensions/"
        case .chrome, .chromium: "chrome://extensions/"
        case .safari: ""
        }
    }
}

private struct ExtensionDistribution: Decodable {
    let unpackedKey: String
    let chromeWebStoreId: String?
    let edgeAddonsId: String?

    static let bundled: Self? = {
        guard let url = Bundle.main.url(forResource: "distribution", withExtension: "json", subdirectory: "Browser"),
              let data = try? Data(contentsOf: url) else { return nil }
        return try? JSONDecoder().decode(Self.self, from: data)
    }()

    // Only allow a product ID. The store origin cannot be supplied by the user.
    func listing(for browser: MacExtensionBrowser) throws -> URL? {
        let edge = browser == .edge && edgeAddonsId != nil
        guard let id = edge ? edgeAddonsId : chromeWebStoreId else { return nil }
        let base = edge ? "https://microsoftedge.microsoft.com/addons/detail/" : "https://chromewebstore.google.com/detail/"
        guard id.utf8.count == 32, id.utf8.allSatisfy({ (97...112).contains($0) }),
              let url = URL(string: base + id) else { throw URLError(.badURL) }
        return url
    }
}

// Generate the exact same ID as Chromium for the bundled public key.
public enum MacExtensionRegistration {
    private static func extensionID(_ browser: MacExtensionBrowser) throws -> String {
        guard let config = ExtensionDistribution.bundled else { throw URLError(.fileDoesNotExist) }
        if let listing = try config.listing(for: browser) { return listing.lastPathComponent }
        guard let key = Data(base64Encoded: config.unpackedKey), !key.isEmpty else { throw URLError(.badURL) }
        let alphabet = Array("abcdefghijklmnop")
        return String(SHA256.hash(data: key).prefix(16).flatMap { byte in
            [alphabet[Int(byte >> 4)], alphabet[Int(byte & 15)]]
        })
    }

    static let allowedOrigins: Set<String> = Set(MacExtensionBrowser.allCases.compactMap { browser in
        guard browser != .safari, let id = try? extensionID(browser) else { return nil }
        return "chrome-extension://\(id)"
    })

    public static func accepts(_ origin: String) -> Bool {
        allowedOrigins.contains { origin == $0 + "/" }
    }

    // Use the macOS folder picker to get a one-time sandbox grant. No script,
    // admin privileges, broad entitlement or retained security bookmark.
    @MainActor static func install(_ browser: MacExtensionBrowser) async throws -> Bool {
        guard browser != .safari, let executable = Bundle.main.executableURL,
              let home = getpwuid(getuid())?.pointee.pw_dir else { throw URLError(.fileDoesNotExist) }
        let id = try extensionID(browser)
        let root = URL(fileURLWithPath: String(cString: home), isDirectory: true)
            .appending(path: "Library/Application Support/").appending(path: browser.supportFolder)
        let folder = "NativeMessagingHosts"
        let target = root.appending(path: folder, directoryHint: .isDirectory)
        let picker = NSOpenPanel()
        picker.canChooseFiles = false
        picker.canChooseDirectories = true
        picker.allowsMultipleSelection = false
        picker.directoryURL = root
        picker.prompt = kfTr("bridge.selectFolder")
        picker.message = kfTr("bridge.folderHint", ["folder": browser.supportFolder])
        guard await picker.begin() == .OK, let url = picker.url else { return false }
        let scoped = url.startAccessingSecurityScopedResource()
        defer { if scoped { url.stopAccessingSecurityScopedResource() } }
        let selected = url.standardizedFileURL.path
        guard selected == root.standardizedFileURL.path || selected == target.standardizedFileURL.path else {
            throw URLError(.noPermissionsToReadFile)
        }
        let directory = selected == root.standardizedFileURL.path ? url.appending(path: folder) : url
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        guard try directory.resourceValues(forKeys: [.isSymbolicLinkKey]).isSymbolicLink != true
        else { throw URLError(.noPermissionsToReadFile) }
        let manifest: [String: Any] = [
            "name": KeyfoldBuild.nativeHostName, "description": "Keyfold", "type": "stdio",
            "path": executable.path, "allowed_origins": ["chrome-extension://\(id)/"]
        ]
        try JSONSerialization.data(withJSONObject: manifest, options: [.prettyPrinted, .withoutEscapingSlashes])
            .write(to: directory.appending(path: KeyfoldBuild.nativeHostName + ".json"), options: .atomic)
        return true
    }
}

struct MacBrowserPrompt: View {
    let prompt: MacBrowserBridge.Prompt
    let decide: (Bool) -> Void

    var body: some View {
        VStack(spacing: 18) {
            KeyfoldBrandIcon(width: 56)
            Text(kfTr(prompt.enterInBrowser ? "bridge.codeTitle" : "bridge.allowTitle",
                      ["browser": prompt.browser]))
                .font(.title2.bold())
                .foregroundStyle(Indigo21.ink)
            Text(verbatim: prompt.code)
                .font(.system(size: 36, weight: .semibold, design: .monospaced))
                .tracking(5)
                .foregroundStyle(Indigo21.brandBase)
                .frame(maxWidth: .infinity)
                .padding(.vertical, 14)
                .background(Indigo21.card, in: RoundedRectangle(cornerRadius: 14))
                .privacySensitive()
            Text(kfTr(prompt.enterInBrowser ? "bridge.codeHelp" : "bridge.compare"))
                .foregroundStyle(Indigo21.sub)
                .fixedSize(horizontal: false, vertical: true)
            HStack {
                if !prompt.enterInBrowser {
                    IndigoPrimaryButton(kfTr("bridge.allow")) { decide(true) }
                }
                IndigoSecondaryButton(kfTr("bridge.deny")) { decide(false) }
                    .keyboardShortcut(.cancelAction)
            }
        }
        .multilineTextAlignment(.center)
        .padding(30)
        .frame(width: 396)
        .background(Indigo21.bg)
        .interactiveDismissDisabled()
    }
}

struct MacBrowserExtensionView: View {
    @ObservedObject var vault: VaultController
    @Binding var browser: MacExtensionBrowser
    let onToast: (String) -> Void
    let onAutoFill: () -> Void
    @State private var showFallback = false
    @State private var preparing = false
    @State private var confirmForget = false
    @ObservedObject private var bridge = MacBrowserBridge.shared

    var body: some View {
        MacSettingsDetail(page: .browserExtension, subtitle: kfTr("desktop.browserIntro")) {
            SettingsGroup(title: kfTr("extension.choose")) {
                ViewThatFits(in: .horizontal) {
                    picker.pickerStyle(.segmented).fixedSize()
                    picker.pickerStyle(.menu)
                }
                .disabled(preparing)
                .frame(maxWidth: .infinity).padding(14)
                InsetDivider(leading: 16)
                MacSettingRow(icon: "globe", title: browser.rawValue,
                              hint: kfTr(browser == .safari ? "extension.macSystem" : "extension.macLocal")) {
                    Text(kfTr(browser.application == nil ? "extension.notDetected" : "extension.detected"))
                        .foregroundStyle(Indigo21.sub)
                }
            }
            if browser != .safari {
                installer
                GroupedCard {
                    MacSettingRow(icon: "lock.shield", title: kfTr("win.chromeShareTitle"), hint: connectionStatus) {
                        Toggle(kfTr("win.chromeShareTitle"), isOn: $bridge.enabled)
                            .toggleStyle(.switch).labelsHidden().tint(Indigo21.action)
                    }
                    InsetDivider(leading: 60)
                    MacSettingLink(icon: "link.badge.plus", title: kfTr("bridge.forget")) { confirmForget = true }
                        .confirmationDialog(kfTr("bridge.forgetConfirm"), isPresented: $confirmForget, titleVisibility: .visible) {
                            Button(kfTr("bridge.forget"), role: .destructive) {
                                do { try bridge.forget() }
                                catch { onToast(kfTr("extension.registerFailed")) }
                            }
                        }
                }
            }
            GroupedCard {
                MacSettingLink(icon: "keyboard", title: kfTr("autofill.fillPassword"),
                               hint: kfTr("desktop.macFillHint"), action: onAutoFill)
            }
        }
        .onChange(of: browser) { showFallback = false }
    }

    private var picker: some View {
        Picker(kfTr("extension.choose"), selection: $browser) {
            ForEach(MacExtensionBrowser.allCases, id: \.self) { item in
                Text(item.rawValue).tag(item)
            }
        }.labelsHidden()
    }

    private var connectionStatus: String? {
        guard bridge.enabled else { return nil }
        return kfTr(bridge.connected ? "chrome.channelDesktop" :
                    (bridge.autoConnectAvailable ? "win.chromePipeWaiting" :
                     (bridge.available ? "bridge.manualMac" : "extension.registerFailed")))
    }

    @ViewBuilder private var installer: some View {
        if let config = ExtensionDistribution.bundled,
           let resources = Bundle.main.resourceURL {
            let folder = resources.appending(path: "Browser/Keyfold", directoryHint: .isDirectory)
            switch Result(catching: { try config.listing(for: browser) }) {
            case .failure:
                Text(kfTr("extension.invalidStore")).foregroundStyle(Indigo21.danger)
            case .success(let listing):
                if listing == nil && !FileManager.default.fileExists(atPath: folder.appending(path: "manifest.json").path) {
                    Text(kfTr("extension.missingBundle")).foregroundStyle(Indigo21.danger)
                } else if let page = listing ?? URL(string: browser.extensionsPage) {
                    setupCard(page: page, folder: listing == nil ? folder : nil)
                }
            }
        } else {
            Text(kfTr("extension.missingBundle")).foregroundStyle(Indigo21.danger)
        }
    }

    private func setupCard(page: URL, folder: URL?) -> some View {
        GroupedCard {
            VStack(alignment: .leading, spacing: 14) {
                Text(kfTr(folder == nil ? "extension.storeGuide" : "extension.localGuide"))
                if folder != nil {
                    Text("1. " + kfTr("extension.developer"))
                    Text("2. " + kfTr("extension.drag"))
                }
                IndigoPrimaryButton(
                    kfTr(folder == nil ? "extension.openStore" : "extension.prepare"),
                    systemImage: "arrow.up.forward.app"
                ) {
                    Task {
                        guard !preparing else { return }
                        preparing = true
                        defer { preparing = false }
                        do {
                            // Only ask for a folder if automatic discovery cannot bind locally.
                            if !bridge.autoConnectAvailable {
                                guard bridge.available else { throw URLError(.cannotConnectToHost) }
                                guard try await MacExtensionRegistration.install(browser) else { return }
                            }
                        } catch {
                            onToast(kfTr("extension.registerFailed"))
                            return
                        }
                        if let app = browser.application {
                            // An external chrome:// URL can be silently dropped by the browser.
                            let guide = folder?.deletingLastPathComponent().appending(path: "setup/index.html")
                            _ = try? await NSWorkspace.shared.open([guide ?? page], withApplicationAt: app, configuration: .init())
                        }
                        if let folder { NSWorkspace.shared.activateFileViewerSelecting([folder]) }
                        showFallback = true
                    }
                }
                .disabled(preparing)
                if showFallback || browser.application == nil {
                    Text(kfTr("extension.openManually", ["browser": browser.rawValue]))
                    copyRow(page.absoluteString, title: kfTr("extension.copyPage"))
                    if let folder {
                        DisclosureGroup(kfTr("extension.fallbackMac")) {
                            copyRow(folder.path, title: kfTr("extension.copyPath"))
                        }
                    }
                }
            }
            .font(.system(size: 14))
            .padding(18)
        }
    }

    private func copyRow(_ value: String, title: String) -> some View {
        HStack {
            Text(value).font(.caption.monospaced()).textSelection(.enabled)
            Spacer()
            Button(title) {
                NSPasteboard.general.clearContents()
                if NSPasteboard.general.setString(value, forType: .string) {
                    onToast(kfTr("app.copied", ["label": value]))
                }
            }
        }
    }
}
#endif
