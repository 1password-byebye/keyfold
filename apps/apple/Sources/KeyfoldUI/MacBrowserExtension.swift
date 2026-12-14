#if os(macOS)
import AppKit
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

    var extensionsPage: String {
        switch self {
        case .edge: "edge://extensions/"
        case .brave: "brave://extensions/"
        case .chrome, .chromium: "chrome://extensions/"
        case .safari: ""
        }
    }
}

struct MacBrowserList: View {
    @Binding var selection: MacExtensionBrowser

    var body: some View {
        List(MacExtensionBrowser.allCases, id: \.self, selection: $selection) { browser in
            HStack(spacing: 10) {
                if let app = browser.application {
                    Image(nsImage: NSWorkspace.shared.icon(forFile: app.path))
                        .resizable().frame(width: 32, height: 32)
                } else {
                    Image(systemName: "globe").frame(width: 32, height: 32)
                }
                VStack(alignment: .leading, spacing: 3) {
                    Text(browser.rawValue).font(.headline)
                    Text(kfTr(browser.application == nil ? "extension.notDetected" : "extension.detected"))
                        .font(.caption).foregroundStyle(.secondary)
                }
            }
            .padding(.vertical, 5)
        }
        .navigationTitle(kfTr("extension.choose"))
    }
}

private struct ExtensionDistribution: Decodable {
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

struct MacBrowserExtensionView: View {
    @ObservedObject var vault: VaultController
    let browser: MacExtensionBrowser
    let onToast: (String) -> Void
    @State private var showFallback = false

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 18) {
                Text(kfTr("win.navChromeBridge"))
                    .font(.system(size: 26, weight: .bold))
                Text(browser.rawValue).font(.title3.bold())
                if browser == .safari {
                    Text(kfTr("extension.macSystem")).foregroundStyle(Indigo21.sub)
                    AutoFillSettingsCard(vault: vault)
                } else {
                    Text(kfTr("extension.macLocal")).foregroundStyle(Indigo21.sub)
                    installer
                }
            }
            .frame(maxWidth: 700, alignment: .leading)
            .padding(28)
            .foregroundStyle(Indigo21.ink)
            .fixedSize(horizontal: false, vertical: true)
        }
        .background(Indigo21.bg)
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
                        if let app = browser.application {
                            // An external chrome:// URL can be silently dropped by the browser.
                            let guide = folder?.deletingLastPathComponent().appending(path: "setup/index.html")
                            _ = try? await NSWorkspace.shared.open([guide ?? page], withApplicationAt: app, configuration: .init())
                        }
                        if let folder { NSWorkspace.shared.activateFileViewerSelecting([folder]) }
                        showFallback = true
                    }
                }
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
