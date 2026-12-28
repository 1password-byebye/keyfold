#if os(macOS)
import AppKit
import KeyfoldCore
import SwiftUI

/// What the settings show about updates. The app target runs them with Sparkle in a subclass, because
/// this package is also part of the iOS app. This class alone stands for a build without updates.
@MainActor
open class MacUpdates: NSObject, ObservableObject {
    public struct Offer: Codable {
        let version: String
        let notes: URL?
        let size: UInt64

        public init(version: String, notes: URL?, size: UInt64) {
            self.version = version
            self.notes = notes
            self.size = size
        }
    }

    public enum Step: Equatable {
        case idle, checking, downloading(Double), ready
    }

    /// Replaced once, before the first window appears.
    public static var shared = MacUpdates()

    public let version = Bundle.main.object(forInfoDictionaryKey: "KeyfoldVersion") as? String ?? ""
    @Published public var offer: Offer?
    @Published public var step = Step.idle
    @Published public var errorKey: String?
    @Published public var checkedAt: Date?
    /// Nil until the user has answered the question.
    @Published public var automatic: Bool?

    open var supported: Bool { false }
    open func check() {}
    open func download() {}
    open func restart() {}
    open func setAutomatic(_ on: Bool) {}
}

/// The installed version, and every step from a check to the restart.
struct MacUpdateSettings: View {
    let usesHub: Bool
    @ObservedObject private var updates = MacUpdates.shared

    var body: some View {
        SettingsGroup(title: kfTr("update.title")) {
            MacSettingRow(icon: "arrow.down.app", title: title, hint: hint,
                          hintColor: updates.errorKey == nil ? Indigo21.sub : Indigo21.pending) { action }
                .onChange(of: updates.step == .ready || updates.errorKey != nil) { _, done in
                    if done { AccessibilityNotification.Announcement(title).post() }
                }
            if case let .downloading(progress) = updates.step {
                ProgressView(value: progress).tint(Indigo21.action)
                    .padding(.leading, 60).padding(.trailing, 16).padding(.bottom, 14)
            }
            if let offer = updates.offer {
                if usesHub {
                    Text(kfTr("update.hubFirst")).font(.system(size: 12.5)).foregroundStyle(Indigo21.sub)
                        .fixedSize(horizontal: false, vertical: true)
                        .padding(.leading, 60).padding(.trailing, 16).padding(.bottom, 14)
                }
                if let notes = offer.notes { link("doc.text", "update.notes", notes) }
            }
            if updates.errorKey != nil, let page = URL(string: "https://1password-byebye.github.io/keyfold/") {
                link("globe", "update.downloadPage", page)
            }
            if updates.supported {
                InsetDivider(leading: 60)
                MacSettingRow(icon: "clock.arrow.circlepath", title: kfTr("update.auto"), hint: kfTr("update.autoHint")) {
                    Toggle(kfTr("update.auto"), isOn: Binding(
                        get: { updates.automatic == true }, set: { updates.setAutomatic($0) }
                    ))
                    .toggleStyle(.switch).labelsHidden().tint(Indigo21.action)
                }
            }
        }
    }

    private var title: String {
        guard let version = updates.offer?.version else { return "Keyfold \(updates.version)" }
        return switch updates.step {
        case .downloading: kfTr("update.downloading", ["version": version])
        case .ready: kfTr("update.ready", ["version": version])
        default: kfTr("update.available", ["version": version])
        }
    }

    private var hint: String? {
        if !updates.supported { return updates.version.hasSuffix("-dev") ? kfTr("update.devBuild") : nil }
        if let errorKey = updates.errorKey { return kfTr(errorKey) }
        switch updates.step {
        case .checking: return kfTr("update.checking")
        case .downloading(let progress): return "\(Int(progress * 100))%"
        case .ready: return kfTr("update.quitHint")
        case .idle: break
        }
        if let offer = updates.offer {
            let size = String(format: "%.1f MB", Double(offer.size) / 1e6)
            return kfTr("update.current", ["version": updates.version]) + " · " + size
        }
        guard let checkedAt = updates.checkedAt else { return nil }
        let locale = KeyfoldLocalizationManager.shared.effectiveFoundationLocale
        let date = checkedAt.formatted(Date.FormatStyle(date: .abbreviated, time: .shortened, locale: locale))
        return kfTr("update.latest") + " · " + kfTr("update.lastChecked", ["date": date])
    }

    @ViewBuilder private var action: some View {
        if updates.supported {
            switch updates.step {
            case .idle where updates.offer == nil:
                Button(kfTr("update.check")) { updates.check() }.buttonStyle(MacSettingsButtonStyle())
            case .idle:
                Button(kfTr("update.download")) { updates.download() }
                    .buttonStyle(MacSettingsButtonStyle(primary: true))
            case .ready:
                Button(kfTr("update.restart")) { updates.restart() }
                    .buttonStyle(MacSettingsButtonStyle(primary: true))
            case .checking, .downloading: EmptyView()
            }
        }
    }

    @ViewBuilder private func link(_ icon: String, _ title: String, _ url: URL) -> some View {
        InsetDivider(leading: 60)
        MacSettingLink(icon: icon, title: kfTr(title)) { NSWorkspace.shared.open(url) }
    }
}

extension View {
    /// Asked once. Escape is an answer too.
    func asksAboutUpdates(_ isPresented: Binding<Bool>) -> some View {
        alert(kfTr("update.askTitle"), isPresented: isPresented) {
            Button(kfTr("update.askOn")) { MacUpdates.shared.setAutomatic(true) }
            Button(kfTr("update.askOff"), role: .cancel) { MacUpdates.shared.setAutomatic(false) }
        } message: {
            Text(kfTr("update.askText"))
        }
    }
}
#endif
