#if os(macOS)
import AppKit
import KeyfoldCore
import SwiftUI

extension MacShortcutAction {
    var label: (String, String) {
        switch self {
        case .show: ("shortcut.show", "macwindow")
        case .quickSearch: ("shortcut.quick", "magnifyingglass.circle")
        case .globalLock: ("shortcut.lock", "lock.shield")
        case .openSettings: ("shortcut.settings", "gearshape")
        case .lock: ("app.lockNow", "lock")
        case .find: ("app.search", "magnifyingglass")
        case .newItem: ("shortcut.new", "plus")
        case .sync: ("sync.now", "arrow.triangle.2.circlepath")
        case .newIdentity: ("auth.createNew", "person.badge.plus")
        case .migration: ("migrate.navTitle", "square.and.arrow.down.on.square")
        }
    }
}

public extension MacShortcuts {
    func shortcut(_ action: MacShortcutAction) -> KeyboardShortcut? {
        let code = self[action]
        guard code != 0, recording == nil else { return nil }
        var modifiers: EventModifiers = []
        if code & 0x100 != 0 { modifiers.insert(.command) }
        if code & 0x200 != 0 { modifiers.insert(.shift) }
        if code & 0x400 != 0 { modifiers.insert(.option) }
        if code & 0x800 != 0 { modifiers.insert(.control) }
        let key = UnicodeScalar(UInt8(truncatingIfNeeded: code))
        return KeyboardShortcut(KeyEquivalent(Character(String(key).lowercased())), modifiers: modifiers)
    }

    func keyLabels(_ action: MacShortcutAction) -> [String] {
        let code = self[action]
        guard code != 0 else { return [] }
        let key = UnicodeScalar(UInt8(truncatingIfNeeded: code))
        var labels: [String] = []
        if code & 0x800 != 0 { labels.append("⌃") }
        if code & 0x400 != 0 { labels.append("⌥") }
        if code & 0x200 != 0 { labels.append("⇧") }
        if code & 0x100 != 0 { labels.append("⌘") }
        labels.append(key == " " ? kfTr("shortcut.space") : String(key))
        return labels
    }

    func help(_ action: MacShortcutAction) -> String {
        let title = kfTr(action.label.0)
        let keys = keyLabels(action).joined()
        return keys.isEmpty ? title : "\(title) (\(keys))"
    }
}

enum MacSettingsPage: Hashable {
    case general, shortcuts, autofill, syncCenter, identitySecurity, browserExtension, cliAgent, migration

    static let groups: [(String, [Self])] = [
        ("settings.preferences", [.general, .shortcuts, .autofill]),
        ("settings.syncSecurity", [.syncCenter, .identitySecurity]),
        ("desktop.integrations", [.browserExtension, .cliAgent, .migration])
    ]

    var label: (title: String, hint: String, icon: String) {
        switch self {
        case .general: ("settings.general", "settings.generalHint", "slider.horizontal.3")
        case .shortcuts: ("shortcut.title", "desktop.keysHint", "keyboard")
        case .autofill: ("autofill.fillPassword", "desktop.macFillHint", "key")
        case .syncCenter: ("win.navSyncCenter", "desktop.syncHint", "arrow.triangle.2.circlepath")
        case .identitySecurity: ("win.navSecurity", "desktop.securityHint", "checkmark.shield")
        case .browserExtension: ("win.navChromeBridge", "desktop.browserHint", "puzzlepiece.extension")
        case .cliAgent: ("cli.navTitle", "desktop.cliHint", "terminal")
        case .migration: ("migrate.navTitle", "desktop.migrationHint", "square.and.arrow.down")
        }
    }
}

struct MacSettingsNavigation: View {
    @Binding var selection: MacSettingsPage
    var back: (() -> Void)?

    var body: some View {
        ScrollViewReader { reader in
            ScrollView {
                VStack(alignment: .leading, spacing: 4) {
                    if let back {
                        Button(action: back) { Label(kfTr("app.back"), systemImage: "chevron.left") }
                            .buttonStyle(.plain).foregroundStyle(Indigo21.brand)
                            .keyboardShortcut(.cancelAction)
                            .padding(.leading, 10).padding(.bottom, 12)
                    }
                    Text(kfTr("settings.title")).font(.system(size: 21, weight: .bold))
                        .padding(.leading, 10).padding(.bottom, 6)
                    ForEach(MacSettingsPage.groups.indices, id: \.self) { index in
                        if back == nil || index == 0 {
                            let group = MacSettingsPage.groups[index]
                            if index != 0 { Divider().padding(.horizontal, 10).padding(.top, 10) }
                            Text(kfTr(group.0))
                                .font(.system(size: 12, weight: .semibold)).foregroundStyle(Indigo21.sub)
                                .padding(.leading, 10).padding(.top, 10).padding(.bottom, 3)
                            ForEach(group.1, id: \.self) { page in
                                item(page).id(page)
                            }
                        }
                    }
                }
                .padding(.horizontal, 12).padding(.vertical, 20)
            }
            .onAppear { reader.scrollTo(selection) }
            .onChange(of: selection) { _, page in reader.scrollTo(page) }
        }
        .foregroundStyle(Indigo21.ink)
        .background(Indigo21.card)
    }

    private func item(_ page: MacSettingsPage) -> some View {
        let selected = page == selection
        let label = page.label
        return Button { selection = page } label: {
            HStack(spacing: 10) {
                Image(systemName: label.icon)
                    .font(.system(size: 15, weight: .medium))
                    .foregroundStyle(selected ? .white : Indigo21.brand)
                    .frame(width: 32, height: 32)
                    .background(selected ? Indigo21.action : Indigo21.tint, in: RoundedRectangle(cornerRadius: 10))
                VStack(alignment: .leading, spacing: 3) {
                    Text(kfTr(label.title)).font(.system(size: 13.5, weight: .semibold))
                    Text(kfTr(label.hint)).font(.system(size: 11.5))
                        .foregroundStyle(selected ? Indigo21.brand : Indigo21.sub)
                }
                .fixedSize(horizontal: false, vertical: true)
                Spacer(minLength: 0)
                if selected { Image(systemName: "chevron.right").font(.caption.bold()) }
            }
            .foregroundStyle(selected ? Indigo21.brand : Indigo21.ink)
            .padding(.horizontal, 10).padding(.vertical, 8)
            .frame(minHeight: 54)
            .background(selected ? Indigo21.tint : .clear, in: RoundedRectangle(cornerRadius: 13))
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .accessibilityAddTraits(selected ? .isSelected : [])
    }
}

struct MacSettingsDetail<Content: View>: View {
    let page: MacSettingsPage
    let subtitle: String
    var resetShortcuts: (() -> Void)? = nil
    @ViewBuilder var content: () -> Content

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 20) {
                VStack(alignment: .leading, spacing: 6) {
                    HStack {
                        Text(kfTr(page == .migration ? "settings.migration" : page.label.title))
                            .font(.system(size: 24, weight: .bold)).accessibilityAddTraits(.isHeader)
                        Spacer(minLength: 0)
                        if let resetShortcuts {
                            Button(action: resetShortcuts) {
                                Label(kfTr("shortcut.reset"), systemImage: "arrow.counterclockwise")
                            }
                            .buttonStyle(MacSettingsButtonStyle())
                        }
                    }
                    Text(subtitle).font(.system(size: 13)).foregroundStyle(Indigo21.sub)
                }
                content()
            }
            .frame(maxWidth: 760, alignment: .leading)
            .padding(24)
            .frame(maxWidth: .infinity)
        }
        .foregroundStyle(Indigo21.ink)
        .background(Indigo21.bg)
    }
}

struct MacSettingsButtonStyle: ButtonStyle {
    var primary = false

    func makeBody(configuration: Configuration) -> some View {
        configuration.label
            .font(.system(size: 13, weight: .semibold))
            .padding(.horizontal, 14).padding(.vertical, 9)
            .foregroundStyle(primary ? .white : Indigo21.brand)
            .background(primary ? Indigo21.action : Indigo21.tint, in: RoundedRectangle(cornerRadius: 9))
            .opacity(configuration.isPressed ? 0.75 : 1)
    }
}

struct MacSettingRow<Control: View>: View {
    let icon: String
    let title: String
    var hint: String? = nil
    var hintColor: Color = Indigo21.sub
    @ViewBuilder var control: () -> Control

    var body: some View {
        HStack(spacing: 12) {
            KeyfoldIconTile(icon, size: 32)
            VStack(alignment: .leading, spacing: 4) {
                Text(title).font(.system(size: 14, weight: .semibold))
                if let hint { Text(hint).font(.system(size: 12.5)).foregroundStyle(hintColor) }
            }
            .fixedSize(horizontal: false, vertical: true)
            Spacer(minLength: 0)
            control()
        }
        .padding(.horizontal, 16).padding(.vertical, 12)
        .frame(minHeight: hint == nil ? 56 : 70)
        .contentShape(Rectangle())
    }
}

struct MacSettingLink: View {
    let icon: String
    let title: String
    var hint: String? = nil
    var hintColor: Color = Indigo21.sub
    var value: String? = nil
    let action: () -> Void

    var body: some View {
        Button(action: action) {
            MacSettingRow(icon: icon, title: title, hint: hint, hintColor: hintColor) {
                HStack(spacing: 5) {
                    if let value { Text(value).font(.system(size: 13, weight: .medium)) }
                    Image(systemName: "chevron.right").font(.caption.bold())
                }
                .foregroundStyle(Indigo21.brand)
            }
        }
        .buttonStyle(.plain)
    }
}

struct MacKeycaps: View {
    let keys: [String]

    var body: some View {
        HStack(spacing: 4) {
            ForEach(keys, id: \.self) { key in
                Text(verbatim: key)
                    .font(.system(size: 13, weight: .semibold))
                    .frame(minWidth: 15, minHeight: 22).padding(.horizontal, 4)
                    .background(Indigo21.card, in: RoundedRectangle(cornerRadius: 5))
                    .overlay(RoundedRectangle(cornerRadius: 5).stroke(Indigo21.line))
            }
        }.fixedSize()
    }
}

/// Only local preferences are available before unlocking the workspace.
struct MacPreferencesView: View {
    @ObservedObject var vault: VaultController
    @Binding var page: MacSettingsPage
    @ObservedObject private var shortcuts = MacShortcuts.shared
    @ObservedObject private var i18n = KeyfoldLocalizationManager.shared
    @AppStorage(KeyfoldAppearance.preference) private var appearance = KeyfoldAppearance.system

    var body: some View {
        Group {
            switch page {
            case .shortcuts: keyboard
            case .autofill: autofill
            default: general
            }
        }
        .onChange(of: vault.isImportInProgress) { shortcuts.stopRecording() }
        .onChange(of: vault.isUnlocked) { shortcuts.stopRecording() }
        .onReceive(NotificationCenter.default.publisher(for: NSWindow.didResignKeyNotification)) { _ in
            shortcuts.stopRecording()
        }
        .onDisappear { shortcuts.stopRecording() }
    }

    private var general: some View {
        MacSettingsDetail(page: .general, subtitle: kfTr("desktop.generalIntro")) {
            SettingsGroup(title: kfTr("settings.appearance")) {
                HStack(spacing: 14) {
                    theme(.system, label: "lang.system")
                    theme(.light, label: "settings.light")
                    theme(.dark, label: "settings.dark")
                }.padding(16)
            }
            SettingsGroup(title: kfTr("lang.label")) {
                MacSettingRow(icon: "globe", title: kfTr("desktop.language")) {
                    Picker(kfTr("desktop.language"), selection: $i18n.selectedLocale) {
                        ForEach(KeyfoldLocale.allCases) { locale in
                            Text(locale.nativeDisplayName).tag(locale)
                        }
                    }
                    .labelsHidden().pickerStyle(.menu).fixedSize()
                }
            }
            SettingsGroup(title: kfTr("shortcut.title")) {
                settingsKey
                InsetDivider(leading: 60)
                MacSettingLink(icon: "keyboard", title: kfTr("shortcut.title"), value: kfTr("desktop.manageKeys")) {
                    page = .shortcuts
                }
            }
            MacUpdateSettings(usesHub: vault.profiles.contains { $0.synologyHub != nil })
        }
    }

    private func theme(_ option: KeyfoldAppearance, label: String) -> some View {
        let selected = option == appearance
        return Button { appearance = option } label: {
            VStack(spacing: 9) {
                ZStack {
                    sample(dark: option == .dark)
                    if option == .system {
                        sample(dark: true).mask(HStack(spacing: 0) { Color.clear; Color.white })
                    }
                }
                .frame(height: 69)
                .clipShape(RoundedRectangle(cornerRadius: 9))
                .padding(3)
                .overlay(RoundedRectangle(cornerRadius: 12).stroke(selected ? Indigo21.action : Indigo21.line, lineWidth: selected ? 2 : 1))
                Text(kfTr(label)).font(.system(size: 13, weight: .medium))
                    .foregroundStyle(selected ? Indigo21.brand : Indigo21.ink)
            }
        }
        .buttonStyle(.plain)
        .accessibilityAddTraits(selected ? .isSelected : [])
    }

    private func sample(dark: Bool) -> some View {
        HStack(spacing: 0) {
            VStack(spacing: 5) {
                Capsule().fill(Indigo21.keyhole).frame(height: 6)
                Capsule().fill(Indigo21.hint.opacity(0.4)).frame(height: 4)
                Capsule().fill(Indigo21.hint.opacity(0.4)).frame(height: 4)
                Spacer()
            }.padding(7).frame(maxWidth: 44).background(dark ? Indigo21.brandShadow : Indigo21.brandPale)
            VStack(spacing: 6) {
                ForEach(0..<2) { _ in
                    RoundedRectangle(cornerRadius: 4).fill(dark ? Indigo21.brandBase : .white)
                }
            }.padding(7)
        }
        .background(dark ? Color(hex: "#0B111C") : Color(hex: "#EDF1F8"))
        .accessibilityHidden(true)
    }

    private var settingsKey: some View {
        MacSettingRow(icon: "gearshape", title: kfTr("shortcut.settings")) {
            MacKeycaps(keys: ["⌘", ","])
        }
    }

    private var autofill: some View {
        MacSettingsDetail(page: .autofill, subtitle: kfTr("desktop.fillIntro")) {
            if vault.isUnlocked { AutoFillSettingsCard(vault: vault).toggleStyle(.switch) }
            SettingsGroup(title: kfTr("win.navChromeBridge")) {
                MacSettingRow(icon: "puzzlepiece.extension", title: kfTr("desktop.openExtension"), hint: "Chrome / Edge") {
                    MacKeycaps(keys: ["⇧", "⌘", "9"])
                }
                InsetDivider(leading: 60)
                Text(kfTr("shortcut.browserHint", ["keys": "⇧⌘9"]))
                    .foregroundStyle(Indigo21.sub).textSelection(.enabled)
                    .frame(maxWidth: .infinity, alignment: .leading).padding(16)
                if vault.isUnlocked {
                    InsetDivider(leading: 60)
                    MacSettingLink(icon: "globe", title: kfTr("desktop.manageBrowser")) { page = .browserExtension }
                }
            }
        }
    }

    private var keyboard: some View {
        MacSettingsDetail(page: .shortcuts,
                          subtitle: kfTr(vault.isUnlocked ? "shortcut.hint" : "shortcut.unlock"),
                          resetShortcuts: vault.isUnlocked ? { shortcuts.restoreDefaults() } : nil) {
            Group {
                section("shortcut.global", actions: MacShortcutAction.global)
                section("shortcut.local", actions: MacShortcutAction.allCases.filter { !MacShortcutAction.global.contains($0) })
            }
            .disabled(!vault.isUnlocked)
            MacSettingLink(icon: "puzzlepiece.extension", title: kfTr("desktop.browserKeys"), value: kfTr("autofill.fillPassword")) {
                page = .autofill
            }
        }
        .safeAreaInset(edge: .top) {
            if let error = shortcuts.errorKey {
                Label(kfTr(error), systemImage: "exclamationmark.circle")
                    .foregroundStyle(Indigo21.danger).padding(12)
                    .frame(maxWidth: .infinity).background(Indigo21.dangerBg)
            }
        }
    }

    private func section(_ title: String, actions: [MacShortcutAction]) -> some View {
        SettingsGroup(title: kfTr(title)) {
            ForEach(actions, id: \.self) { action in
                if action != actions.first { InsetDivider(leading: 56) }
                row(action)
                if action == .lock {
                    InsetDivider(leading: 56)
                    settingsKey
                }
            }
        }
    }

    private func row(_ action: MacShortcutAction) -> some View {
        let recording = shortcuts.recording == action
        let keys = shortcuts.keyLabels(action)
        let title = kfTr(action.label.0)
        return HStack(spacing: 12) {
            KeyfoldIconTile(action.label.1, size: 30)
            VStack(alignment: .leading, spacing: 2) {
                Text(title).font(.system(size: 14, weight: .medium))
                if shortcuts.unavailable.contains(action) {
                    Text(kfTr("shortcut.occupied")).font(.caption).foregroundStyle(Indigo21.danger)
                }
            }
            Spacer(minLength: 0)
            HStack(spacing: 0) {
                Button {
                    shortcuts.record(action)
                } label: {
                    HStack(spacing: 4) {
                        if recording || keys.isEmpty {
                            Text(kfTr(recording ? "shortcut.record" : "shortcut.unset"))
                                .foregroundStyle(recording ? Indigo21.brand : Indigo21.sub)
                        } else {
                            MacKeycaps(keys: keys)
                        }
                    }
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
                    .contentShape(Rectangle())
                }
                .accessibilityLabel(title)
                .accessibilityValue(recording ? kfTr("shortcut.record") : keys.joined())
                if !keys.isEmpty && !recording {
                    Button { shortcuts.assign(0, to: action) } label: {
                        Image(systemName: "xmark.circle.fill").foregroundStyle(Indigo21.muted)
                            .frame(width: 30, height: 32).contentShape(Rectangle())
                    }
                    .accessibilityLabel(kfTr("shortcut.clear") + " " + title)
                    .help(kfTr("shortcut.clear"))
                }
            }
            .buttonStyle(.plain)
            .frame(minWidth: 150, idealWidth: 190, maxWidth: 202, minHeight: 34)
            .background(recording ? Indigo21.tint : Indigo21.tray, in: RoundedRectangle(cornerRadius: 10))
            .overlay(RoundedRectangle(cornerRadius: 10).stroke(recording ? Indigo21.brand : Indigo21.line, lineWidth: 1))
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 7)
    }
}
#endif
