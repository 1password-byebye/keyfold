#if os(macOS)
import AppKit
import KeyfoldCLIInstall
import KeyfoldCore
import SwiftUI

struct MacCLIApprovalSheet: View {
    let prompt: CLIApprovalPrompt
    @ObservedObject var bridge: MacCLIBridge
    @State private var grantWindow: Bool
    @State private var showPasswordField: Bool
    @State private var masterPassword: String = ""
    @State private var isVerifying: Bool = false
    @State private var errorMessage: String?

    init(prompt: CLIApprovalPrompt, bridge: MacCLIBridge) {
        self.prompt = prompt
        self.bridge = bridge
        self._grantWindow = State(initialValue: prompt.allowWindowOption && prompt.tier != .l2SecretRead)
        self._showPasswordField = State(initialValue: !prompt.canUseBiometry)
    }

    private var tierBadgeColor: Color {
        switch prompt.tier {
        case .l0Metadata: Indigo21.brandBase
        case .l1RunInject: Indigo21.brandBase
        case .l2SecretRead: Indigo21.pending
        case .l3Write: Indigo21.danger
        }
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            HStack(spacing: 12) {
                KeyfoldBrandIcon(width: 42)
                VStack(alignment: .leading, spacing: 3) {
                    HStack(spacing: 6) {
                        Text(prompt.tier.rawValue)
                            .font(.caption.bold().monospaced())
                            .padding(.horizontal, 7)
                            .padding(.vertical, 2)
                            .background(tierBadgeColor.opacity(0.14), in: Capsule())
                            .foregroundStyle(tierBadgeColor)
                        if prompt.isVaultLocked {
                            Text(kfTr("cli.lockedWillUnlock"))
                                .font(.caption.weight(.medium))
                                .padding(.horizontal, 7)
                                .padding(.vertical, 2)
                                .background(Indigo21.pending.opacity(0.14), in: Capsule())
                                .foregroundStyle(Indigo21.pending)
                        }
                    }
                    Text(prompt.summaryTitle)
                        .font(.title3.bold())
                        .foregroundStyle(Indigo21.ink)
                }
                Spacer()
            }

            // Long values scroll, so that the buttons stay on the screen.
            ViewThatFits(in: .vertical) {
                details
                ScrollView { details }.scrollIndicatorsFlash(onAppear: true)
            }
            .frame(maxHeight: 340)
            .background(Indigo21.card, in: RoundedRectangle(cornerRadius: 12))
            .overlay(RoundedRectangle(cornerRadius: 12).stroke(Indigo21.line, lineWidth: 0.8))

            if prompt.operation == "delete_item" {
                Text(kfTr("item.recentlyDeletedNotice"))
                    .font(.caption)
                    .foregroundStyle(Indigo21.sub)
            }

            if prompt.allowWindowOption {
                Toggle(
                    kfTr("cli.grantWindowToggle", ["minutes": "\(max(1, prompt.defaultWindowSeconds / 60))"]),
                    isOn: $grantWindow
                )
                .font(.callout)
                .foregroundStyle(Indigo21.ink)
            }

            if showPasswordField {
                VStack(alignment: .leading, spacing: 6) {
                    Text(kfTr("cli.masterPasswordHint"))
                        .font(.caption)
                        .foregroundStyle(Indigo21.sub)
                    SecureField(kfTr("auth.masterPasswordPlaceholder"), text: $masterPassword)
                        .textFieldStyle(.roundedBorder)
                        .onSubmit { triggerMasterPasswordApproval() }
                }
            }

            if let errorMessage {
                Text(errorMessage)
                    .font(.caption)
                    .foregroundStyle(Indigo21.danger)
            }

            HStack(spacing: 10) {
                IndigoSecondaryButton(kfTr("bridge.deny")) {
                    bridge.denyPending(prompt)
                }
                .keyboardShortcut(.cancelAction)
                .frame(width: 120)

                if showPasswordField {
                    IndigoPrimaryButton(kfTr("cli.approvePassword"), systemImage: "key.fill") {
                        triggerMasterPasswordApproval()
                    }
                    .disabled(masterPassword.isEmpty)
                } else {
                    IndigoPrimaryButton(kfTr("cli.approveBiometry"), systemImage: "lock.shield") {
                        triggerBiometryApproval()
                    }
                }
            }
            .disabled(isVerifying)

            if prompt.canUseBiometry {
                Button(kfTr(showPasswordField ? "cli.approveBiometry" : "cli.useMasterPassword")) {
                    if showPasswordField { triggerBiometryApproval() } else { showPasswordField = true }
                }
                .buttonStyle(.link)
                .disabled(isVerifying)
                .frame(maxWidth: .infinity)
            }
        }
        .padding(24)
        .frame(width: 460)
        .background(Indigo21.bg)
        .interactiveDismissDisabled()
    }

    /// What the command asks for. All of it is untrusted text.
    private var details: some View {
        VStack(alignment: .leading, spacing: 8) {
            // Names may be long, and must not push what follows out of sight.
            if let name = prompt.proposedSessionName ?? prompt.agentName, !name.isEmpty {
                detailRow(kfTr("cli.fieldSession"), value: name).lineLimit(2)
            }
            if !prompt.proposedCapabilities.isEmpty {
                detailRow(kfTr("cli.fieldCaps"), value: prompt.proposedCapabilities.joined(separator: ", "))
            }
            if let ttl = prompt.proposedTTLSeconds {
                detailRow(kfTr("cli.fieldTTL"), value: "\((ttl + 59) / 60)m")
            }
            if !prompt.targetVaults.isEmpty {
                detailRow(kfTr("cli.fieldVault"), value: prompt.targetVaults.joined(separator: ", "))
                    .lineLimit(prompt.changes.isEmpty ? nil : 2)
            }
            // The changes of a new item name it in full.
            if !prompt.targetItems.isEmpty, prompt.operation != "save_item" {
                detailRow(kfTr("cli.fieldTarget"), value: prompt.targetItems.joined(separator: ", "))
                    .lineLimit(prompt.changes.isEmpty ? nil : 2)
            }
            ForEach(prompt.changes, id: \.field) { change in
                detailRow(kfTr("cli.field.\(change.field)"), text: changeText(change))
            }
            if let cmd = prompt.commandPreview, !cmd.isEmpty {
                VStack(alignment: .leading, spacing: 4) {
                    Text(kfTr("cli.fieldCommand"))
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(Indigo21.sub)
                    Text(verbatim: cmd)
                        .font(.caption.monospaced())
                        .foregroundStyle(Indigo21.ink)
                        .padding(8)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .background(Indigo21.bg, in: RoundedRectangle(cornerRadius: 8))
                }
            }
            detailRow(
                kfTr("cli.fieldSource"),
                value: prompt.clientCwd.isEmpty
                    ? prompt.terminalHint
                    : "\(prompt.terminalHint) · \(prompt.clientCwd)"
            )
        }
        .padding(14)
    }

    private func changeText(_ change: CLIFieldChange) -> Text {
        let after = change.after.isEmpty ? kfTr("cli.changeCleared") : change.after
        let new = Text(verbatim: change.secret && !change.cleared ? kfTr("cli.changeSecret") : after).bold()
        guard !change.before.isEmpty else { return new }
        return Text("\(Text(verbatim: change.before).foregroundStyle(Indigo21.sub)) → \(new)")
    }

    private func detailRow(_ label: String, value: String) -> some View {
        detailRow(label, text: Text(verbatim: value))
    }

    private func detailRow(_ label: String, text: Text) -> some View {
        HStack(alignment: .top, spacing: 8) {
            Text(label)
                .font(.caption.weight(.semibold))
                .foregroundStyle(Indigo21.sub)
                .frame(width: 72, alignment: .leading)
            text
                .font(.caption)
                .foregroundStyle(Indigo21.ink)
                .textSelection(.enabled)
                .fixedSize(horizontal: false, vertical: true)
            Spacer(minLength: 0)
        }
    }

    private func triggerBiometryApproval() {
        guard !isVerifying else { return }
        isVerifying = true
        errorMessage = nil
        Task {
            let err = await bridge.approvePendingWithBiometry(
                prompt,
                grantWindow: grantWindow,
                allowPlainRead: prompt.tier == .l2SecretRead && !bridge.alwaysConfirmSecretRead
            )
            isVerifying = false
            if let err {
                errorMessage = err
                showPasswordField = true
            }
        }
    }

    private func triggerMasterPasswordApproval() {
        guard !isVerifying, !masterPassword.isEmpty else { return }
        isVerifying = true
        errorMessage = nil
        let pw = masterPassword
        masterPassword = ""
        Task {
            let err = await bridge.approvePendingWithMasterPassword(
                pw,
                for: prompt,
                grantWindow: grantWindow,
                allowPlainRead: prompt.tier == .l2SecretRead && !bridge.alwaysConfirmSecretRead
            )
            isVerifying = false
            if let err {
                errorMessage = err
            }
        }
    }
}

struct MacCLISettingsView: View {
    @ObservedObject var vault: VaultController
    @ObservedObject private var bridge = MacCLIBridge.shared
    let onToast: (String) -> Void
    @State private var installingCLI = false
    @State private var installedCLIPath: String?

    private static let windowOptions: [(labelKey: String, seconds: Int)] = [
        ("cli.windowEveryTime", 0),
        ("cli.window5m", 300),
        ("cli.window10m", 600),
        ("cli.window30m", 1800),
    ]

    private var bundledCLIBinary: URL? {
        guard let url = Bundle.main.resourceURL?.appendingPathComponent("bin/kfold"),
              FileManager.default.isExecutableFile(atPath: url.path)
        else { return nil }
        return url
    }

    private var symlinkCommand: String {
        let target = bundledCLIBinary?.path ?? "/Applications/Keyfold.app/Contents/Resources/bin/kfold"
        let folder = CLIInstall.systemDirectory
        return "sudo mkdir -p \(folder) && sudo ln -sfh \"\(target)\" \(folder)/\(KeyfoldBuild.cliName)"
    }

    var body: some View {
        MacSettingsDetail(page: .cliAgent, subtitle: kfTr("cli.subtitle")) {
            GroupedCard {
                MacSettingRow(icon: "terminal", title: kfTr("cli.enableTitle"),
                              hint: kfTr(bridge.enabled ? (bridge.available ? "cli.statusReady" : "cli.statusUnavailable") : "cli.statusDisabled")) {
                    Toggle(kfTr("cli.enableTitle"), isOn: $bridge.enabled).labelsHidden()
                }
                InsetDivider(leading: 60)
                MacSettingRow(icon: "checkmark.shield", title: kfTr("cli.alwaysConfirmRead")) {
                    Toggle(kfTr("cli.alwaysConfirmRead"), isOn: $bridge.alwaysConfirmSecretRead).labelsHidden()
                }
                InsetDivider(leading: 60)
                MacSettingRow(icon: "timer", title: kfTr("cli.authWindowTitle")) {
                    Picker(kfTr("cli.authWindowTitle"), selection: $bridge.authWindowSeconds) {
                        ForEach(Self.windowOptions, id: \.seconds) { opt in
                            Text(kfTr(opt.labelKey)).tag(opt.seconds)
                        }
                    }
                    .pickerStyle(.menu).labelsHidden().fixedSize()
                }
                InsetDivider(leading: 60)
                MacSettingRow(icon: "square.stack", title: kfTr("cli.restrictVaultsTitle")) {
                    Toggle(kfTr("cli.restrictVaultsTitle"), isOn: $bridge.restrictVaults).labelsHidden()
                }
                if bridge.restrictVaults {
                    VStack(alignment: .leading, spacing: 8) {
                        ForEach(vault.vaults) { vault in
                            Toggle(isOn: Binding(
                                get: { bridge.allowedVaultIDs.contains(vault.id) },
                                set: { _ in bridge.toggleVaultAllowed(vault.id) }
                            )) {
                                HStack(spacing: 8) {
                                    VaultIconBadge(icon: vault.icon, color: vault.color, size: 22)
                                    Text(vault.name)
                                }
                            }.toggleStyle(.checkbox)
                        }
                    }
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(.leading, 60).padding(.bottom, 14)
                }
            }
            .toggleStyle(.switch).tint(Indigo21.action)

            // 2. Bundled CLI (`kfold`) one-click install (DMG bundle includes bin/kfold)
            GroupedCard {
                VStack(alignment: .leading, spacing: 12) {
                    Text(kfTr("cli.installTitle"))
                        .font(.headline)
                    Text(kfTr(bundledCLIBinary != nil ? "cli.installBundledDesc" : "cli.installMissingDesc"))
                        .font(.callout)
                        .foregroundStyle(Indigo21.sub)

                    if let bundled = bundledCLIBinary {
                        Text(kfTr("cli.installAdminHint", ["path": CLIInstall.systemDirectory]))
                            .font(.callout)
                            .foregroundStyle(Indigo21.sub)
                        HStack(spacing: 10) {
                            IndigoPrimaryButton(kfTr("cli.installButton"), systemImage: "arrow.down.circle") {
                                installToSystem()
                            }
                            IndigoSecondaryButton(kfTr("cli.installChooseFolder")) {
                                installToChosenFolder(source: bundled)
                            }
                        }
                        .disabled(installingCLI)
                        if let installedCLIPath {
                            Text(kfTr("cli.installedAt", ["path": installedCLIPath]))
                                .font(.caption.monospaced())
                                .foregroundStyle(Indigo21.ok)
                        }
                        commandRow(symlinkCommand)
                    }
                }
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding(18)
            }
            .task { installedCLIPath = await MacCLIInstaller.installedPath() }

            // 3. Active sessions & Agent Kill Switch
            GroupedCard {
                VStack(alignment: .leading, spacing: 12) {
                    HStack {
                        Text(kfTr("cli.activeSessionsTitle"))
                            .font(.headline)
                        Spacer()
                        if !bridge.activeSessions.isEmpty {
                            Button(kfTr("cli.revokeAll"), role: .destructive) {
                                bridge.revokeAllSessions()
                                onToast(kfTr("cli.revokedAllToast"))
                            }
                        }
                    }

                    if bridge.activeSessions.isEmpty {
                        Text(kfTr("cli.noActiveSessions"))
                            .font(.callout)
                            .foregroundStyle(Indigo21.sub)
                    } else {
                        ForEach(bridge.activeSessions) { sess in
                            HStack(alignment: .center, spacing: 10) {
                                Image(systemName: sess.kind == "agent" ? "cpu" : "terminal")
                                    .foregroundStyle(Indigo21.brand)
                                VStack(alignment: .leading, spacing: 2) {
                                    Text(sess.name).font(.callout.weight(.semibold))
                                    Text("\(sess.capabilities.joined(separator: ", ")) · \(sess.vaultSummary) · \(sess.useCount) calls")
                                        .font(.caption)
                                        .foregroundStyle(Indigo21.sub)
                                }
                                Spacer()
                                Button(kfTr("cli.revokeOne")) {
                                    bridge.revokeSession(id: sess.id)
                                }
                            }
                            .padding(.vertical, 4)
                        }
                    }
                }
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding(18)
            }

            // 3. Quick commands for Human & AI Agents
            GroupedCard {
                VStack(alignment: .leading, spacing: 10) {
                    Text(kfTr("cli.quickStartTitle"))
                        .font(.headline)
                    commandRow("kfold status --json")
                    commandRow("kfold run --env-file .env.kfold -- pytest")
                    commandRow("eval $(kfold auth --name \"Agent\" --vault \"Work\" --allow list,run --ttl 30m)")
                }
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding(18)
            }

            // 4. Zero-plaintext local audit log
            GroupedCard {
                VStack(alignment: .leading, spacing: 10) {
                    Text(kfTr("cli.auditLogTitle"))
                        .font(.headline)
                    if bridge.auditLog.isEmpty {
                        Text(kfTr("cli.auditEmpty"))
                            .font(.callout)
                            .foregroundStyle(Indigo21.sub)
                    } else {
                        ForEach(bridge.auditLog.prefix(20)) { entry in
                            HStack(spacing: 8) {
                                Text(entry.timestamp, style: .time)
                                    .font(.caption.monospaced())
                                    .foregroundStyle(Indigo21.sub)
                                Text(entry.actor)
                                    .font(.caption.weight(.semibold))
                                Text(entry.operation)
                                    .font(.caption.monospaced())
                                    .foregroundStyle(Indigo21.brand)
                                Text(entry.targetSummary)
                                    .font(.caption)
                                    .foregroundStyle(Indigo21.sub)
                                    .lineLimit(1)
                                Spacer()
                                Text(entry.outcome)
                                    .font(.caption.monospaced())
                                    .foregroundStyle(["ok", "unchanged"].contains(entry.outcome) ? Indigo21.brand : Indigo21.danger)
                            }
                        }
                    }
                }
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding(18)
            }
        }
    }

    private func commandRow(_ cmd: String) -> some View {
        HStack {
            Text(verbatim: cmd)
                .font(.caption.monospaced())
                .textSelection(.enabled)
            Spacer()
            Button(kfTr("app.copy")) {
                NSPasteboard.general.clearContents()
                NSPasteboard.general.setString(cmd, forType: .string)
                onToast(kfTr("app.copied", ["label": "kfold"]))
            }
        }
        .padding(8)
        .background(Indigo21.bg, in: RoundedRectangle(cornerRadius: 8))
    }

    private func installToSystem() {
        guard !installingCLI else { return }
        installingCLI = true
        let path = "\(CLIInstall.systemDirectory)/\(KeyfoldBuild.cliName)"
        Task {
            defer { installingCLI = false }
            let result = await MacCLIInstaller.install(
                prompt: kfTr("cli.installPrompt", ["name": KeyfoldBuild.cliName, "path": CLIInstall.systemDirectory])
            )
            switch result {
            case .installed:
                installedCLIPath = path
                onToast(kfTr("cli.installedAt", ["path": path]))
            case .cancelled: break
            case .conflict: onToast(kfTr("cli.installConflict", ["path": path]))
            case .appNotInstalled: onToast(kfTr("cli.installMoveApp"))
            case .sourceMissing, .failed: onToast(kfTr("cli.installFailed"))
            }
        }
    }

    /// For accounts without administrator rights.
    private func installToChosenFolder(source: URL) {
        guard !installingCLI else { return }
        installingCLI = true
        Task {
            defer { installingCLI = false }
            let homeDir: URL = {
                if let pw = getpwuid(getuid())?.pointee.pw_dir {
                    return URL(fileURLWithPath: String(cString: pw), isDirectory: true)
                }
                return FileManager.default.homeDirectoryForCurrentUser
            }()
            let preferredDir = homeDir.appendingPathComponent(".local/bin", isDirectory: true)
            let picker = NSOpenPanel()
            picker.canChooseFiles = false
            picker.canChooseDirectories = true
            picker.canCreateDirectories = true
            picker.allowsMultipleSelection = false
            picker.directoryURL = FileManager.default.fileExists(atPath: preferredDir.path)
                ? preferredDir
                : homeDir.appendingPathComponent(".local", isDirectory: true)
            picker.prompt = kfTr("cli.installSelectFolder")
            picker.message = kfTr("cli.installFolderHint")

            guard await picker.begin() == .OK, let dir = picker.url else { return }
            let scoped = dir.startAccessingSecurityScopedResource()
            defer { if scoped { dir.stopAccessingSecurityScopedResource() } }

            let linkURL = dir.appendingPathComponent(KeyfoldBuild.cliName)
            guard CLIInstall.canReplace(linkURL.path) else {
                onToast(kfTr("cli.installConflict", ["path": linkURL.path]))
                return
            }
            do {
                if FileManager.default.fileExists(atPath: linkURL.path)
                    || (try? FileManager.default.attributesOfItem(atPath: linkURL.path)) != nil
                {
                    try FileManager.default.removeItem(at: linkURL)
                }
                try FileManager.default.createSymbolicLink(at: linkURL, withDestinationURL: source)
                installedCLIPath = linkURL.path
                onToast(kfTr("cli.installedAt", ["path": linkURL.path]))
            } catch {
                onToast(kfTr("cli.installFailed"))
            }
        }
    }
}

/// Talks to the unsandboxed service in `Contents/XPCServices`.
@MainActor private enum MacCLIInstaller {
    static func installedPath() async -> String? {
        await call(fallback: nil) { $0.installedPath(reply: $1) }
    }

    static func install(prompt: String) async -> CLIInstallResult {
        let code = await call(fallback: CLIInstallResult.failed.rawValue) { $0.install(prompt: prompt, reply: $1) }
        return CLIInstallResult(rawValue: code) ?? .failed
    }

    /// XPC calls either the reply or the error handler, exactly once.
    private static func call<Value: Sendable>(
        fallback: Value, _ body: (CLIInstallerService, @escaping @Sendable (Value) -> Void) -> Void
    ) async -> Value {
        guard let app = Bundle.main.bundleIdentifier else { return fallback }
        let connection = NSXPCConnection(serviceName: app + CLIInstall.serviceSuffix)
        connection.remoteObjectInterface = NSXPCInterface(with: CLIInstallerService.self)
        connection.resume()
        defer { connection.invalidate() }
        return await withCheckedContinuation { continuation in
            let proxy = connection.remoteObjectProxyWithErrorHandler { _ in continuation.resume(returning: fallback) }
            guard let service = proxy as? CLIInstallerService else { return continuation.resume(returning: fallback) }
            body(service) { continuation.resume(returning: $0) }
        }
    }
}
#endif
