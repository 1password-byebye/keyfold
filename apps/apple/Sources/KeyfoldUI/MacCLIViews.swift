#if os(macOS)
import AppKit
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

            VStack(alignment: .leading, spacing: 8) {
                if let name = prompt.proposedSessionName, !name.isEmpty {
                    detailRow(kfTr("cli.fieldSession"), value: name)
                }
                if !prompt.proposedCapabilities.isEmpty {
                    detailRow(kfTr("cli.fieldCaps"), value: prompt.proposedCapabilities.joined(separator: ", "))
                }
                if let ttl = prompt.proposedTTLSeconds {
                    detailRow(kfTr("cli.fieldTTL"), value: "\(ttl / 60)m")
                }
                if !prompt.targetVaults.isEmpty {
                    detailRow(kfTr("cli.fieldVault"), value: prompt.targetVaults.joined(separator: ", "))
                }
                if !prompt.targetItems.isEmpty {
                    detailRow(kfTr("cli.fieldTarget"), value: prompt.targetItems.joined(separator: ", "))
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
            .background(Indigo21.card, in: RoundedRectangle(cornerRadius: 12))
            .overlay(RoundedRectangle(cornerRadius: 12).stroke(Indigo21.line, lineWidth: 0.8))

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
                    SecureField(kfTr("auth.masterPwPlaceholder"), text: $masterPassword)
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
                    bridge.denyPending()
                }
                .keyboardShortcut(.cancelAction)
                .disabled(isVerifying)

                Spacer()

                if prompt.canUseBiometry && !showPasswordField {
                    Button(kfTr("cli.useMasterPassword")) {
                        showPasswordField = true
                    }
                    .buttonStyle(.link)
                    .disabled(isVerifying)

                    IndigoPrimaryButton(kfTr("cli.approveBiometry"), systemImage: "touchid") {
                        triggerBiometryApproval()
                    }
                    .disabled(isVerifying)
                } else {
                    if prompt.canUseBiometry {
                        Button(kfTr("cli.approveBiometry")) {
                            triggerBiometryApproval()
                        }
                        .disabled(isVerifying)
                    }
                    IndigoPrimaryButton(kfTr("cli.approvePassword"), systemImage: "key.fill") {
                        triggerMasterPasswordApproval()
                    }
                    .disabled(isVerifying || masterPassword.isEmpty)
                }
            }
        }
        .padding(24)
        .frame(width: 460)
        .background(Indigo21.bg)
        .interactiveDismissDisabled()
    }

    private func detailRow(_ label: String, value: String) -> some View {
        HStack(alignment: .top, spacing: 8) {
            Text(label)
                .font(.caption.weight(.semibold))
                .foregroundStyle(Indigo21.sub)
                .frame(width: 72, alignment: .leading)
            Text(verbatim: value)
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
        guard let url = Bundle.main.resourceURL?.appendingPathComponent("bin/kf"),
              FileManager.default.isExecutableFile(atPath: url.path)
        else { return nil }
        return url
    }

    private var symlinkCommand: String {
        let target = bundledCLIBinary?.path ?? "/Applications/Keyfold.app/Contents/Resources/bin/kf"
        return "mkdir -p ~/.local/bin && ln -sf \"\(target)\" ~/.local/bin/kf"
    }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 20) {
                VStack(alignment: .leading, spacing: 6) {
                    Text(kfTr("cli.navTitle"))
                        .font(.system(size: 26, weight: .bold))
                    Text(kfTr("cli.subtitle"))
                        .foregroundStyle(Indigo21.sub)
                }

                // 1. Master switch & security policy
                GroupedCard {
                    VStack(alignment: .leading, spacing: 14) {
                        Toggle(kfTr("cli.enableTitle"), isOn: $bridge.enabled)
                            .font(.headline)

                        Text(kfTr(bridge.enabled
                            ? (bridge.available ? "cli.statusReady" : "cli.statusUnavailable")
                            : "cli.statusDisabled"))
                            .font(.callout)
                            .foregroundStyle(bridge.enabled && bridge.available ? Indigo21.brandBase : Indigo21.sub)

                        Divider()

                        Picker(kfTr("cli.authWindowTitle"), selection: $bridge.authWindowSeconds) {
                            ForEach(Self.windowOptions, id: \.seconds) { opt in
                                Text(kfTr(opt.labelKey)).tag(opt.seconds)
                            }
                        }
                        .pickerStyle(.segmented)

                        Toggle(kfTr("cli.alwaysConfirmRead"), isOn: $bridge.alwaysConfirmSecretRead)
                            .font(.callout)

                        Divider()

                        Toggle(kfTr("cli.restrictVaultsTitle"), isOn: $bridge.restrictVaults)
                            .font(.callout.weight(.medium))

                        if bridge.restrictVaults {
                            VStack(alignment: .leading, spacing: 6) {
                                ForEach(vault.vaults) { v in
                                    Toggle(isOn: Binding(
                                        get: { bridge.allowedVaultIDs.contains(v.id) },
                                        set: { _ in bridge.toggleVaultAllowed(v.id) }
                                    )) {
                                        HStack(spacing: 8) {
                                            VaultIconBadge(icon: v.icon, color: v.color, size: 22)
                                            Text(v.name)
                                        }
                                    }
                                }
                            }
                            .padding(.leading, 8)
                        }
                    }
                    .padding(18)
                }

                // 2. Bundled CLI (`kf`) one-click install (DMG bundle includes bin/kf)
                GroupedCard {
                    VStack(alignment: .leading, spacing: 12) {
                        Text(kfTr("cli.installTitle"))
                            .font(.headline)
                        Text(kfTr(bundledCLIBinary != nil ? "cli.installBundledDesc" : "cli.installMissingDesc"))
                            .font(.callout)
                            .foregroundStyle(Indigo21.sub)

                        if let bundled = bundledCLIBinary {
                            HStack(spacing: 10) {
                                IndigoPrimaryButton(kfTr("cli.installButton"), systemImage: "arrow.down.circle") {
                                    installBundledCLI(source: bundled)
                                }
                                .disabled(installingCLI)

                                IndigoSecondaryButton(kfTr("cli.copyLinkCmd")) {
                                    NSPasteboard.general.clearContents()
                                    NSPasteboard.general.setString(symlinkCommand, forType: .string)
                                    onToast(kfTr("app.copied", ["label": "kf"]))
                                }
                            }
                            if let installedCLIPath {
                                Text(kfTr("cli.installedAt", ["path": installedCLIPath]))
                                    .font(.caption.monospaced())
                                    .foregroundStyle(Indigo21.ok)
                            }
                            commandRow(symlinkCommand)
                        }
                    }
                    .padding(18)
                }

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
                                        .foregroundStyle(Indigo21.brandBase)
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
                    .padding(18)
                }

                // 3. Quick commands for Human & AI Agents
                GroupedCard {
                    VStack(alignment: .leading, spacing: 10) {
                        Text(kfTr("cli.quickStartTitle"))
                            .font(.headline)
                        commandRow("kf status --json")
                        commandRow("kf run --env-file .env.kf -- pytest")
                        commandRow("eval $(kf auth --name \"Agent\" --vault \"Work\" --allow list,run --ttl 30m)")
                    }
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
                                        .foregroundStyle(Indigo21.brandBase)
                                    Text(entry.targetSummary)
                                        .font(.caption)
                                        .foregroundStyle(Indigo21.sub)
                                        .lineLimit(1)
                                    Spacer()
                                    Text(entry.outcome)
                                        .font(.caption.monospaced())
                                        .foregroundStyle(entry.outcome == "ok" ? Indigo21.brandBase : Indigo21.danger)
                                }
                            }
                        }
                    }
                    .padding(18)
                }
            }
            .frame(maxWidth: 740, alignment: .leading)
            .padding(28)
            .foregroundStyle(Indigo21.ink)
        }
        .background(Indigo21.bg)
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
                onToast(kfTr("app.copied", ["label": "kf"]))
            }
        }
        .padding(8)
        .background(Indigo21.bg, in: RoundedRectangle(cornerRadius: 8))
    }

    private func installBundledCLI(source: URL) {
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

            let linkURL = dir.appendingPathComponent("kf")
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
#endif
