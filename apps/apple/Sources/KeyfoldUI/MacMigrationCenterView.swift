#if os(macOS)
import KeyfoldCore
import SwiftUI
import UniformTypeIdentifiers

/// Native macOS One-Click Migration Center (1Password `.1pux` / `.csv` / Zero-Disk Live `op` CLI)
/// with extensible provider registry reserving Apple Passwords, Chrome/Edge, Bitwarden, and KeePass.
struct MacMigrationCenterDetailView: View {
    @ObservedObject var vault: VaultController
    @ObservedObject private var i18n = KeyfoldLocalizationManager.shared
    let onToast: (String) -> Void

    @State private var providers: [MigrationProviderInfo] = []
    @State private var selectedProviderId: String = "onepassword"
    @State private var importMode: Int = 0 // 0 = File (.1pux/.csv), 1 = Live op CLI
    @State private var cliStatus: OnePasswordCLIStatus = .notFound
    @State private var showFileImporter: Bool = false
    @State private var isDropTargeted: Bool = false
    @State private var pickedFileURL: URL?
    @State private var preview: MigrationPreviewDTO?
    @State private var dedupPolicy: MigrationDedupPolicy = .skip
    @State private var preserveSourceVaults: Bool = true
    @State private var targetVaultID: UUID?
    @State private var shredSourceAfterImport: Bool = false
    @State private var isBusy: Bool = false
    @State private var errorMessage: String?
    @State private var lastReport: MigrationCommitReport?

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 18) {
                VStack(alignment: .leading, spacing: 5) {
                    Text(kfTr("migrate.title"))
                        .font(.system(size: 26, weight: .bold))
                        .foregroundStyle(Indigo21.ink)
                    Text(kfTr("migrate.subtitle"))
                        .font(.system(size: 13.5))
                        .foregroundStyle(Indigo21.sub)
                }

                // 1. Extensible Multi-Platform Provider Registry Cards
                GroupedCard {
                    VStack(alignment: .leading, spacing: 12) {
                        Text(kfTr("migrate.sourcesTitle"))
                            .font(.system(size: 14, weight: .semibold))
                            .foregroundStyle(Indigo21.sub)

                        LazyVGrid(
                            columns: [GridItem(.adaptive(minimum: 220), spacing: 10)],
                            spacing: 10
                        ) {
                            ForEach(providers) { provider in
                                let active = provider.id == selectedProviderId
                                Button {
                                    selectedProviderId = provider.id
                                    preview = nil
                                    errorMessage = nil
                                } label: {
                                    VStack(alignment: .leading, spacing: 6) {
                                        HStack {
                                            Text(providerDisplayName(provider))
                                                .font(.system(size: 14.5, weight: .bold))
                                                .foregroundStyle(Indigo21.ink)
                                            Spacer()
                                            Text(provider.isAvailable ? kfTr("migrate.statusAvailable") : kfTr("migrate.statusComingSoon"))
                                                .font(.system(size: 10.5, weight: .semibold))
                                                .foregroundStyle(provider.isAvailable ? Indigo21.ok : Indigo21.sub)
                                                .padding(.horizontal, 8)
                                                .padding(.vertical, 3)
                                                .background(
                                                    (provider.isAvailable ? Indigo21.ok.opacity(0.14) : Indigo21.tray),
                                                    in: Capsule()
                                                )
                                        }
                                        Text(providerDescription(provider.id))
                                            .font(.system(size: 12))
                                            .foregroundStyle(Indigo21.sub)
                                            .multilineTextAlignment(.leading)
                                            .lineLimit(3)
                                    }
                                    .padding(12)
                                    .frame(maxWidth: .infinity, alignment: .leading)
                                    .background(active ? Indigo21.tint : Indigo21.bg, in: RoundedRectangle(cornerRadius: 12, style: .continuous))
                                    .overlay(
                                        RoundedRectangle(cornerRadius: 12, style: .continuous)
                                            .stroke(active ? Indigo21.action : Indigo21.line, lineWidth: active ? 1.5 : 0.8)
                                    )
                                    .opacity(provider.isAvailable ? 1.0 : 0.78)
                                }
                                .buttonStyle(.plain)
                            }
                        }
                    }
                    .padding(16)
                }

                // 2. Active Provider Workspace vs Reserved Coming-Soon Notice
                if let current = providers.first(where: { $0.id == selectedProviderId }), !current.isAvailable {
                    DesignCallout(
                        icon: "clock.badge.checkmark",
                        title: kfTr("migrate.statusComingSoon"),
                        message: kfTr("migrate.comingSoonNotice"),
                        tone: .pending
                    )
                } else {
                    onePasswordImportCard
                }

                if let errorMessage {
                    DesignCallout(
                        icon: "exclamationmark.triangle",
                        title: "Migration Error",
                        message: errorMessage,
                        tone: .danger
                    )
                }

                // 3. Preview, 5-Kind Breakdown, Dedup Policy & One-Click Commit
                if let preview {
                    previewCommitCard(preview)
                }

                // 4. Completion Summary Banner
                if let report = lastReport {
                    DesignCallout(
                        icon: "checkmark.shield.fill",
                        title: kfTr("migrate.commitSuccess", [
                            "imported": "\(report.importedCount)",
                            "updated": "\(report.updatedCount)",
                            "skipped": "\(report.skippedCount)",
                        ]),
                        message: report.shreddedSourceFile ? kfTr("migrate.shredSuccess") : "",
                        tone: .ok
                    )
                }
            }
            .padding(28)
            .frame(maxWidth: 860, alignment: .leading)
        }
        .background(Indigo21.bg)
        .onAppear {
            if providers.isEmpty {
                providers = (try? RustMigrationCore.providers()) ?? []
            }
        }
        .task {
            cliStatus = await OnePasswordCLIBridge.detectCLI()
        }
        .fileImporter(
            isPresented: $showFileImporter,
            allowedContentTypes: [.data, .commaSeparatedText, .zip, .json]
        ) { result in
            switch result {
            case let .success(url):
                loadExportFile(url)
            case let .failure(err):
                errorMessage = err.localizedDescription
            }
        }
    }

    private var onePasswordImportCard: some View {
        GroupedCard {
            VStack(alignment: .leading, spacing: 14) {
                Picker("", selection: $importMode) {
                    Text(kfTr("migrate.tabFile")).tag(0)
                    Text(kfTr("migrate.tabCli")).tag(1)
                }
                .pickerStyle(.segmented)

                if importMode == 0 {
                    VStack(alignment: .leading, spacing: 5) {
                        Text(kfTr("migrate.guideTitle"))
                            .font(.system(size: 13.5, weight: .bold))
                            .foregroundStyle(Indigo21.ink)
                        Text(kfTr("migrate.guideStep1"))
                        Text(kfTr("migrate.guideStep2"))
                        Text(kfTr("migrate.guideStep3"))
                    }
                    .font(.system(size: 12.5))
                    .foregroundStyle(Indigo21.sub)
                    .padding(12)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .background(Indigo21.bg, in: RoundedRectangle(cornerRadius: 12, style: .continuous))

                    VStack(spacing: 10) {
                        Image(systemName: "arrow.down.doc.fill")
                            .font(.system(size: 28))
                            .foregroundStyle(Indigo21.brand)
                        Text(kfTr("migrate.dropTitle"))
                            .font(.system(size: 14.5, weight: .semibold))
                            .foregroundStyle(Indigo21.ink)
                        Text(kfTr("migrate.dropSub"))
                            .font(.system(size: 12.5))
                            .foregroundStyle(Indigo21.sub)
                        Button(kfTr("migrate.chooseFile")) {
                            showFileImporter = true
                        }
                        .buttonStyle(.borderedProminent)
                        .tint(Indigo21.action)
                        .padding(.top, 4)
                    }
                    .frame(maxWidth: .infinity)
                    .padding(.vertical, 24)
                    .padding(.horizontal, 16)
                    .background(
                        RoundedRectangle(cornerRadius: 16, style: .continuous)
                            .fill(isDropTargeted ? Indigo21.tint : Indigo21.bg)
                    )
                    .overlay(
                        RoundedRectangle(cornerRadius: 16, style: .continuous)
                            .strokeBorder(
                                isDropTargeted ? Indigo21.action : Indigo21.brand.opacity(0.45),
                                style: StrokeStyle(lineWidth: 1.5, dash: [6, 4])
                            )
                    )
                    .onDrop(of: [.fileURL], isTargeted: $isDropTargeted) { providers in
                        handleDroppedFileProviders(providers)
                    }
                } else {
                    VStack(alignment: .leading, spacing: 12) {
                        Text(kfTr("migrate.cliTitle"))
                            .font(.system(size: 15, weight: .bold))
                            .foregroundStyle(Indigo21.ink)
                        Text(kfTr("migrate.cliDesc"))
                            .font(.system(size: 13))
                            .foregroundStyle(Indigo21.sub)

                        DesignCallout(
                            icon: cliStatus.installed ? "checkmark.circle.fill" : "terminal",
                            title: cliStatus.installed
                                ? kfTr("migrate.cliDetected", ["path": "\(cliStatus.binaryPath ?? "op") (v\(cliStatus.version ?? ""))"])
                                : kfTr("migrate.cliNotFound"),
                            message: "",
                            tone: cliStatus.installed ? .ok : .pending
                        )

                        IndigoPrimaryButton(
                            isBusy ? kfTr("migrate.cliRunning") : kfTr("migrate.cliRunBtn"),
                            systemImage: "bolt.shield.fill",
                            isLoading: isBusy,
                            disabled: !cliStatus.installed
                        ) {
                            runLiveOpCliFetch()
                        }
                        .frame(maxWidth: 340)
                    }
                }
            }
            .padding(18)
        }
    }

    private var effectiveVaultMode: MigrationVaultMode {
        if preserveSourceVaults {
            return .preserveSourceVaults
        }
        let target = targetVaultID ?? vault.defaultVault?.id ?? UUID()
        return .singleVault(target)
    }

    private func previewCommitCard(_ prev: MigrationPreviewDTO) -> some View {
        let dupCount = vault.migrationDuplicateCount(for: prev, vaultMode: effectiveVaultMode)
        return GroupedCard {
            VStack(alignment: .leading, spacing: 14) {
                HStack {
                    VStack(alignment: .leading, spacing: 3) {
                        Text(kfTr("migrate.previewTitle"))
                            .font(.system(size: 17, weight: .bold))
                            .foregroundStyle(Indigo21.ink)
                        Text(kfTr("migrate.previewFormat", [
                            "format": prev.detectedFormat,
                            "count": "\(prev.summary.totalItems)",
                        ]))
                            .font(.system(size: 12.5))
                            .foregroundStyle(Indigo21.sub)
                    }
                    Spacer()
                    Button(kfTr("migrate.clearPreview")) {
                        preview = nil
                        pickedFileURL = nil
                    }
                    .buttonStyle(.bordered)
                }

                // 5-Kind & TOTP Summary Pills
                HStack(spacing: 8) {
                    statPill("🌐 \(VaultItemKind.login.shortTitle): \(prev.summary.loginCount)")
                    statPill("🔑 \(VaultItemKind.apiCredential.shortTitle): \(prev.summary.apiCredentialCount)")
                    statPill("🖥️ \(VaultItemKind.server.shortTitle): \(prev.summary.serverCount)")
                    statPill("🗄️ \(VaultItemKind.database.shortTitle): \(prev.summary.databaseCount)")
                    statPill("📄 \(VaultItemKind.secureNote.shortTitle): \(prev.summary.secureNoteCount)")
                    statPill("\(kfTr("otp.labelDefault")) · \(prev.summary.totpCount)", highlight: true)
                    if dupCount > 0 {
                        statPill("DUP: \(dupCount)")
                    }
                }
                .lineLimit(1)

                // Sample Items Scrollable Preview
                ScrollView {
                    LazyVStack(spacing: 0) {
                        ForEach(Array(prev.items.prefix(60).enumerated()), id: \.offset) { _, it in
                            HStack(spacing: 10) {
                                Text(it.title)
                                    .font(.system(size: 13, weight: .semibold))
                                    .foregroundStyle(Indigo21.ink)
                                    .lineLimit(1)
                                Text(it.domains.isEmpty ? (it.devMeta.host.isEmpty ? it.username : it.devMeta.host) : it.domains.joined(separator: " · "))
                                    .font(.system(size: 12, design: .monospaced))
                                    .foregroundStyle(Indigo21.sub)
                                    .lineLimit(1)
                                Spacer()
                                if !it.totpSecret.isEmpty {
                                    Text(kfTr("otp.labelDefault"))
                                        .font(.system(size: 10, weight: .bold))
                                        .foregroundStyle(Indigo21.ok)
                                        .padding(.horizontal, 6)
                                        .padding(.vertical, 2)
                                        .background(Indigo21.ok.opacity(0.14), in: Capsule())
                                }
                                Text((VaultItemKind(rawValue: it.itemKind) ?? .login).shortTitle)
                                    .font(.system(size: 10.5, weight: .semibold))
                                    .foregroundStyle(Indigo21.brand)
                                    .padding(.horizontal, 7)
                                    .padding(.vertical, 2)
                                    .background(Indigo21.tint, in: Capsule())
                            }
                            .padding(.horizontal, 10)
                            .padding(.vertical, 7)
                            Divider()
                        }
                    }
                }
                .frame(maxHeight: 210)
                .background(Indigo21.bg, in: RoundedRectangle(cornerRadius: 12, style: .continuous))
                .overlay(RoundedRectangle(cornerRadius: 12, style: .continuous).stroke(Indigo21.line, lineWidth: 0.7))

                // Dedup Policy Picker
                HStack(spacing: 12) {
                    Text(kfTr("migrate.dedupLabel"))
                        .font(.system(size: 13, weight: .semibold))
                        .foregroundStyle(Indigo21.ink)
                    Picker("", selection: $dedupPolicy) {
                        Text(kfTr("migrate.dedupSkip")).tag(MigrationDedupPolicy.skip)
                        Text(kfTr("migrate.dedupOverwrite")).tag(MigrationDedupPolicy.overwrite)
                        Text(kfTr("migrate.dedupKeepBoth")).tag(MigrationDedupPolicy.keepBoth)
                    }
                    .labelsHidden()
                    .frame(maxWidth: 280)
                }

                // Target Vault Allocation Picker
                VStack(alignment: .leading, spacing: 8) {
                    if !prev.summary.vaultNames.isEmpty {
                        Text(kfTr("migrate.sourceVaultsDetected", ["vaults": prev.summary.vaultNames.joined(separator: " · ")]))
                            .font(.system(size: 12))
                            .foregroundStyle(Indigo21.brand)
                    }
                    HStack(spacing: 12) {
                        Text(kfTr("migrate.vaultModeLabel"))
                            .font(.system(size: 13, weight: .semibold))
                            .foregroundStyle(Indigo21.ink)
                        Picker("", selection: $preserveSourceVaults) {
                            Text(kfTr("migrate.vaultModePreserve")).tag(true)
                            Text(kfTr("migrate.vaultModeSingle")).tag(false)
                        }
                        .labelsHidden()
                        .frame(maxWidth: 320)
                    }
                    if !preserveSourceVaults && !vault.vaults.isEmpty {
                        HStack(spacing: 12) {
                            Text(kfTr("vault.belongsTo"))
                                .font(.system(size: 13, weight: .semibold))
                                .foregroundStyle(Indigo21.sub)
                            Picker("", selection: Binding(
                                get: { targetVaultID ?? vault.defaultVault?.id ?? vault.vaults[0].id },
                                set: { targetVaultID = $0 }
                            )) {
                                ForEach(vault.vaults) { v in
                                    Text(v.name).tag(v.id)
                                }
                            }
                            .labelsHidden()
                            .frame(maxWidth: 240)
                        }
                    }
                }

                if pickedFileURL != nil {
                    Toggle(isOn: $shredSourceAfterImport) {
                        Text(kfTr("migrate.shredToggle"))
                            .font(.system(size: 13))
                            .foregroundStyle(Indigo21.danger)
                    }
                }

                IndigoPrimaryButton(
                    isBusy ? kfTr("migrate.committing") : kfTr("migrate.commitBtn", ["count": "\(prev.items.count)"]),
                    systemImage: "lock.shield.fill",
                    isLoading: isBusy,
                    disabled: prev.items.isEmpty
                ) {
                    commitImport(prev)
                }
                .frame(maxWidth: 380)
            }
            .padding(18)
        }
    }

    private func statPill(_ label: String, highlight: Bool = false) -> some View {
        Text(label)
            .font(.system(size: 11.5, weight: .semibold))
            .foregroundStyle(highlight ? Indigo21.ok : Indigo21.brand)
            .padding(.horizontal, 9)
            .padding(.vertical, 4)
            .background(highlight ? Indigo21.ok.opacity(0.14) : Indigo21.tint, in: Capsule())
    }

    private func providerDisplayName(_ p: MigrationProviderInfo) -> String {
        switch p.id {
        case "onepassword": return kfTr("migrate.provider.onepassword")
        case "apple_passwords": return kfTr("migrate.provider.apple")
        case "chrome_edge": return kfTr("migrate.provider.chrome")
        case "bitwarden": return kfTr("migrate.provider.bitwarden")
        case "keepass": return kfTr("migrate.provider.keepass")
        default: return p.displayName
        }
    }

    private func providerDescription(_ id: String) -> String {
        switch id {
        case "onepassword": return kfTr("migrate.provider.onepasswordDesc")
        case "apple_passwords": return kfTr("migrate.provider.appleDesc")
        case "chrome_edge": return kfTr("migrate.provider.chromeDesc")
        case "bitwarden": return kfTr("migrate.provider.bitwardenDesc")
        case "keepass": return kfTr("migrate.provider.keepassDesc")
        default: return kfTr("migrate.comingSoonNotice")
        }
    }

    private func loadExportFile(_ url: URL) {
        errorMessage = nil
        lastReport = nil
        let scoped = url.startAccessingSecurityScopedResource()
        defer { if scoped { url.stopAccessingSecurityScopedResource() } }
        do {
            let data = try Data(contentsOf: url)
            let parsed = try RustMigrationCore.parse(
                providerId: selectedProviderId,
                filename: url.lastPathComponent,
                data: data
            )
            pickedFileURL = url
            preview = parsed
        } catch {
            errorMessage = error.localizedDescription
        }
    }

    private func handleDroppedFileProviders(_ providers: [NSItemProvider]) -> Bool {
        guard let provider = providers.first(where: { $0.hasItemConformingToTypeIdentifier(UTType.fileURL.identifier) }) else {
            return false
        }
        provider.loadItem(forTypeIdentifier: UTType.fileURL.identifier, options: nil) { item, _ in
            let url: URL?
            if let data = item as? Data {
                url = URL(dataRepresentation: data, relativeTo: nil)
            } else if let direct = item as? URL {
                url = direct
            } else {
                url = nil
            }
            if let url {
                Task { @MainActor in
                    loadExportFile(url)
                }
            }
        }
        return true
    }

    private func runLiveOpCliFetch() {
        isBusy = true
        errorMessage = nil
        lastReport = nil
        Task {
            do {
                let parsed = try await OnePasswordCLIBridge.fetchLivePreview()
                pickedFileURL = nil
                preview = parsed
            } catch {
                errorMessage = error.localizedDescription
            }
            isBusy = false
        }
    }

    private func commitImport(_ prev: MigrationPreviewDTO) {
        isBusy = true
        errorMessage = nil
        let report = vault.commitMigration(
            preview: prev,
            dedupPolicy: dedupPolicy,
            vaultMode: effectiveVaultMode,
            shredSourceURL: shredSourceAfterImport ? pickedFileURL : nil
        )
        lastReport = report
        preview = nil
        if report.shreddedSourceFile {
            pickedFileURL = nil
            shredSourceAfterImport = false
        }
        isBusy = false
        onToast(kfTr("migrate.commitSuccess", [
            "imported": "\(report.importedCount)",
            "updated": "\(report.updatedCount)",
            "skipped": "\(report.skippedCount)",
        ]))
    }
}
#endif
