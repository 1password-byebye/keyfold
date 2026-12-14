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
    @State private var cliStatus: OnePasswordCLIStatus = OnePasswordCLIBridge.detectCLI()
    @State private var showFileImporter: Bool = false
    @State private var isDropTargeted: Bool = false
    @State private var pickedFileURL: URL?
    @State private var preview: MigrationPreviewDTO?
    @State private var dedupPolicy: MigrationDedupPolicy = .skip
    @State private var shredSourceAfterImport: Bool = false
    @State private var isBusy: Bool = false
    @State private var errorMessage: String?
    @State private var lastReport: MigrationCommitReport?

    var body: some View {
        KFMacDetailPane {
            KFMacPaneHeader(kfTr("migrate.title"), subtitle: kfTr("migrate.subtitle"))

            // 1. Extensible Multi-Platform Provider Registry Cards
            VStack(alignment: .leading, spacing: KFLayout.sectionHeaderGap) {
                KFSectionHeader(kfTr("migrate.sourcesTitle"))
                LazyVGrid(
                    columns: [GridItem(.adaptive(minimum: 220), spacing: KFLayout.stackGap, alignment: .top)],
                    spacing: KFLayout.stackGap
                ) {
                    ForEach(providers) { provider in
                        providerCard(provider)
                    }
                }
            }

            VStack(alignment: .leading, spacing: KFLayout.stackGap) {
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
        }
        .onAppear {
            if providers.isEmpty {
                providers = (try? RustMigrationCore.providers()) ?? []
            }
            cliStatus = OnePasswordCLIBridge.detectCLI()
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

    /// Selectable source tile: card surface, `lg` radius; selected = `tint` fill + `action` stroke.
    private func providerCard(_ provider: MigrationProviderInfo) -> some View {
        let active = provider.id == selectedProviderId
        let shape = RoundedRectangle(cornerRadius: KFRadius.lg, style: .continuous)
        return Button {
            selectedProviderId = provider.id
            preview = nil
            errorMessage = nil
        } label: {
            VStack(alignment: .leading, spacing: KFSpace.s6) {
                HStack(alignment: .firstTextBaseline, spacing: KFLayout.inlineGap) {
                    // Names like "Apple 密码 (Passkeys)" wrap to a second line instead of truncating.
                    Text(providerDisplayName(provider))
                        .font(.kf(.headline))
                        .foregroundStyle(Indigo21.ink)
                        .multilineTextAlignment(.leading)
                        .lineLimit(2)
                        .fixedSize(horizontal: false, vertical: true)
                    Spacer(minLength: KFSpace.s4)
                    KFPill(
                        provider.isAvailable ? kfTr("migrate.statusAvailable") : kfTr("migrate.statusComingSoon"),
                        tone: provider.isAvailable ? .ok : .neutral
                    )
                    .fixedSize()
                }
                Text(providerDescription(provider.id))
                    .kfText(.footnote)
                    .foregroundStyle(Indigo21.sub)
                    .multilineTextAlignment(.leading)
                    .lineLimit(3, reservesSpace: true)
            }
            .padding(KFSpace.s12)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(active ? Indigo21.tint : Indigo21.card, in: shape)
            .overlay(shape.strokeBorder(active ? Indigo21.action : Indigo21.line, lineWidth: active ? 1.5 : KFSize.hairline))
            .contentShape(shape)
            .opacity(provider.isAvailable ? 1.0 : 0.78)
        }
        .buttonStyle(KFPressStyle())
    }

    private var onePasswordImportCard: some View {
        GroupedCard(padding: KFLayout.cardPadding) {
            VStack(alignment: .leading, spacing: KFLayout.stackGap) {
                Picker("", selection: $importMode) {
                    Text(kfTr("migrate.tabFile")).tag(0)
                    Text(kfTr("migrate.tabCli")).tag(1)
                }
                .labelsHidden()
                .pickerStyle(.segmented)

                if importMode == 0 {
                    VStack(alignment: .leading, spacing: KFSpace.s4) {
                        Text(kfTr("migrate.guideTitle"))
                            .font(.kf(.callout, weight: .semibold))
                            .foregroundStyle(Indigo21.ink)
                        Group {
                            Text(kfTr("migrate.guideStep1"))
                            Text(kfTr("migrate.guideStep2"))
                            Text(kfTr("migrate.guideStep3"))
                        }
                        .kfText(.footnote)
                        .foregroundStyle(Indigo21.sub)
                    }
                    .padding(KFSpace.s12)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .background(Indigo21.bg, in: RoundedRectangle(cornerRadius: KFRadius.md, style: .continuous))

                    VStack(spacing: KFSpace.s8) {
                        Image(systemName: "arrow.down.doc")
                            .font(.system(size: KFSize.iconLg, weight: .medium))
                            .foregroundStyle(Indigo21.brand)
                        Text(kfTr("migrate.dropTitle"))
                            .font(.kf(.headline))
                            .foregroundStyle(Indigo21.ink)
                            .multilineTextAlignment(.center)
                        Text(kfTr("migrate.dropSub"))
                            .kfText(.footnote)
                            .foregroundStyle(Indigo21.sub)
                            .multilineTextAlignment(.center)
                        IndigoSecondaryButton(kfTr("migrate.chooseFile"), isCardStyle: true, size: .small, fullWidth: false) {
                            showFileImporter = true
                        }
                        .padding(.top, KFSpace.s4)
                    }
                    .frame(maxWidth: .infinity)
                    .padding(.vertical, KFSpace.s24)
                    .padding(.horizontal, KFSpace.s16)
                    .background(
                        RoundedRectangle(cornerRadius: KFRadius.lg, style: .continuous)
                            .fill(isDropTargeted ? Indigo21.tint : Indigo21.bg)
                    )
                    .overlay(
                        RoundedRectangle(cornerRadius: KFRadius.lg, style: .continuous)
                            .strokeBorder(
                                isDropTargeted ? Indigo21.action : Indigo21.lineStrong,
                                style: StrokeStyle(lineWidth: 1.5, dash: [6, 4])
                            )
                    )
                    .onDrop(of: [.fileURL], isTargeted: $isDropTargeted) { providers in
                        handleDroppedFileProviders(providers)
                    }
                } else {
                    VStack(alignment: .leading, spacing: KFLayout.stackGap) {
                        VStack(alignment: .leading, spacing: KFSpace.s4) {
                            Text(kfTr("migrate.cliTitle"))
                                .font(.kf(.headline))
                                .foregroundStyle(Indigo21.ink)
                            Text(kfTr("migrate.cliDesc"))
                                .kfText(.callout)
                                .foregroundStyle(Indigo21.sub)
                                .fixedSize(horizontal: false, vertical: true)
                        }

                        DesignCallout(
                            icon: cliStatus.installed ? "checkmark.circle.fill" : "terminal",
                            title: cliStatus.installed
                                ? kfTr("migrate.cliDetected", ["path": "\(cliStatus.binaryPath ?? "op") (v\(cliStatus.version ?? ""))"])
                                : kfTr("migrate.cliNotFound"),
                            message: "",
                            tone: cliStatus.installed ? .ok : .pending
                        )

                        // Primary only until a preview exists; then the commit button owns the primary slot.
                        if preview == nil {
                            IndigoPrimaryButton(
                                isBusy ? kfTr("migrate.cliRunning") : kfTr("migrate.cliRunBtn"),
                                systemImage: "bolt.shield.fill",
                                isLoading: isBusy,
                                disabled: !cliStatus.installed,
                                size: .medium,
                                fullWidth: false
                            ) {
                                runLiveOpCliFetch()
                            }
                        } else {
                            IndigoSecondaryButton(
                                isBusy ? kfTr("migrate.cliRunning") : kfTr("migrate.cliRunBtn"),
                                systemImage: "bolt.shield.fill",
                                size: .medium,
                                fullWidth: false,
                                disabled: isBusy || !cliStatus.installed
                            ) {
                                runLiveOpCliFetch()
                            }
                        }
                    }
                }
            }
        }
    }

    private func previewCommitCard(_ prev: MigrationPreviewDTO) -> some View {
        let dupCount = vault.migrationDuplicateCount(for: prev)
        return GroupedCard(padding: KFLayout.cardPadding) {
            VStack(alignment: .leading, spacing: KFLayout.stackGap) {
                HStack(alignment: .top, spacing: KFLayout.inlineGap) {
                    VStack(alignment: .leading, spacing: KFSpace.s2) {
                        Text(kfTr("migrate.previewTitle"))
                            .kfText(.section)
                            .foregroundStyle(Indigo21.ink)
                        Text(kfTr("migrate.previewFormat", [
                            "format": prev.detectedFormat,
                            "count": "\(prev.summary.totalItems)",
                        ]))
                        .kfText(.footnote)
                        .foregroundStyle(Indigo21.sub)
                    }
                    Spacer(minLength: KFSpace.s8)
                    IndigoSecondaryButton(kfTr("migrate.clearPreview"), size: .small, fullWidth: false) {
                        preview = nil
                        pickedFileURL = nil
                    }
                }

                // 5-Kind & TOTP Summary Pills
                ScrollView(.horizontal, showsIndicators: false) {
                    HStack(spacing: KFSpace.s6) {
                        statPill(VaultItemKind.login, count: prev.summary.loginCount)
                        statPill(VaultItemKind.apiCredential, count: prev.summary.apiCredentialCount)
                        statPill(VaultItemKind.server, count: prev.summary.serverCount)
                        statPill(VaultItemKind.database, count: prev.summary.databaseCount)
                        statPill(VaultItemKind.secureNote, count: prev.summary.secureNoteCount)
                        KFPill("TOTP: \(prev.summary.totpCount)", tone: .ok, systemImage: "timer")
                        if dupCount > 0 {
                            KFPill("DUP: \(dupCount)", tone: .pending, systemImage: "square.on.square")
                        }
                    }
                }

                // Sample Items Scrollable Preview
                ScrollView {
                    LazyVStack(spacing: 0) {
                        ForEach(Array(prev.items.prefix(60).enumerated()), id: \.offset) { idx, it in
                            if idx > 0 {
                                InsetDivider()
                            }
                            HStack(spacing: KFLayout.inlineGap) {
                                Text(it.title)
                                    .font(.kf(.callout, weight: .semibold))
                                    .foregroundStyle(Indigo21.ink)
                                    .lineLimit(1)
                                Text(it.domain.isEmpty ? (it.devMeta.host.isEmpty ? it.username : it.devMeta.host) : it.domain)
                                    .font(.kf(.footnote).monospaced())
                                    .foregroundStyle(Indigo21.sub)
                                    .lineLimit(1)
                                    .truncationMode(.middle)
                                Spacer(minLength: KFSpace.s4)
                                if !it.totpSecret.isEmpty {
                                    KFPill("TOTP", tone: .ok)
                                }
                                KFPill((VaultItemKind(rawValue: it.itemKind) ?? .login).shortTitle, tone: .neutral)
                            }
                            .padding(.horizontal, KFLayout.rowPaddingH)
                            .padding(.vertical, KFLayout.rowPaddingV)
                        }
                    }
                }
                .frame(maxHeight: KFSize.listRowMin * 4)
                .background(Indigo21.bg, in: RoundedRectangle(cornerRadius: KFRadius.md, style: .continuous))
                .overlay(
                    RoundedRectangle(cornerRadius: KFRadius.md, style: .continuous)
                        .strokeBorder(Indigo21.line, lineWidth: KFSize.hairline)
                )

                // Dedup Policy Picker
                HStack(spacing: KFSpace.s12) {
                    Text(kfTr("migrate.dedupLabel"))
                        .font(.kf(.callout, weight: .semibold))
                        .foregroundStyle(Indigo21.ink)
                    Picker("", selection: $dedupPolicy) {
                        Text(kfTr("migrate.dedupSkip")).tag(MigrationDedupPolicy.skip)
                        Text(kfTr("migrate.dedupOverwrite")).tag(MigrationDedupPolicy.overwrite)
                        Text(kfTr("migrate.dedupKeepBoth")).tag(MigrationDedupPolicy.keepBoth)
                    }
                    .labelsHidden()
                    .fixedSize()
                }

                if pickedFileURL != nil {
                    Toggle(isOn: $shredSourceAfterImport) {
                        Text(kfTr("migrate.shredToggle"))
                            .kfText(.callout)
                            .foregroundStyle(Indigo21.danger)
                    }
                    .tint(Indigo21.action)
                }

                HStack {
                    Spacer(minLength: 0)
                    IndigoPrimaryButton(
                        isBusy ? kfTr("migrate.committing") : kfTr("migrate.commitBtn", ["count": "\(prev.items.count)"]),
                        systemImage: "lock.shield.fill",
                        isLoading: isBusy,
                        disabled: prev.items.isEmpty,
                        size: .medium,
                        fullWidth: false
                    ) {
                        commitImport(prev)
                    }
                }
            }
        }
    }

    /// Kind count pill: kind glyph + `shortTitle: count` (replaces the former emoji prefixes, spec §9).
    private func statPill(_ kind: VaultItemKind, count: Int) -> some View {
        KFPill("\(kind.shortTitle): \(count)", tone: .brand, systemImage: kind.sfSymbol)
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
