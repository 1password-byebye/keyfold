#if os(macOS)
import CryptoKit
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
    @State private var selection = MigrationPreviewSelection()
    @State private var pickerRequest: MigrationPreviewSelection.Request?
    private var preview: MigrationPreviewDTO? { selection.preview }
    private var previewToken: UUID? { selection.token }
    @State private var dedupPolicy: MigrationDedupPolicy = .skip
    @State private var preserveSourceVaults: Bool = true
    @State private var targetVaultID: UUID?
    @State private var isBusy: Bool = false
    @State private var isCommitting: Bool = false
    @State private var canShredLastSourceFile: Bool = false
    @State private var didShredLastSourceFile: Bool = false
    @State private var isShreddingSourceFile: Bool = false
    @State private var showShredConfirmAlert: Bool = false
    @State private var shredRequestID: UUID = UUID()
    @State private var errorMessage: String?
    @State private var lastReport: MigrationCommitReport?
    @State private var lastPreviewWarnings: [String] = []
    @State private var cachedDuplicateCount: Int = 0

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
                                    guard !isCommitting, !isShreddingSourceFile else { return }
                                    selectedProviderId = provider.id
                                    clearPreviewState()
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
                                .disabled(isCommitting || isShreddingSourceFile)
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
                } else if selectedProviderId == "onepassword" {
                    onePasswordImportCard
                } else {
                    cxfAndAppleImportCard
                }

                // 2b. Export Keyfold Vault via System CXP or Standard CXF v1 File
                cxfExportCard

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
                    let isTotalFailure = report.failedCount > 0 && report.importedCount == 0 && report.updatedCount == 0 && report.skippedCount == 0
                    let isPartialFailure = (report.failedCount > 0 || report.refreshFailed) && !isTotalFailure
                    let tone: CalloutTone = isTotalFailure ? .danger : (isPartialFailure ? .pending : .ok)
                    let title: String = {
                        if isTotalFailure {
                            return kfTr("migrate.commitFailed", ["failed": "\(report.failedCount)"])
                        }
                        if isPartialFailure {
                            return kfTr(report.refreshFailed ? "migrate.commitRefreshFailed" : "migrate.commitPartial", [
                                "imported": "\(report.importedCount)",
                                "updated": "\(report.updatedCount)",
                                "skipped": "\(report.skippedCount)",
                                "failed": "\(report.failedCount)",
                            ])
                        }
                        return kfTr("migrate.commitSuccess", [
                            "imported": "\(report.importedCount)",
                            "updated": "\(report.updatedCount)",
                            "skipped": "\(report.skippedCount)",
                        ])
                    }()
                    let details = (
                        [didShredLastSourceFile ? kfTr("migrate.shredSuccess") : ""]
                        + report.errors
                        + lastPreviewWarnings
                    )
                        .filter { !$0.isEmpty }
                        .prefix(8)
                        .joined(separator: "\n")
                    VStack(alignment: .leading, spacing: 10) {
                        DesignCallout(
                            icon: isTotalFailure ? "xmark.octagon.fill" : (isPartialFailure ? "exclamationmark.triangle.fill" : "checkmark.shield.fill"),
                            title: title,
                            message: details,
                            tone: tone
                        )
                        if canShredLastSourceFile && !didShredLastSourceFile {
                            Button(role: .destructive) {
                                showShredConfirmAlert = true
                            } label: {
                                Label(kfTr("migrate.shredManualBtn"), systemImage: "flame.fill")
                            }
                            .buttonStyle(.bordered)
                            .tint(Indigo21.danger)
                            .disabled(isShreddingSourceFile || isCommitting)
                        }
                    }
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
        .onDisappear {
            // A confirmed commit owns its token, including while waiting for the main actor.
            guard !isCommitting, selection.current != nil else { return }
            selection.release(in: vault)
            resetPreviewDisplay()
        }
        .onChange(of: importMode) { _, _ in
            if previewToken == nil && selection.current != nil { clearPreviewState() }
        }
        .onChange(of: vault.unlockSessionID) { _, _ in
            clearPreviewState(force: true)
            lastReport = nil
            lastPreviewWarnings = []
            canShredLastSourceFile = false
            didShredLastSourceFile = false
            isShreddingSourceFile = false
            shredRequestID = UUID()
            showShredConfirmAlert = false
            errorMessage = nil
        }
        .alert(kfTr("migrate.shredConfirmTitle"), isPresented: $showShredConfirmAlert) {
            Button(kfTr("app.cancel"), role: .cancel) {}
            Button(kfTr("migrate.shredConfirmAction"), role: .destructive) {
                shredLastCommittedSource()
            }
        } message: {
            Text(kfTr("migrate.shredConfirmBody"))
        }
        .onChange(of: previewToken) { _, _ in refreshDuplicateCount() }
        .onChange(of: preserveSourceVaults) { _, _ in refreshDuplicateCount() }
        .onChange(of: targetVaultID) { _, _ in refreshDuplicateCount() }
        .onChange(of: vault.itemsStateGeneration) { _, _ in refreshDuplicateCount() }
        .task {
            cliStatus = await OnePasswordCLIBridge.detectCLI()
        }
        .fileImporter(
            isPresented: $showFileImporter,
            allowedContentTypes: [.data, .commaSeparatedText, .zip, .json]
        ) { [request = pickerRequest] result in
            guard let request, selection.accepts(request, providerID: selectedProviderId, in: vault) else { return }
            pickerRequest = nil
            switch result {
            case let .success(url):
                loadExportFile(url, for: request)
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
                            chooseExportFile()
                        }
                        .buttonStyle(.borderedProminent)
                        .tint(Indigo21.action)
                        .disabled(isCommitting || isShreddingSourceFile)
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
                            disabled: !cliStatus.installed || isCommitting || isShreddingSourceFile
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

    private func refreshDuplicateCount() {
        // Counted on the stored preview: the one held here is redacted.
        cachedDuplicateCount = previewToken.map {
            vault.migrationDuplicateCount(forStoredPreview: $0, vaultMode: effectiveVaultMode)
        } ?? 0
    }

    private func previewCommitCard(_ prev: MigrationPreviewDTO) -> some View {
        let dupCount = cachedDuplicateCount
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
                        clearPreviewState()
                    }
                    .buttonStyle(.bordered)
                    .disabled(isCommitting || isShreddingSourceFile)
                }

                // 5-Kind & TOTP Summary Pills
                HStack(spacing: 8) {
                    if prev.summary.passkeyCount > 0 {
                        statPill("🔐 \(kfTr("passkey.badge")): \(prev.summary.passkeyCount)", highlight: true)
                    }
                    statPill("🌐 \(VaultItemKind.login.shortTitle): \(prev.summary.loginCount)")
                    statPill("🔑 \(VaultItemKind.apiCredential.shortTitle): \(prev.summary.apiCredentialCount)")
                    statPill("🖥️ \(VaultItemKind.server.shortTitle): \(prev.summary.serverCount)")
                    statPill("🗄️ \(VaultItemKind.database.shortTitle): \(prev.summary.databaseCount)")
                    statPill("📄 \(VaultItemKind.secureNote.shortTitle): \(prev.summary.secureNoteCount)")
                    statPill("\(kfTr("otp.labelDefault")) · \(prev.summary.totpCount)", highlight: true)
                    if dupCount > 0 {
                        statPill("DUP: \(dupCount)")
                    }
                    if prev.summary.skippedCount > 0 {
                        statPill(kfTr("migrate.previewSkipped", ["count": "\(prev.summary.skippedCount)"]))
                    }
                    if prev.summary.droppedCredentialCount > 0 {
                        statPill("⚠ \(prev.summary.droppedCredentialCount)")
                    }
                }
                .lineLimit(1)

                if !prev.summary.warnings.isEmpty {
                    DesignCallout(
                        icon: "exclamationmark.triangle.fill",
                        title: "⚠ \(prev.summary.warnings.count)",
                        message: prev.summary.warnings.prefix(6).joined(separator: "\n"),
                        tone: .pending
                    )
                }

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
                                if !it.passkeys.isEmpty {
                                    Text(kfTr("passkey.badge"))
                                        .font(.system(size: 10, weight: .bold))
                                        .foregroundStyle(Indigo21.brand)
                                        .padding(.horizontal, 6)
                                        .padding(.vertical, 2)
                                        .background(Indigo21.tint, in: Capsule())
                                }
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

                IndigoPrimaryButton(
                    isBusy ? kfTr("migrate.committing") : kfTr("migrate.commitBtn", ["count": "\(prev.items.count)"]),
                    systemImage: "lock.shield.fill",
                    isLoading: isBusy,
                    disabled: prev.items.isEmpty || isShreddingSourceFile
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

    private var cxfAndAppleImportCard: some View {
        GroupedCard {
            VStack(alignment: .leading, spacing: 14) {
                DesignCallout(
                    icon: "arrow.left.arrow.right.circle.fill",
                    title: kfTr("migrate.cxpImportTitle"),
                    message: kfTr("migrate.cxpImportSub"),
                    tone: .brand
                )

                VStack(spacing: 10) {
                    Image(systemName: "person.badge.key.fill")
                        .font(.system(size: 28))
                        .foregroundStyle(Indigo21.brand)
                    Text(selectedProviderDropTitle)
                        .font(.system(size: 14.5, weight: .semibold))
                        .foregroundStyle(Indigo21.ink)
                    Text(kfTr("migrate.dropSub"))
                        .font(.system(size: 12.5))
                        .foregroundStyle(Indigo21.sub)
                    Button(selectedProviderChooseButtonLabel) {
                        chooseExportFile()
                    }
                    .buttonStyle(.borderedProminent)
                    .tint(Indigo21.action)
                    .disabled(isCommitting || isShreddingSourceFile)
                    .padding(.top, 4)
                }
                .frame(maxWidth: .infinity)
                .padding(.vertical, 22)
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
            }
            .padding(18)
        }
    }

    private var cxfExportCard: some View {
        GroupedCard {
            HStack(spacing: 14) {
                KeyfoldIconTile("square.and.arrow.up")
                VStack(alignment: .leading, spacing: 3) {
                    Text(kfTr("migrate.exportCxfBtn"))
                        .font(.system(size: 14.5, weight: .semibold))
                        .foregroundStyle(Indigo21.ink)
                    Text(kfTr("migrate.exportCxfSub"))
                        .font(.system(size: 12.5))
                        .foregroundStyle(Indigo21.sub)
                }
                Spacer()
                if AppleCXPExporter.isSupported {
                    Button("CXP") {
                        Task {
                            do {
                                let omittedHmac = try await AppleCXPExporter.exportVaultViaSystemCXP(vault: vault)
                                if omittedHmac > 0 {
                                    errorMessage = kfTr("migrate.exportCxfHmacOmitted", [
                                        "title": kfTr("migrate.exportCxfBtn"),
                                        "count": "\(omittedHmac)",
                                    ])
                                } else {
                                    onToast("✓ \(kfTr("migrate.exportCxfBtn"))")
                                }
                            } catch {
                                errorMessage = error.localizedDescription
                            }
                        }
                    }
                    .buttonStyle(.borderedProminent)
                    .tint(Indigo21.action)
                }
                Button(".cxf") {
                    exportCxfFilePanel()
                }
                .buttonStyle(.bordered)
            }
            .padding(16)
        }
    }

    private func exportCxfFilePanel() {
        let expectedSessionID = vault.unlockSessionID
        let expectedProfileID = vault.activeProfile?.id
        guard vault.isUnlocked, expectedProfileID != nil else { return }

        let alert = NSAlert()
        alert.alertStyle = .warning
        alert.messageText = kfTr("migrate.exportCxfWarnTitle")
        alert.informativeText = kfTr("migrate.exportCxfWarnBody")
        alert.addButton(withTitle: kfTr("migrate.exportCxfConfirm"))
        alert.addButton(withTitle: kfTr("app.cancel"))
        guard alert.runModal() == .alertFirstButtonReturn else { return }
        guard vault.isUnlocked,
              vault.unlockSessionID == expectedSessionID,
              vault.activeProfile?.id == expectedProfileID else {
            return
        }

        let panel = NSSavePanel()
        panel.nameFieldStringValue = "keyfold-export.cxf"
        panel.canCreateDirectories = true
        guard panel.runModal() == .OK, let url = panel.url else { return }

        // Re-check session lock & identity AFTER modal save panel closes and BEFORE serializing plaintext.
        guard vault.isUnlocked,
              vault.unlockSessionID == expectedSessionID,
              vault.activeProfile?.id == expectedProfileID else {
            return
        }
        // Reject exporting plaintext .cxf inside Keyfold's encrypted vault directory or via a symlink.
        if vault.isURLInsideVaultStorage(url) {
            errorMessage = "Cannot export plaintext .cxf inside Keyfold vault storage directory"
            return
        }
        if let attrs = try? FileManager.default.attributesOfItem(atPath: url.path),
           (attrs[.type] as? FileAttributeType) == .typeSymbolicLink {
            errorMessage = "Refusing to overwrite symlink destination for plaintext .cxf export"
            return
        }
        do {
            let cxfData = try vault.exportVaultAsCxfData()
            try cxfData.write(to: url, options: .atomic)
            try? FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: url.path)
            onToast("✓ \(url.lastPathComponent)")
        } catch {
            errorMessage = error.localizedDescription
        }
    }

    private func providerDisplayName(_ p: MigrationProviderInfo) -> String {
        switch p.id {
        case "onepassword": return kfTr("migrate.provider.onepassword")
        case "apple_passwords": return kfTr("migrate.provider.apple")
        case "cxf": return kfTr("migrate.provider.cxf")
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
        case "cxf": return kfTr("migrate.provider.cxfDesc")
        case "chrome_edge": return kfTr("migrate.provider.chromeDesc")
        case "bitwarden": return kfTr("migrate.provider.bitwardenDesc")
        case "keepass": return kfTr("migrate.provider.keepassDesc")
        default: return kfTr("migrate.comingSoonNotice")
        }
    }

    private var selectedProviderDropTitle: String {
        switch selectedProviderId {
        case "cxf": return kfTr("migrate.dropCxfTitle")
        case "apple_passwords": return kfTr("migrate.dropAppleTitle")
        default: return kfTr("migrate.dropTitle")
        }
    }

    private var selectedProviderChooseButtonLabel: String {
        switch selectedProviderId {
        case "cxf": return kfTr("migrate.chooseCxfFile")
        case "apple_passwords": return kfTr("migrate.chooseAppleFile")
        default: return kfTr("migrate.chooseFile")
        }
    }

    private func clearPreviewState(force: Bool = false) {
        guard force || (!isCommitting && !isShreddingSourceFile) else { return }
        selection.clear(in: vault)
        resetPreviewDisplay()
        if force { isCommitting = false }
    }

    private func resetPreviewDisplay() {
        pickerRequest = nil
        isBusy = false
        pickedFileURL = nil
        canShredLastSourceFile = false
        didShredLastSourceFile = false
    }

    private func beginSourceSelection() -> MigrationPreviewSelection.Request? {
        guard vault.isUnlocked, !isCommitting, !isShreddingSourceFile else { return nil }
        resetPreviewDisplay()
        errorMessage = nil
        lastReport = nil
        return selection.begin(providerID: selectedProviderId, in: vault)
    }

    private func chooseExportFile() {
        guard let request = beginSourceSelection() else { return }
        pickerRequest = request
        showFileImporter = true
    }

    private func loadExportFile(_ url: URL, for request: MigrationPreviewSelection.Request) {
        guard selection.accepts(request, providerID: selectedProviderId, in: vault),
              !isCommitting, !isShreddingSourceFile else { return }
        let providerId = request.providerID
        isBusy = true
        Task {
            do {
                let (parsed, sha256, fileIdentity) = try await Task.detached(priority: .userInitiated) { () throws -> (MigrationPreviewDTO, Data, ExportFileIdentity?) in
                    let scoped = url.startAccessingSecurityScopedResource()
                    defer { if scoped { url.stopAccessingSecurityScopedResource() } }
                    let verified = try RustMigrationCore.readVerifiedMigrationFile(from: url)
                    let dto = try RustMigrationCore.parse(
                        providerId: providerId,
                        filename: url.lastPathComponent,
                        data: verified.data
                    )
                    return (dto, verified.sha256, verified.identity)
                }.value
                if selection.publish(
                    parsed, for: request, providerID: selectedProviderId, in: vault,
                    sourceURL: fileIdentity != nil ? url : nil,
                    sourceSHA256: fileIdentity != nil ? sha256 : nil,
                    sourceIdentity: fileIdentity
                ) {
                    pickedFileURL = url
                }
            } catch {
                if selection.accepts(request, providerID: selectedProviderId, in: vault) {
                    errorMessage = error.localizedDescription
                }
            }
            if selection.current == request {
                isBusy = false
            }
        }
    }

    private func handleDroppedFileProviders(_ providers: [NSItemProvider]) -> Bool {
        guard !isCommitting, !isShreddingSourceFile else { return false }
        guard let provider = providers.first(where: { $0.hasItemConformingToTypeIdentifier(UTType.fileURL.identifier) }) else {
            return false
        }
        guard let request = beginSourceSelection() else { return false }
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
                    loadExportFile(url, for: request)
                }
            }
        }
        return true
    }

    private func runLiveOpCliFetch() {
        guard let request = beginSourceSelection() else { return }
        isBusy = true
        Task {
            do {
                let parsed = try await OnePasswordCLIBridge.fetchLivePreview()
                selection.publish(parsed, for: request, providerID: selectedProviderId, in: vault)
            } catch {
                if selection.accepts(request, providerID: selectedProviderId, in: vault) {
                    errorMessage = error.localizedDescription
                }
            }
            if selection.current == request {
                isBusy = false
            }
        }
    }

    private func shredLastCommittedSource() {
        guard !isShreddingSourceFile,
              canShredLastSourceFile,
              let expectedReport = lastReport,
              let shredToken = expectedReport.shredToken else {
            return
        }
        let expectedSession = vault.unlockSessionID
        let expectedReq = selection.current
        let shredID = UUID()
        shredRequestID = shredID
        isShreddingSourceFile = true
        Task { @MainActor in
            let ok = await vault.shredLastCommittedMigrationSourceFileAsync(token: shredToken)
            guard shredRequestID == shredID else { return }
            isShreddingSourceFile = false
            guard vault.isUnlocked,
                  vault.unlockSessionID == expectedSession,
                  lastReport == expectedReport,
                  selection.current == expectedReq else {
                return
            }
            canShredLastSourceFile = false
            if ok {
                didShredLastSourceFile = true
                pickedFileURL = nil
                onToast(kfTr("migrate.shredSuccess"))
            } else {
                onToast(kfTr("migrate.shredFailed"))
            }
        }
    }

    private func commitImport(_ prev: MigrationPreviewDTO) {
        guard !isCommitting, !isShreddingSourceFile else { return }
        let expectedSession = vault.unlockSessionID
        let commitToken = previewToken
        let policy = dedupPolicy
        let mode = effectiveVaultMode
        isCommitting = true
        isBusy = true
        errorMessage = nil
        canShredLastSourceFile = false
        didShredLastSourceFile = false
        Task { @MainActor in
            await Task.yield()
            guard vault.isUnlocked, vault.unlockSessionID == expectedSession else {
                isCommitting = false
                isBusy = false
                return
            }
            let report: MigrationCommitReport
            if let commitToken {
                report = await vault.commitStoredMigrationAsync(
                    token: commitToken,
                    dedupPolicy: policy,
                    vaultMode: mode,
                    expectedItemCount: prev.items.count
                )
            } else {
                report = await vault.commitMigrationAsync(
                    preview: prev,
                    dedupPolicy: policy,
                    vaultMode: mode
                )
            }
            guard vault.isUnlocked, vault.unlockSessionID == expectedSession else {
                isCommitting = false
                isBusy = false
                return
            }
            lastPreviewWarnings = prev.summary.warnings
            lastReport = report
            canShredLastSourceFile = report.canShredSourceFile
            didShredLastSourceFile = false
            selection.didCommit(token: commitToken, in: vault)
            isCommitting = false
            isBusy = false
            if report.failedCount > 0 && report.importedCount == 0 && report.updatedCount == 0 && report.skippedCount == 0 {
                onToast(kfTr("migrate.commitFailed", ["failed": "\(report.failedCount)"]))
            } else if report.failedCount > 0 || report.refreshFailed {
                onToast(kfTr(report.refreshFailed ? "migrate.commitRefreshFailed" : "migrate.commitPartial", [
                    "imported": "\(report.importedCount)",
                    "updated": "\(report.updatedCount)",
                    "skipped": "\(report.skippedCount)",
                    "failed": "\(report.failedCount)",
                ]))
            } else {
                onToast(kfTr("migrate.commitSuccess", [
                    "imported": "\(report.importedCount)",
                    "updated": "\(report.updatedCount)",
                    "skipped": "\(report.skippedCount)",
                ]))
            }
        }
    }
}
#endif
