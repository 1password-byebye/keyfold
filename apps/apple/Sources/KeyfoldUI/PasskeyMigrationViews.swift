import AuthenticationServices
import KeyfoldCore
import SwiftUI
import UniformTypeIdentifiers
#if os(iOS)
import UIKit
#elseif os(macOS)
import AppKit
#endif

/// Keep the summary short while making every remaining notice accessible.
struct MigrationWarningDetails: View {
    let remaining: ArraySlice<String>

    var body: some View {
        if !remaining.isEmpty {
            DisclosureGroup(kfTr("migrate.showMoreWarnings")) {
                LazyVStack(alignment: .leading, spacing: 8) {
                    ForEach(remaining.indices, id: \.self) { index in
                        Text(MigrationSummaryDTO.warningMessage(remaining[index]))
                            .foregroundStyle(Indigo21.sub)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                }
                .padding(.vertical, 8)
            }
            .font(.system(size: 14))
        }
    }
}

// MARK: - 1. Passkey Detail Section (1Password-style, embedded in LoginItem detail)

/// Displays all synced WebAuthn passkeys belonging to a `.login` item.
/// Private key material is never displayed or copyable.
public struct PasskeysSectionCard: View {
    private struct DeletePasskeyTarget: Identifiable {
        var id: String { "\(rpId)|\(credentialId)" }
        let rpId: String
        let credentialId: String
    }

    public let item: LoginItem
    @ObservedObject public var vault: VaultController
    public let onToast: (String) -> Void

    @State private var pendingDeletePasskey: DeletePasskeyTarget?

    public init(
        item: LoginItem,
        vault: VaultController,
        onToast: @escaping (String) -> Void
    ) {
        self.item = item
        self.vault = vault
        self.onToast = onToast
    }

    public var body: some View {
        if item.itemKind == .login && !item.passkeys.isEmpty {
            VStack(alignment: .leading, spacing: 8) {
                HStack(spacing: 8) {
                    Label(kfTr("passkey.title"), systemImage: "person.badge.key.fill")
                        .font(.system(size: 13.5, weight: .semibold))
                        .foregroundStyle(Indigo21.brand)
                    if item.isPasskeyOnly {
                        Text(kfTr("passkey.passwordlessBadge"))
                            .font(.system(size: 11, weight: .semibold))
                            .foregroundStyle(Indigo21.ok)
                            .padding(.horizontal, 8)
                            .padding(.vertical, 3)
                            .background(Indigo21.ok.opacity(0.14), in: Capsule())
                    }
                    Spacer()
                }
                .padding(.horizontal, 4)

                GroupedCard {
                    ForEach(Array(item.passkeys.enumerated()), id: \.offset) { idx, pk in
                        if idx > 0 { InsetDivider(leading: 54) }
                        passkeyRow(pk)
                    }
                }
            }
            .padding(.top, 14)
            .alert(
                kfTr("passkey.deleteTitle"),
                isPresented: Binding(
                    get: { pendingDeletePasskey != nil },
                    set: { if !$0 { pendingDeletePasskey = nil } }
                ),
                presenting: pendingDeletePasskey
            ) { target in
                Button(kfTr("passkey.delete"), role: .destructive) {
                    if (try? vault.removePasskey(itemID: item.id, rpID: target.rpId, credentialID: target.credentialId)) != nil {
                        onToast(kfTr("passkey.deletedToast", ["rpId": target.rpId]))
                    }
                    pendingDeletePasskey = nil
                }
                Button(kfTr("app.cancel"), role: .cancel) {
                    pendingDeletePasskey = nil
                }
            } message: { target in
                Text(kfTr("passkey.deleteMsg", ["rpId": target.rpId]))
            }
        }
    }

    private func passkeyRow(_ pk: PasskeyRecord) -> some View {
        HStack(alignment: .top, spacing: 12) {
            KeyfoldIconTile("person.badge.key.fill")
            VStack(alignment: .leading, spacing: 4) {
                HStack(spacing: 6) {
                    Text(pk.displayAccountLabel)
                        .font(.system(size: 15.5, weight: .semibold))
                        .foregroundStyle(Indigo21.ink)
                        .lineLimit(1)
                    Spacer()
                    Button(role: .destructive) {
                        pendingDeletePasskey = DeletePasskeyTarget(rpId: pk.rpId, credentialId: pk.credentialId)
                    } label: {
                        Image(systemName: "trash")
                            .font(.system(size: 13.5))
                            .foregroundStyle(Indigo21.danger.opacity(0.85))
                            .frame(width: 28, height: 28)
                    }
                    .buttonStyle(.plain)
                    .help(kfTr("passkey.delete"))
                }
                Text("\(kfTr("passkey.rpId")): \(pk.rpId)")
                    .font(.system(size: 12.5, design: .monospaced))
                    .foregroundStyle(Indigo21.brand)
                if let created = pk.createdAt {
                    Text(kfTr("passkey.createdAt", ["date": Self.dateFormatter.string(from: created)]))
                        .font(.system(size: 12))
                        .foregroundStyle(Indigo21.sub)
                }
                HStack(spacing: 5) {
                    Image(systemName: "lock.shield.fill")
                        .font(.system(size: 11))
                        .foregroundStyle(Indigo21.ok)
                    Text(kfTr("passkey.privateKeyProtected"))
                        .font(.system(size: 11.5))
                        .foregroundStyle(Indigo21.sub)
                }
                .padding(.top, 2)
            }
        }
        .padding(.horizontal, 16)
        .padding(.vertical, 13)
    }

    private static let dateFormatter: DateFormatter = {
        let df = DateFormatter()
        df.dateStyle = .medium
        df.timeStyle = .short
        return df
    }()
}

// MARK: - 2. System CXP (iOS 26+ / macOS 26+) Incoming Activity Handler & Preview Sheet

public struct CredentialExchangeHandlerModifier: ViewModifier {
    @ObservedObject var vault: VaultController
    @State private var cxpFetchRequestID: UUID = UUID()

    public init(vault: VaultController) {
        self.vault = vault
    }

    public func body(content: Content) -> some View {
        content
            .onContinueUserActivity("ASCredentialExchangeActivity") { activity in
                handleIncomingActivity(activity)
            }
            .onChange(of: vault.unlockSessionID) { _, _ in
                cxpFetchRequestID = UUID()
            }
            .alert(
                kfTr("migrate.cxpImportTitle"),
                isPresented: Binding(
                    get: { vault.isUnlocked && vault.pendingCXPImportToken != nil && vault.pendingCXPImportPreview == nil },
                    set: { if !$0 { vault.pendingCXPImportToken = nil } }
                )
            ) {
                Button(kfTr("app.cancel"), role: .cancel) {
                    cxpFetchRequestID = UUID()
                    vault.pendingCXPImportToken = nil
                }
                Button(kfTr("app.confirm")) {
                    guard let token = vault.pendingCXPImportToken else { return }
                    vault.pendingCXPImportToken = nil
                    fetchPreviewForActiveSession(token: token)
                }
            } message: {
                Text("\(vault.activeProfile?.displayName ?? "Keyfold") · \(kfTr("migrate.cxpImportSub"))")
            }
            .sheet(
                isPresented: Binding(
                    get: { vault.isUnlocked && vault.pendingCXPImportPreview != nil },
                    set: { if !$0 { vault.clearPendingCXPImportPreview() } }
                )
            ) {
                if let preview = vault.pendingCXPImportPreview {
                    NavigationStack {
                        CredentialExchangeImportSheet(
                            vault: vault,
                            preview: preview,
                            previewToken: vault.pendingCXPPreviewStorageToken
                        ) {
                            vault.clearPendingCXPImportPreview()
                        }
                    }
                }
            }
            .alert(
                kfTr("migrate.cxpImportTitle"),
                isPresented: Binding(
                    get: { vault.pendingCXPImportError != nil },
                    set: { if !$0 { vault.pendingCXPImportError = nil } }
                )
            ) {
                Button(kfTr("app.done"), role: .cancel) {
                    vault.pendingCXPImportError = nil
                }
            } message: {
                Text(vault.pendingCXPImportError ?? "")
            }
    }

    private func handleIncomingActivity(_ activity: NSUserActivity) {
        guard #available(iOS 26.0, macOS 26.0, *) else { return }
        let rawToken = activity.userInfo?[ASCredentialImportToken]
        let tokenUUID: UUID?
        if let u = rawToken as? UUID {
            tokenUUID = u
        } else if let s = rawToken as? String {
            tokenUUID = UUID(uuidString: s)
        } else {
            tokenUUID = nil
        }
        guard let token = tokenUUID else { return }

        // Security invariant: NEVER fetch plaintext secrets while the vault is locked!
        // Always require an unlocked session & explicit user confirmation of the target identity.
        cxpFetchRequestID = UUID()
        vault.clearPendingCXPImportPreview()
        vault.pendingCXPImportToken = token
    }

    private func fetchPreviewForActiveSession(token: UUID) {
        guard #available(iOS 26.0, macOS 26.0, *) else { return }
        guard let expectedSession = vault.beginCXPImportPreview() else { return }
        let reqID = UUID()
        cxpFetchRequestID = reqID
        let expectedProfileID = vault.activeProfile?.id
        Task { @MainActor in
            do {
                let preview = try await AppleCredentialExchangeBridge.importFromSystemToken(token)
                // Discard stale/superseded preview immediately if a newer activity arrived or
                // the vault locked / switched identity during async fetch (`F263`).
                guard cxpFetchRequestID == reqID,
                      vault.isUnlocked,
                      vault.unlockSessionID == expectedSession,
                      vault.activeProfile?.id == expectedProfileID else {
                    return
                }
                vault.setPendingCXPImportPreview(preview)
            } catch {
                guard cxpFetchRequestID == reqID,
                      vault.isUnlocked,
                      vault.unlockSessionID == expectedSession else { return }
                vault.pendingCXPImportError = error.localizedDescription
            }
        }
    }
}

public extension View {
    func handleKeyfoldCredentialExchange(vault: VaultController) -> some View {
        modifier(CredentialExchangeHandlerModifier(vault: vault))
    }
}

/// Modal preview & commit workflow for incoming FIDO CXP / CXF migrations (iOS & macOS).
public struct CredentialExchangeImportSheet: View {
    @ObservedObject var vault: VaultController
    public let preview: MigrationPreviewDTO
    public let previewToken: UUID?
    public let onDismiss: () -> Void

    @State private var dedupPolicy: MigrationDedupPolicy = .skip
    @State private var preserveSourceVaults: Bool = true
    @State private var targetVaultID: UUID?
    @State private var isBusy: Bool = false
    @State private var report: MigrationCommitReport?

    public init(
        vault: VaultController,
        preview: MigrationPreviewDTO,
        previewToken: UUID? = nil,
        onDismiss: @escaping () -> Void
    ) {
        self.vault = vault
        self.preview = preview
        self.previewToken = previewToken
        self.onDismiss = onDismiss
    }

    private var effectiveVaultMode: MigrationVaultMode {
        if preserveSourceVaults { return .preserveSourceVaults }
        let target = targetVaultID ?? vault.defaultVault?.id ?? UUID()
        return .singleVault(target)
    }

    public var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 16) {
                if let report {
                    let isTotalFailure = report.failedCount > 0 && report.importedCount == 0 && report.skippedCount == 0
                    let isPartialFailure = (report.failedCount > 0 || report.refreshFailed) && !isTotalFailure
                    let needsReview = isPartialFailure || !preview.summary.warnings.isEmpty
                    let calloutTone: CalloutTone = isTotalFailure ? .danger : (needsReview ? .pending : .ok)
                    let calloutIcon = isTotalFailure ? "xmark.octagon.fill" : (needsReview ? "exclamationmark.triangle.fill" : "checkmark.shield.fill")
                    let titleText: String = {
                        if isTotalFailure {
                            return kfTr("migrate.commitFailed", ["failed": "\(report.failedCount)"])
                        }
                        if isPartialFailure {
                            return kfTr(report.refreshFailed ? "migrate.commitRefreshFailed" : "migrate.commitPartial", [
                                "imported": "\(report.importedCount)",
                                "skipped": "\(report.skippedCount)",
                                "failed": "\(report.failedCount)",
                            ])
                        }
                        return kfTr("migrate.commitSuccess", [
                            "imported": "\(report.importedCount)",
                            "skipped": "\(report.skippedCount)",
                        ])
                    }()
                    let warnings = preview.summary.warnings.prefix(8).map(MigrationSummaryDTO.warningMessage)
                    let detailLines = (report.errors + warnings).joined(separator: "\n")
                    DesignCallout(
                        icon: calloutIcon,
                        title: titleText,
                        message: detailLines,
                        tone: calloutTone
                    )
                    MigrationWarningDetails(remaining: preview.summary.warnings.dropFirst(8))
                    if let previewToken, vault.hasStoredMigrationPreview(token: previewToken) {
                        IndigoPrimaryButton(kfTr("migrate.previewTitle"), systemImage: "arrow.uturn.backward") {
                            self.report = nil
                        }
                    } else {
                        IndigoPrimaryButton(kfTr("app.done"), systemImage: "checkmark") {
                            onDismiss()
                        }
                    }
                } else {
                    VStack(alignment: .leading, spacing: 4) {
                        Text(kfTr("migrate.previewTitle"))
                            .font(.system(size: 20, weight: .bold))
                            .foregroundStyle(Indigo21.ink)
                        Text(kfTr("migrate.previewFormat", [
                            "format": preview.detectedFormat,
                            "count": "\(preview.summary.totalItems)",
                        ]))
                            .font(.system(size: 13))
                            .foregroundStyle(Indigo21.sub)
                    }

                    // Category & Passkey badges
                    ScrollView(.horizontal, showsIndicators: false) {
                        HStack(spacing: 8) {
                            if preview.summary.passkeyCount > 0 {
                                badgePill(symbol: "person.badge.key", "\(kfTr("passkey.count", ["count": "\(preview.summary.passkeyCount)"]))", highlight: true)
                            }
                            badgePill(symbol: VaultItemKind.login.sfSymbol, "\(VaultItemKind.login.shortTitle): \(preview.summary.loginCount)")
                            if preview.summary.totpCount > 0 {
                                badgePill(symbol: "timer", "\(kfTr("otp.labelDefault")): \(preview.summary.totpCount)", highlight: true)
                            }
                            if preview.summary.apiCredentialCount > 0 {
                                badgePill(symbol: VaultItemKind.apiCredential.sfSymbol, "\(VaultItemKind.apiCredential.shortTitle): \(preview.summary.apiCredentialCount)")
                            }
                            if preview.summary.serverCount > 0 {
                                badgePill(symbol: VaultItemKind.server.sfSymbol, "\(VaultItemKind.server.shortTitle): \(preview.summary.serverCount)")
                            }
                            if preview.summary.databaseCount > 0 {
                                badgePill(symbol: VaultItemKind.database.sfSymbol, "\(VaultItemKind.database.shortTitle): \(preview.summary.databaseCount)")
                            }
                            if preview.summary.secureNoteCount > 0 {
                                badgePill(symbol: VaultItemKind.secureNote.sfSymbol, "\(VaultItemKind.secureNote.shortTitle): \(preview.summary.secureNoteCount)")
                            }
                            if preview.summary.skippedCount > 0 {
                                badgePill(kfTr("migrate.previewSkipped", ["count": String(preview.summary.skippedCount)]))
                            }
                        }
                    }

                    if !preview.summary.warnings.isEmpty {
                        DesignCallout(
                            icon: "exclamationmark.triangle.fill",
                            title: kfTr("migrate.previewWarnings"),
                            message: preview.summary.warnings.prefix(5).map(MigrationSummaryDTO.warningMessage).joined(separator: "\n"),
                            tone: .pending
                        )
                        MigrationWarningDetails(remaining: preview.summary.warnings.dropFirst(5))
                    }

                    // Preview items
                    GroupedCard {
                        ForEach(Array(preview.items.prefix(40).enumerated()), id: \.offset) { idx, it in
                            if idx > 0 { InsetDivider(leading: 16) }
                            HStack(spacing: 10) {
                                VStack(alignment: .leading, spacing: 2) {
                                    Text(it.previewTitle)
                                        .font(.system(size: 14.5, weight: .semibold))
                                        .foregroundStyle(Indigo21.ink)
                                        .lineLimit(1)
                                    Text(it.username.isEmpty ? (it.domains.first ?? "") : "\(it.username) · \(it.domains.first ?? "")")
                                        .font(.system(size: 12.5))
                                        .foregroundStyle(Indigo21.sub)
                                        .lineLimit(1)
                                }
                                Spacer()
                                if !it.passkeys.isEmpty {
                                    Text(kfTr("passkey.badge"))
                                        .font(.system(size: 10.5, weight: .bold))
                                        .foregroundStyle(Indigo21.ok)
                                        .padding(.horizontal, 7)
                                        .padding(.vertical, 3)
                                        .background(Indigo21.ok.opacity(0.14), in: Capsule())
                                }
                            }
                            .padding(.horizontal, 14)
                            .padding(.vertical, 10)
                        }
                    }

                    // Dedup & vault picker
                    GroupedCard {
                        VStack(alignment: .leading, spacing: 12) {
                            Picker(kfTr("migrate.dedupLabel"), selection: $dedupPolicy) {
                                Text(kfTr("migrate.dedupSkip")).tag(MigrationDedupPolicy.skip)
                                Text(kfTr("migrate.dedupKeepBoth")).tag(MigrationDedupPolicy.keepBoth)
                            }
                            Toggle(kfTr("migrate.vaultModePreserve"), isOn: $preserveSourceVaults)
                                .tint(Indigo21.brand)
                            if !preserveSourceVaults && !vault.vaults.isEmpty {
                                Picker(kfTr("vault.belongsTo"), selection: Binding(
                                    get: { targetVaultID ?? vault.defaultVault?.id ?? vault.vaults[0].id },
                                    set: { targetVaultID = $0 }
                                )) {
                                    ForEach(vault.vaults) { v in
                                        Text(v.name).tag(v.id)
                                    }
                                }
                            }
                        }
                        .padding(14)
                    }

                    IndigoPrimaryButton(
                        isBusy ? kfTr("migrate.committing") : kfTr("migrate.commitBtn", ["count": "\(preview.items.count)"]),
                        systemImage: "lock.shield.fill",
                        isLoading: isBusy,
                        disabled: preview.items.isEmpty
                    ) {
                        let expectedSession = vault.unlockSessionID
                        let token = previewToken
                        let policy = dedupPolicy
                        let mode = effectiveVaultMode
                        isBusy = true
                        Task { @MainActor in
                            await Task.yield()
                            guard vault.isUnlocked, vault.unlockSessionID == expectedSession else {
                                isBusy = false
                                return
                            }
                            if let token {
                                report = await vault.commitStoredMigrationAsync(
                                    token: token,
                                    dedupPolicy: policy,
                                    vaultMode: mode,
                                    expectedItemCount: preview.items.count
                                )
                            } else {
                                report = await vault.commitMigrationAsync(
                                    preview: preview,
                                    dedupPolicy: policy,
                                    vaultMode: mode
                                )
                            }
                            isBusy = false
                        }
                    }
                }
            }
            .padding(20)
        }
        .background(Indigo21.bg.ignoresSafeArea())
        .navigationTitle(kfTr("migrate.navTitle"))
        .interactiveDismissDisabled(isBusy || vault.isImportInProgress)
        .blockedWhileImporting(vault)
        .toolbar {
            ToolbarItem(placement: .cancellationAction) {
                Button(kfTr("app.cancel")) { onDismiss() }
                    .disabled(isBusy)
            }
        }
    }

    private func badgePill(symbol: String? = nil, _ text: String, highlight: Bool = false) -> some View {
        HStack(spacing: 4) {
            if let symbol {
                Image(systemName: symbol).accessibilityHidden(true)
            }
            Text(text)
        }
            .font(.system(size: 12, weight: .semibold))
            .foregroundStyle(highlight ? Indigo21.ok : Indigo21.brand)
            .padding(.horizontal, 10)
            .padding(.vertical, 5)
            .background(highlight ? Indigo21.ok.opacity(0.14) : Indigo21.tint, in: Capsule())
    }
}

// MARK: - 3. Cross-Platform CXP Export Helper & Mobile Migration Center (iOS)

/// Triggers Apple's system `ASCredentialExportManager` on iOS 26+ / macOS 26+.
@MainActor
public enum AppleCXPExporter {
    public static var isSupported: Bool {
        if #available(iOS 26.0, macOS 26.0, *) { return true }
        return false
    }

    /// Exports unlocked vaults via Apple's system CXP sheet and returns the count of passkey HMAC
    /// extensions omitted due to OS/schema limitations so callers can inform the user (`F212`).
    @discardableResult
    public static func exportVaultViaSystemCXP(vault: VaultController) async throws -> Int {
        guard #available(iOS 26.0, macOS 26.0, *) else {
            throw PasskeyVaultError.locked
        }
        guard vault.isUnlocked, let initialProfile = vault.activeProfile else {
            throw PasskeyVaultError.locked
        }
        let expectedSessionID = vault.unlockSessionID
        let expectedProfileID = initialProfile.id
        let anchor: ASPresentationAnchor
        #if os(iOS)
        guard let scene = UIApplication.shared.connectedScenes.compactMap({ $0 as? UIWindowScene }).first,
              let win = scene.windows.first(where: \.isKeyWindow) ?? scene.windows.first else {
            throw PasskeyVaultError.locked
        }
        anchor = win
        #elseif os(macOS)
        guard let win = NSApp.keyWindow ?? NSApp.windows.first else {
            throw PasskeyVaultError.locked
        }
        anchor = win
        #endif
        let manager = ASCredentialExportManager(presentationAnchor: anchor)
        _ = try await manager.requestExport()
        // Re-verify the exact unlocked identity & session after the system authorization dialog returns.
        guard vault.isUnlocked,
              vault.unlockSessionID == expectedSessionID,
              let currentProfile = vault.activeProfile,
              currentProfile.id == expectedProfileID else {
            throw PasskeyVaultError.locked
        }
        let rehydratedItems = try vault.rehydratedActiveItemsForExportStrict()
        let omittedHmacCount = AppleCredentialExchangeBridge.omittedHmacPasskeyCount(in: rehydratedItems)
        let payload = AppleCredentialExchangeBridge.buildExportedCredentialData(
            profile: currentProfile,
            vaults: vault.vaults,
            items: rehydratedItems
        )
        try await manager.exportCredentials(payload)
        return omittedHmacCount
    }
}

#if os(iOS)
private struct KeyfoldCxfFileDocument: FileDocument {
    static var readableContentTypes: [UTType] { [.json, .data] }
    private let serialize: @Sendable () throws -> Data

    init(serialize: @escaping @Sendable () throws -> Data) {
        self.serialize = serialize
    }

    init(configuration: ReadConfiguration) throws {
        let raw = configuration.file.regularFileContents ?? Data()
        self.serialize = { raw }
    }

    func fileWrapper(configuration: WriteConfiguration) throws -> FileWrapper {
        let bytes = try serialize()
        return FileWrapper(regularFileWithContents: bytes)
    }
}

/// iOS Migration & Passkey Exchange Center accessible from the Security tab.
public struct MobileMigrationCenterView: View {
    @ObservedObject var vault: VaultController
    @State private var selectedProvider: String = "cxf"
    @State private var showFileImporter: Bool = false
    @State private var showCxfExportWarning: Bool = false
    @State private var showCxfFileExporter: Bool = false
    @State private var pendingExportDoc: KeyfoldCxfFileDocument?
    @State private var selection = MigrationPreviewSelection()
    @State private var pickerRequest: MigrationPreviewSelection.Request?
    private var preview: MigrationPreviewDTO? { selection.preview }
    private var previewToken: UUID? { selection.token }
    @State private var isParsingImport: Bool = false
    @State private var errorMessage: String?
    @State private var statusBanner: String?
    @State private var isExporting: Bool = false

    public init(vault: VaultController) {
        self.vault = vault
    }

    public var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 16) {
                // 1. Direct CXP App-to-App Migration (1Password / Apple Passwords -> Keyfold)
                DesignCallout(
                    icon: "arrow.left.arrow.right.circle.fill",
                    title: kfTr("migrate.cxpImportTitle"),
                    message: kfTr("migrate.cxpImportSub"),
                    tone: .brand
                )

                // 2. File-based import (.cxf, .1pux, .csv)
                GroupedCard {
                    VStack(alignment: .leading, spacing: 12) {
                        Text(kfTr("migrate.sourcesTitle"))
                            .font(.system(size: 14, weight: .semibold))
                            .foregroundStyle(Indigo21.sub)

                        Picker("", selection: $selectedProvider) {
                            Text(kfTr("migrate.provider.cxf")).tag("cxf")
                            Text(kfTr("migrate.provider.onepassword")).tag("onepassword")
                            Text(kfTr("migrate.provider.apple")).tag("apple_passwords")
                        }
                        .pickerStyle(.segmented)

                        IndigoPrimaryButton(chooseFileButtonLabel, systemImage: "doc.badge.plus") {
                            guard vault.isUnlocked else { return }
                            pickerRequest = selection.begin(providerID: selectedProvider, in: vault)
                            isParsingImport = false
                            errorMessage = nil
                            showFileImporter = true
                        }
                    }
                    .padding(16)
                }

                // 3. Export via System CXP (iOS 26+, zero plaintext file) AND explicit plaintext .cxf file export (all iOS)
                GroupedCard {
                    VStack(alignment: .leading, spacing: 10) {
                        Text(kfTr("migrate.exportCxfBtn"))
                            .font(.system(size: 15.5, weight: .semibold))
                            .foregroundStyle(Indigo21.ink)
                        Text(kfTr("migrate.exportCxfSub"))
                            .font(.system(size: 13))
                            .foregroundStyle(Indigo21.sub)

                        if AppleCXPExporter.isSupported {
                            IndigoPrimaryButton(
                                kfTr("migrate.exportCxfBtn"),
                                systemImage: "arrow.left.arrow.right.circle.fill"
                            ) {
                                isExporting = true
                                errorMessage = nil
                                statusBanner = nil
                                Task {
                                    do {
                                        let omittedHmac = try await AppleCXPExporter.exportVaultViaSystemCXP(vault: vault)
                                        if omittedHmac > 0 {
                                            statusBanner = "⚠ \(kfTr("migrate.exportCxfHmacOmitted", ["title": kfTr("migrate.exportCxfBtn"), "count": "\(omittedHmac)"]))"
                                        } else {
                                            statusBanner = "✓ \(kfTr("migrate.exportCxfBtn"))"
                                        }
                                    } catch {
                                        errorMessage = error.localizedDescription
                                    }
                                    isExporting = false
                                }
                            }
                            .disabled(isExporting || !vault.isUnlocked)
                        }

                        IndigoSecondaryButton(
                            kfTr("migrate.exportCxfFileBtn"),
                            systemImage: "square.and.arrow.up"
                        ) {
                            errorMessage = nil
                            statusBanner = nil
                            showCxfExportWarning = true
                        }
                        .disabled(isExporting || !vault.isUnlocked)
                    }
                    .padding(16)
                }

                if let errorMessage {
                    DesignCallout(icon: "exclamationmark.triangle", title: kfTr("migrate.errTitle"), message: errorMessage, tone: .danger)
                }
                if let statusBanner {
                    DesignCallout(icon: "checkmark.shield.fill", title: statusBanner, message: "", tone: .ok)
                }
            }
            .padding(16)
        }
        .background(Indigo21.bg.ignoresSafeArea())
        .navigationTitle(kfTr("settings.migration"))
        .alert(kfTr("migrate.exportCxfWarnTitle"), isPresented: $showCxfExportWarning) {
            Button(kfTr("app.cancel"), role: .cancel) {}
            Button(kfTr("migrate.exportCxfConfirm"), role: .destructive) {
                let expectedSessionID = vault.unlockSessionID
                let expectedProfileID = vault.activeProfile?.id
                guard vault.isUnlocked, expectedProfileID != nil else { return }
                let controller = vault
                pendingExportDoc = KeyfoldCxfFileDocument {
                    let run: @MainActor () throws -> Data = {
                        guard controller.isUnlocked,
                              controller.unlockSessionID == expectedSessionID,
                              controller.activeProfile?.id == expectedProfileID else {
                            throw PasskeyVaultError.locked
                        }
                        return try controller.exportVaultAsCxfData()
                    }
                    if Thread.isMainThread {
                        return try MainActor.assumeIsolated(run)
                    }
                    return try DispatchQueue.main.sync {
                        try MainActor.assumeIsolated(run)
                    }
                }
                showCxfFileExporter = true
            }
        } message: {
            Text(kfTr("migrate.exportCxfWarnBody"))
        }
        .fileExporter(
            isPresented: $showCxfFileExporter,
            document: pendingExportDoc,
            contentType: .json,
            defaultFilename: "keyfold-export.cxf"
        ) { result in
            pendingExportDoc = nil
            switch result {
            case let .success(url):
                statusBanner = "✓ \(url.lastPathComponent)"
            case let .failure(err):
                errorMessage = err.localizedDescription
            }
        }
        .onDisappear {
            // The picker and the presented import sheet have their own dismissal paths.
            // A parser still running when the user navigates back may no longer publish.
            if isParsingImport && previewToken == nil {
                selection.release(in: vault)
                isParsingImport = false
            }
        }
        .onChange(of: selectedProvider) { _, _ in
            clearImportSelection()
        }
        .onChange(of: vault.unlockSessionID) { _, _ in
            clearImportSelection()
            pendingExportDoc = nil
        }
        .fileImporter(
            isPresented: $showFileImporter,
            allowedContentTypes: [.data, .json, .commaSeparatedText, .zip]
        ) { [request = pickerRequest] result in
            guard let request, selection.accepts(request, providerID: selectedProvider, in: vault) else { return }
            pickerRequest = nil
            switch result {
            case let .success(url):
                let providerId = request.providerID
                isParsingImport = true
                Task {
                    do {
                        let parsed = try await Task.detached(priority: .userInitiated) { () throws -> MigrationPreviewDTO in
                            let scoped = url.startAccessingSecurityScopedResource()
                            defer { if scoped { url.stopAccessingSecurityScopedResource() } }
                            let data = try RustMigrationCore.readBoundedMigrationFileData(from: url)
                            return try RustMigrationCore.parse(
                                providerId: providerId,
                                filename: url.lastPathComponent,
                                data: data
                            )
                        }.value
                        if selection.publish(parsed, for: request, providerID: selectedProvider, in: vault) {
                            errorMessage = nil
                        }
                    } catch {
                        if selection.accepts(request, providerID: selectedProvider, in: vault) {
                            errorMessage = error.localizedDescription
                        }
                    }
                    if selection.current == request {
                        isParsingImport = false
                    }
                }
            case let .failure(err):
                errorMessage = err.localizedDescription
            }
        }
        .sheet(
            isPresented: Binding(
                get: { preview != nil },
                set: {
                    if !$0 && previewToken != nil { clearImportSelection() }
                }
            )
        ) {
            if let preview {
                NavigationStack {
                    CredentialExchangeImportSheet(
                        vault: vault,
                        preview: preview,
                        previewToken: previewToken
                    ) {
                        clearImportSelection()
                    }
                }
            }
        }
    }
    private func clearImportSelection() {
        selection.clear(in: vault)
        pickerRequest = nil
        isParsingImport = false
    }

    private var chooseFileButtonLabel: String {
        switch selectedProvider {
        case "cxf": return kfTr("migrate.chooseCxfFile")
        case "apple_passwords": return kfTr("migrate.chooseAppleFile")
        default: return kfTr("migrate.chooseFile")
        }
    }
}
#endif
