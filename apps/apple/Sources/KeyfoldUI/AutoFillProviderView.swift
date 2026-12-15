import KeyfoldCore
import SwiftUI

/// Describes why the OS woke Keyfold's AutoFill Credential Provider Extension.
public enum AutoFillRequestMode: Sendable, Equatable {
    case credentialList(domains: [String])
    case providePassword(recordRef: AutoFillRecordRef?, domains: [String])
    case provideOneTimeCode(recordRef: AutoFillRecordRef?, domains: [String])
    case textToInsert
}

/// Shared Indigo 21 SwiftUI interface embedded by both `KeyfoldiOSAutoFill` (UIKit)
/// and `KeyfoldMacAutoFill` (AppKit) Credential Provider Extensions.
///
/// Security invariants:
/// - Never releases credentials without biometry (Face ID / Touch ID) or Master Password unlock.
/// - Password/OTP autofill strictly restricts results to `.login` entries and prioritizes exact domain match.
/// - Wipes in-memory `VaultRootKey` immediately upon completion or cancellation.
public struct AutoFillProviderView: View {
    @ObservedObject var vault: VaultController
    public let mode: AutoFillRequestMode
    public let onCancel: () -> Void
    public let onSelectPassword: (String, String) -> Void
    public let onSelectOneTimeCode: (String) -> Void
    public let onSelectTextToInsert: (String) -> Void

    @State private var masterPassword: String = ""
    @State private var revealPassword: Bool = false
    @State private var searchText: String = ""
    @State private var didAttemptAutoBiometry: Bool = false

    public init(
        vault: VaultController,
        mode: AutoFillRequestMode,
        onCancel: @escaping () -> Void,
        onSelectPassword: @escaping (String, String) -> Void,
        onSelectOneTimeCode: @escaping (String) -> Void,
        onSelectTextToInsert: @escaping (String) -> Void
    ) {
        self.vault = vault
        self.mode = mode
        self.onCancel = onCancel
        self.onSelectPassword = onSelectPassword
        self.onSelectOneTimeCode = onSelectOneTimeCode
        self.onSelectTextToInsert = onSelectTextToInsert
    }

    private var requestedDomains: [String] {
        switch mode {
        case let .credentialList(domains),
             let .providePassword(_, domains),
             let .provideOneTimeCode(_, domains):
            return domains
        case .textToInsert:
            return []
        }
    }

    private var requestedRecordRef: AutoFillRecordRef? {
        switch mode {
        case let .providePassword(ref, _), let .provideOneTimeCode(ref, _):
            return ref
        default:
            return nil
        }
    }

    public var body: some View {
        ZStack {
            Indigo21.bg.ignoresSafeArea()

            VStack(spacing: 0) {
                headerBar
                Divider().background(Indigo21.line)

                if vault.profiles.isEmpty {
                    emptyProfilesState
                } else if !vault.isUnlocked {
                    unlockPanel
                } else {
                    unlockedSelectionPanel
                }
            }
        }
        .onAppear {
            vault.reloadProfiles()
            if let ref = requestedRecordRef {
                vault.selectProfile(bySpaceID: ref.spaceID)
            }
            if !didAttemptAutoBiometry && !vault.isUnlocked && vault.biometricQuickUnlockEnabled {
                didAttemptAutoBiometry = true
                Task { await attemptBiometricUnlock() }
            }
        }
        .onDisappear {
            masterPassword = ""
            vault.lockCurrentSession()
        }
    }

    private var headerBar: some View {
        HStack(spacing: 10) {
            Button(kfTr("app.cancel")) {
                vault.lockCurrentSession()
                onCancel()
            }
            .font(.system(size: 15, weight: .medium))
            .foregroundStyle(Indigo21.sub)
            .buttonStyle(.plain)

            Spacer()

            HStack(spacing: 6) {
                KeyfoldCompactMark(size: 20)
                Text(kfTr("autofill.extTitle"))
                    .font(.system(size: 16, weight: .semibold))
                    .foregroundStyle(Indigo21.ink)
            }

            Spacer()

            if vault.profiles.count > 1, let active = vault.activeProfile {
                Menu {
                    ForEach(vault.profiles) { profile in
                        Button {
                            masterPassword = ""
                            vault.switchIdentity(to: profile.id)
                        } label: {
                            Label(profile.displayName, systemImage: profile.glyph.sfSymbol)
                        }
                    }
                } label: {
                    HStack(spacing: 4) {
                        IdentityAvatarView(glyph: active.glyph, size: 22)
                        Image(systemName: "chevron.down")
                            .font(.system(size: 10, weight: .bold))
                            .foregroundStyle(Indigo21.sub)
                    }
                }
            } else {
                Color.clear.frame(width: 44, height: 22)
            }
        }
        .padding(.horizontal, 16)
        .padding(.vertical, 12)
    }

    private var emptyProfilesState: some View {
        VStack(spacing: 14) {
            Spacer()
            Image(systemName: "key.slash")
                .font(.system(size: 34))
                .foregroundStyle(Indigo21.sub)
            Text(kfTr("autofill.noProfiles"))
                .font(.system(size: 15))
                .foregroundStyle(Indigo21.sub)
                .multilineTextAlignment(.center)
                .padding(.horizontal, 28)
            Spacer()
        }
    }

    private var unlockPanel: some View {
        ScrollView {
            VStack(spacing: 16) {
                if let active = vault.activeProfile {
                    VStack(spacing: 8) {
                        IdentityAvatarView(glyph: active.glyph, size: 52)
                        Text(active.displayName)
                            .font(.system(size: 18, weight: .semibold))
                            .foregroundStyle(Indigo21.ink)
                        if let firstDomain = requestedDomains.first {
                            Text(firstDomain)
                                .font(.system(size: 13.5, design: .monospaced))
                                .foregroundStyle(Indigo21.brand)
                                .padding(.horizontal, 10)
                                .padding(.vertical, 4)
                                .background(Indigo21.tint, in: Capsule())
                        }
                    }
                    .padding(.top, 18)
                }

                if vault.biometricQuickUnlockEnabled {
                    IndigoPrimaryButton(
                        kfTr("autofill.unlockWithBiometry"),
                        systemImage: "faceid",
                        isLoading: vault.isBusy
                    ) {
                        Task { await attemptBiometricUnlock() }
                    }
                }

                GroupedCard {
                    HStack(spacing: 10) {
                        Image(systemName: "key")
                            .foregroundStyle(Indigo21.sub)
                        Group {
                            if revealPassword {
                                TextField(kfTr("auth.masterPasswordPlaceholder"), text: $masterPassword)
                            } else {
                                SecureField(kfTr("auth.masterPasswordPlaceholder"), text: $masterPassword)
                            }
                        }
                        .textFieldStyle(.plain)
                        .font(.system(size: 16))
                        .foregroundStyle(Indigo21.ink)
                        .onSubmit { Task { await attemptMasterPasswordUnlock() } }

                        Button {
                            revealPassword.toggle()
                        } label: {
                            Image(systemName: revealPassword ? "eye.slash" : "eye")
                                .foregroundStyle(Indigo21.sub)
                        }
                        .buttonStyle(.plain)
                    }
                    .padding(.horizontal, 16)
                    .frame(height: 50)
                }

                if let err = vault.lastErrorMessage {
                    Text(err)
                        .font(.system(size: 13))
                        .foregroundStyle(Indigo21.danger)
                        .multilineTextAlignment(.center)
                }

                if !vault.biometricQuickUnlockEnabled {
                    IndigoPrimaryButton(
                        kfTr("auth.unlockBtn"),
                        systemImage: "lock.open",
                        isLoading: vault.isBusy
                    ) {
                        Task { await attemptMasterPasswordUnlock() }
                    }
                } else {
                    IndigoSecondaryButton(kfTr("auth.unlockBtn"), systemImage: "lock.open") {
                        Task { await attemptMasterPasswordUnlock() }
                    }
                }
            }
            .padding(.horizontal, Indigo21.gutter)
            .padding(.bottom, 24)
        }
    }

    private var unlockedSelectionPanel: some View {
        VStack(spacing: 0) {
            // Search bar
            HStack(spacing: 8) {
                Image(systemName: "magnifyingglass")
                    .foregroundStyle(Indigo21.sub)
                TextField(kfTr("app.search"), text: $searchText)
                    .textFieldStyle(.plain)
                    .font(.system(size: 15))
                    .foregroundStyle(Indigo21.ink)
                if !searchText.isEmpty {
                    Button { searchText = "" } label: {
                        Image(systemName: "xmark.circle.fill")
                            .foregroundStyle(Indigo21.hint)
                    }
                    .buttonStyle(.plain)
                }
            }
            .padding(.horizontal, 12)
            .frame(height: 40)
            .background(Indigo21.card, in: RoundedRectangle(cornerRadius: 12, style: .continuous))
            .overlay(RoundedRectangle(cornerRadius: 12, style: .continuous).stroke(Indigo21.line, lineWidth: 0.8))
            .padding(.horizontal, 16)
            .padding(.vertical, 10)

            ScrollView {
                VStack(alignment: .leading, spacing: 14) {
                    if case .textToInsert = mode {
                        textInsertionList
                    } else {
                        credentialSelectionList
                    }
                }
                .padding(.horizontal, 16)
                .padding(.bottom, 24)
            }
        }
    }

    @ViewBuilder
    private var credentialSelectionList: some View {
        let q = searchText.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let loginItems = vault.items.filter { item in
            guard item.itemKind == .login else { return false }
            if case .provideOneTimeCode = mode {
                guard item.primaryOTPField != nil else { return false }
            } else {
                // Records saved without a password have nothing to fill into a sign-in form.
                guard !item.password.isEmpty else { return false }
            }
            guard !q.isEmpty else { return true }
            return item.title.lowercased().contains(q)
                || item.domains.contains(where: { $0.lowercased().contains(q) })
                || item.username.lowercased().contains(q)
        }
        let defaults = vault.activeProfile?.defaultAccountIDs ?? [:]
        let primaryReq = requestedDomains.first ?? ""
        let primaryReg = DomainDirectory.registrableDomain(for: primaryReq)
        let preferredID = defaults[primaryReq] ?? defaults[primaryReg]
        let matched = loginItems
            .compactMap { item -> (rank: Int, item: LoginItem)? in
                guard let best = requestedDomains.compactMap({ item.matchRank(for: $0) }).max() else { return nil }
                return (best, item)
            }
            .sorted { a, b in
                let aPref = (a.item.id == preferredID) || (preferredID == nil && defaults[a.item.groupKey] == a.item.id)
                let bPref = (b.item.id == preferredID) || (preferredID == nil && defaults[b.item.groupKey] == b.item.id)
                if aPref != bPref { return aPref }
                if a.rank != b.rank { return a.rank > b.rank }
                return a.item.lastUsedAt > b.item.lastUsedAt
            }
            .map(\.item)
        let matchedIDs = Set(matched.map(\.id))
        let others = loginItems.filter { !matchedIDs.contains($0.id) }

        if !matched.isEmpty, let firstDomain = requestedDomains.first {
            Text(kfTr("autofill.matchedSection", ["domain": firstDomain]))
                .font(.system(size: 13, weight: .semibold))
                .foregroundStyle(Indigo21.brand)
                .padding(.horizontal, 4)

            GroupedCard {
                ForEach(Array(matched.enumerated()), id: \.element.id) { idx, item in
                    if idx > 0 { InsetDivider(leading: 60) }
                    credentialRow(item)
                }
            }
        } else if !requestedDomains.isEmpty && q.isEmpty {
            Text(kfTr("autofill.noMatchingLogins"))
                .font(.system(size: 13.5))
                .foregroundStyle(Indigo21.sub)
                .padding(.horizontal, 4)
        }

        if !others.isEmpty {
            Text(kfTr("autofill.allLoginsSection"))
                .font(.system(size: 13, weight: .semibold))
                .foregroundStyle(Indigo21.sub)
                .padding(.horizontal, 4)

            GroupedCard {
                ForEach(Array(others.enumerated()), id: \.element.id) { idx, item in
                    if idx > 0 { InsetDivider(leading: 60) }
                    credentialRow(item)
                }
            }
        }
    }

    private func credentialRow(_ item: LoginItem) -> some View {
        let isOTPMode: Bool = {
            if case .provideOneTimeCode = mode { return true }
            return false
        }()
        return Button {
            deliverCredential(item, otpOnly: isOTPMode)
        } label: {
            HStack(spacing: 12) {
                PlatformLogoView(domain: item.domain, title: item.title, size: 36, itemKind: .login)
                VStack(alignment: .leading, spacing: 2) {
                    HStack(spacing: 6) {
                        Text(item.title)
                            .font(.system(size: 15.5, weight: .semibold))
                            .foregroundStyle(Indigo21.ink)
                            .lineLimit(1)
                        if vault.vaults.count > 1, let v = vault.vault(for: item.vaultID) {
                            VaultPillBadge(vault: v)
                        }
                    }
                    Text([item.username, item.domain].filter { !$0.isEmpty }.joined(separator: " · "))
                        .font(.system(size: 13))
                        .foregroundStyle(Indigo21.sub)
                        .lineLimit(1)
                }
                Spacer()
                Text(isOTPMode ? kfTr("autofill.fillOtp") : kfTr("autofill.fillPassword"))
                    .font(.system(size: 12.5, weight: .semibold))
                    .foregroundStyle(Indigo21.brand)
                    .padding(.horizontal, 10)
                    .padding(.vertical, 5)
                    .background(Indigo21.tint, in: Capsule())
            }
            .padding(.horizontal, 14)
            .padding(.vertical, 11)
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
    }

    @ViewBuilder
    private var textInsertionList: some View {
        let q = searchText.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let filtered = vault.items.filter { item in
            guard !q.isEmpty else { return true }
            return item.title.lowercased().contains(q)
                || item.domain.lowercased().contains(q)
                || item.username.lowercased().contains(q)
                || item.subtitleText.lowercased().contains(q)
        }

        Text(kfTr("autofill.pickTextSection"))
            .font(.system(size: 13, weight: .semibold))
            .foregroundStyle(Indigo21.brand)
            .padding(.horizontal, 4)

        ForEach(filtered) { item in
            GroupedCard {
                VStack(alignment: .leading, spacing: 8) {
                    HStack(spacing: 10) {
                        PlatformLogoView(domain: item.domain, title: item.title, size: 30, itemKind: item.itemKind)
                        VStack(alignment: .leading, spacing: 1) {
                            Text(item.title).font(.system(size: 15, weight: .semibold)).foregroundStyle(Indigo21.ink)
                            Text(item.subtitleText).font(.system(size: 12.5)).foregroundStyle(Indigo21.sub).lineLimit(1)
                        }
                        Spacer()
                    }
                    HStack(spacing: 8) {
                        if !item.username.isEmpty {
                            insertChip(item.itemKind.usernameLabel) {
                                completeTextInsert(item.username)
                            }
                        }
                        if !item.password.isEmpty {
                            insertChip(item.itemKind.passwordLabel) {
                                completeTextInsert(item.password)
                            }
                        }
                        if let otp = item.primaryOTPField,
                           let live = try? RustCryptoCore.computeTotp(base32Secret: otp.value) {
                            insertChip("\(kfTr("otp.labelDefault")) \(live.formatted)") {
                                completeTextInsert(live.digits)
                            }
                        }
                        if item.itemKind == .secureNote && !item.notes.isEmpty {
                            insertChip(kfTr("dev.quickCopyNote")) {
                                completeTextInsert(item.notes)
                            }
                        }
                    }
                }
                .padding(14)
            }
        }
    }

    private func insertChip(_ label: String, action: @escaping () -> Void) -> some View {
        Button(action: action) {
            Text(label)
                .font(.system(size: 12, weight: .semibold))
                .foregroundStyle(Indigo21.brand)
                .padding(.horizontal, 10)
                .padding(.vertical, 6)
                .background(Indigo21.tint, in: Capsule())
        }
        .buttonStyle(.plain)
    }

    // MARK: - Unlock & Direct Delivery

    private func attemptBiometricUnlock() async {
        let ok = await vault.unlockSelectedIdentityWithBiometry()
        if ok {
            autoDeliverIfDirectRequest()
        }
    }

    private func attemptMasterPasswordUnlock() async {
        let pwd = masterPassword
        let ok = await vault.unlockSelectedIdentity(masterPassword: pwd)
        if ok {
            masterPassword = ""
            autoDeliverIfDirectRequest()
        }
    }

    private func autoDeliverIfDirectRequest() {
        guard let ref = requestedRecordRef,
              let target = vault.items.first(where: { $0.id == ref.itemID && $0.itemKind == .login }) else {
            return
        }
        // Defense-in-depth: if OS supplied explicit domains, verify safe domain/subdomain match before auto-delivering.
        if !requestedDomains.isEmpty && !requestedDomains.contains(where: { target.matchesDomain($0) }) {
            return
        }
        switch mode {
        case .providePassword:
            deliverCredential(target, otpOnly: false)
        case .provideOneTimeCode:
            deliverCredential(target, otpOnly: true)
        case .credentialList, .textToInsert:
            break
        }
    }

    private func deliverCredential(_ item: LoginItem, otpOnly: Bool) {
        if otpOnly {
            guard let otp = item.primaryOTPField,
                  let live = try? RustCryptoCore.computeTotp(base32Secret: otp.value) else {
                return
            }
            let digits = live.digits
            vault.lockCurrentSession()
            onSelectOneTimeCode(digits)
        } else {
            let user = item.username
            let pass = item.password
            vault.lockCurrentSession()
            onSelectPassword(user, pass)
        }
    }

    private func completeTextInsert(_ text: String) {
        vault.lockCurrentSession()
        onSelectTextToInsert(text)
    }
}

/// Reusable Indigo 21 card for enabling System AutoFill (`ASSettingsHelper`) and
/// hardware-biometry Quick Unlock inside iOS & macOS Settings screens.
public struct AutoFillSettingsCard: View {
    @ObservedObject var vault: VaultController
    @State private var systemAutoFillEnabled: Bool = false
    @State private var statusBanner: String?
    @State private var isErrorBanner: Bool = false

    public init(vault: VaultController) {
        self.vault = vault
    }

    public var body: some View {
        GroupedCard {
            VStack(alignment: .leading, spacing: 0) {
                // Row 1: System AutoFill Status & One-Tap Enable (`ASSettingsHelper`)
                HStack(alignment: .top, spacing: 12) {
                    KeyfoldIconTile("key.viewfinder")
                    VStack(alignment: .leading, spacing: 3) {
                        Text(kfTr("autofill.systemStatus"))
                            .font(.system(size: 15.5, weight: .medium))
                            .foregroundStyle(Indigo21.ink)
                        HStack(spacing: 6) {
                            Circle()
                                .fill(systemAutoFillEnabled ? Indigo21.ok : Indigo21.hint)
                                .frame(width: 7, height: 7)
                            Text(systemAutoFillEnabled ? kfTr("autofill.enabled") : kfTr("autofill.disabled"))
                                .font(.system(size: 13))
                                .foregroundStyle(systemAutoFillEnabled ? Indigo21.ok : Indigo21.sub)
                        }
                        // Button sits under the status so long localized labels never squeeze the title.
                        Button {
                            Task {
                                let enabled = await AutoFillIdentitySync.requestEnableAutoFill()
                                systemAutoFillEnabled = enabled
                                if enabled {
                                    vault.scheduleAutoFillIndexSync()
                                }
                            }
                        } label: {
                            Text(systemAutoFillEnabled ? kfTr("autofill.openSettings") : kfTr("autofill.enableOneTap"))
                                .font(.system(size: 14, weight: .semibold))
                                .foregroundStyle(systemAutoFillEnabled ? Indigo21.brand : .white)
                                .padding(.horizontal, 14)
                                .frame(minHeight: 34)
                                .background(systemAutoFillEnabled ? Indigo21.tint : Indigo21.action, in: Capsule())
                        }
                        .buttonStyle(.plain)
                        .padding(.top, 8)
                    }
                    Spacer(minLength: 0)
                }
                .padding(.horizontal, 16)
                .padding(.vertical, 13)

                InsetDivider(leading: 62)

                // Row 2: Face ID / Touch ID Quick Unlock (zero KDF RAM inside AutoFill Extension)
                HStack(spacing: 12) {
                    KeyfoldIconTile("faceid")
                    VStack(alignment: .leading, spacing: 3) {
                        Text(kfTr("autofill.biometryTitle"))
                            .font(.system(size: 15.5, weight: .medium))
                            .foregroundStyle(Indigo21.ink)
                        Text(kfTr("autofill.biometrySub"))
                            .font(.system(size: 12.5))
                            .foregroundStyle(Indigo21.sub)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                    Spacer(minLength: 8)
                    Toggle(
                        "",
                        isOn: Binding(
                            get: { vault.biometricQuickUnlockEnabled },
                            set: { newValue in
                                do {
                                    try vault.setBiometricQuickUnlockEnabled(newValue)
                                    isErrorBanner = false
                                    statusBanner = nil
                                } catch {
                                    isErrorBanner = true
                                    statusBanner = error.localizedDescription
                                }
                            }
                        )
                    )
                    .labelsHidden()
                    .tint(Indigo21.brand)
                }
                .padding(.horizontal, 16)
                .padding(.vertical, 13)

                if systemAutoFillEnabled {
                    InsetDivider(leading: 62)
                    Button {
                        vault.scheduleAutoFillIndexSync()
                        isErrorBanner = false
                        statusBanner = "✓ \(kfTr("autofill.syncIndexNow"))"
                    } label: {
                        HStack(spacing: 12) {
                            KeyfoldIconTile("arrow.clockwise")
                            Text(kfTr("autofill.syncIndexNow"))
                                .font(.system(size: 15, weight: .medium))
                                .foregroundStyle(Indigo21.ink)
                            Spacer()
                        }
                        .padding(.horizontal, 16)
                        .padding(.vertical, 11)
                        .contentShape(Rectangle())
                    }
                    .buttonStyle(.plain)
                }

                if let statusBanner {
                    InsetDivider(leading: 16)
                    Text(statusBanner)
                        .font(.system(size: 12.5, weight: .medium))
                        .foregroundStyle(isErrorBanner ? Indigo21.danger : Indigo21.ok)
                        .padding(.horizontal, 16)
                        .padding(.vertical, 10)
                }
            }
        }
        .task {
            vault.refreshBiometricQuickUnlockFlag()
            systemAutoFillEnabled = await AutoFillIdentitySync.isSystemAutoFillEnabled()
        }
    }
}
