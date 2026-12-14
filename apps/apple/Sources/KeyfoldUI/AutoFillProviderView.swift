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
                Rectangle()
                    .fill(Indigo21.line)
                    .frame(height: KFSize.hairline)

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
        HStack(spacing: KFSpace.s12) {
            KFTextButton(kfTr("app.cancel"), tone: .neutral, style: .body) {
                vault.lockCurrentSession()
                onCancel()
            }

            Spacer()

            HStack(spacing: KFSpace.s6) {
                Image(systemName: "lock.shield.fill")
                    .font(.kf(.headline))
                    .foregroundStyle(Indigo21.brand)
                Text(kfTr("autofill.extTitle"))
                    .font(.kf(.headline))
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
                    HStack(spacing: KFSpace.s4) {
                        IdentityAvatarView(glyph: active.glyph, size: KFSize.avatarSm)
                        Image(systemName: "chevron.down")
                            .font(.kf(.micro))
                            .foregroundStyle(Indigo21.sub)
                    }
                }
            } else {
                Color.clear.frame(width: KFSize.iconButton, height: KFSize.avatarSm)
            }
        }
        .padding(.horizontal, KFLayout.rowPaddingH)
        .frame(minHeight: KFLayout.toolbarHeight)
    }

    private var emptyProfilesState: some View {
        VStack(spacing: 0) {
            Spacer()
            KFEmptyState(systemImage: "key.slash", title: kfTr("autofill.noProfiles"))
                .padding(.horizontal, KFLayout.gutter)
            Spacer()
        }
    }

    private var unlockPanel: some View {
        ScrollView {
            VStack(spacing: KFLayout.formGap) {
                if let active = vault.activeProfile {
                    VStack(spacing: KFSpace.s8) {
                        IdentityAvatarView(glyph: active.glyph, size: KFSize.logoLg)
                        Text(active.displayName)
                            .kfText(.section)
                            .foregroundStyle(Indigo21.ink)
                        if let firstDomain = requestedDomains.first {
                            Text(firstDomain)
                                .font(.kf(.footnote, weight: .medium).monospaced())
                                .foregroundStyle(Indigo21.brand)
                                .padding(.horizontal, KFSpace.s12)
                                .padding(.vertical, KFSpace.s4)
                                .background(Indigo21.tint, in: Capsule())
                        }
                    }
                    .padding(.top, KFSpace.s24)
                    .padding(.bottom, KFSpace.s8)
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
                    HStack(spacing: KFSpace.s12) {
                        Image(systemName: "key")
                            .font(.system(size: KFSize.iconMd, weight: .medium))
                            .foregroundStyle(Indigo21.sub)
                        Group {
                            if revealPassword {
                                TextField(kfTr("auth.masterPasswordPlaceholder"), text: $masterPassword)
                            } else {
                                SecureField(kfTr("auth.masterPasswordPlaceholder"), text: $masterPassword)
                            }
                        }
                        .textFieldStyle(.plain)
                        .font(.kf(.body))
                        .foregroundStyle(Indigo21.ink)
                        .onSubmit { Task { await attemptMasterPasswordUnlock() } }

                        Button {
                            revealPassword.toggle()
                        } label: {
                            Image(systemName: revealPassword ? "eye.slash" : "eye")
                                .font(.system(size: KFSize.iconMd))
                                .foregroundStyle(Indigo21.sub)
                                .frame(width: KFSize.controlMd, height: KFSize.controlMd)
                                .contentShape(Rectangle())
                        }
                        .buttonStyle(.plain)
                    }
                    .padding(.leading, KFLayout.rowPaddingH)
                    .padding(.trailing, KFSpace.s4)
                    .frame(height: KFSize.controlLg)
                }

                if let err = vault.lastErrorMessage {
                    Text(err)
                        .kfText(.footnote)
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
            .padding(.horizontal, KFLayout.gutter)
            .padding(.bottom, KFSpace.s24)
            .frame(maxWidth: KFLayout.authMaxWidth + KFSpace.s48)
            .frame(maxWidth: .infinity)
        }
    }

    private var unlockedSelectionPanel: some View {
        VStack(spacing: 0) {
            // Search bar
            KFSearchField(kfTr("app.search"), text: $searchText)
                .padding(.horizontal, KFLayout.rowPaddingH)
                .padding(.vertical, KFSpace.s12)

            ScrollView {
                VStack(alignment: .leading, spacing: KFLayout.sectionHeaderGap) {
                    if case .textToInsert = mode {
                        textInsertionList
                    } else {
                        credentialSelectionList
                    }
                }
                .padding(.horizontal, KFLayout.rowPaddingH)
                .padding(.bottom, KFSpace.s24)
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
            }
            guard !q.isEmpty else { return true }
            return item.title.lowercased().contains(q)
                || item.domain.lowercased().contains(q)
                || item.username.lowercased().contains(q)
        }
        let domainSet = Set(requestedDomains)
        let matched = loginItems.filter { domainSet.contains($0.domain.lowercased()) }
        let others = loginItems.filter { !domainSet.contains($0.domain.lowercased()) }

        if !matched.isEmpty, let firstDomain = requestedDomains.first {
            Text(kfTr("autofill.matchedSection", ["domain": firstDomain]))
                .font(.kf(.footnote, weight: .semibold))
                .foregroundStyle(Indigo21.brand)
                .padding(.horizontal, KFSpace.s4)
                .padding(.top, KFSpace.s8)

            GroupedCard {
                ForEach(Array(matched.enumerated()), id: \.element.id) { idx, item in
                    if idx > 0 { InsetDivider(leadingIcon: KFSize.logoSm) }
                    credentialRow(item)
                }
            }
        } else if !requestedDomains.isEmpty && q.isEmpty {
            Text(kfTr("autofill.noMatchingLogins"))
                .kfText(.footnote)
                .foregroundStyle(Indigo21.sub)
                .padding(.horizontal, KFSpace.s4)
        }

        if !others.isEmpty {
            Text(kfTr("autofill.allLoginsSection"))
                .font(.kf(.footnote, weight: .semibold))
                .foregroundStyle(Indigo21.sub)
                .padding(.horizontal, KFSpace.s4)
                .padding(.top, KFSpace.s8)

            GroupedCard {
                ForEach(Array(others.enumerated()), id: \.element.id) { idx, item in
                    if idx > 0 { InsetDivider(leadingIcon: KFSize.logoSm) }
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
            KFRow(item.title, subtitle: "\(item.username) · \(item.domain)") {
                PlatformLogoView(domain: item.domain, title: item.title, size: KFSize.logoSm, itemKind: .login)
            } trailing: {
                KFPill(isOTPMode ? kfTr("autofill.fillOtp") : kfTr("autofill.fillPassword"))
            }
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
            .font(.kf(.footnote, weight: .semibold))
            .foregroundStyle(Indigo21.brand)
            .padding(.horizontal, KFSpace.s4)
            .padding(.top, KFSpace.s8)

        ForEach(filtered) { item in
            GroupedCard {
                VStack(alignment: .leading, spacing: KFSpace.s12) {
                    HStack(spacing: KFSpace.s12) {
                        PlatformLogoView(domain: item.domain, title: item.title, size: KFSize.logoSm, itemKind: item.itemKind)
                        VStack(alignment: .leading, spacing: KFSpace.s2) {
                            Text(item.title).font(.kf(.headline)).foregroundStyle(Indigo21.ink)
                            Text(item.subtitleText).font(.kf(.footnote)).foregroundStyle(Indigo21.sub).lineLimit(1)
                        }
                        Spacer()
                    }
                    HStack(spacing: KFSpace.s8) {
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
                            insertChip("TOTP \(live.formatted)") {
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
                .padding(KFLayout.cardPadding)
            }
        }
    }

    private func insertChip(_ label: String, action: @escaping () -> Void) -> some View {
        Button(action: action) {
            Text(label)
                .font(.kf(.caption, weight: .semibold))
                .foregroundStyle(Indigo21.brand)
                .padding(.horizontal, KFSpace.s12)
                .frame(minHeight: KFSize.controlSm)
                .background(Indigo21.tint, in: Capsule())
        }
        .buttonStyle(KFPressStyle())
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
        // Defense-in-depth: if OS supplied explicit domains, verify exact domain match before auto-delivering.
        if !requestedDomains.isEmpty && !requestedDomains.contains(target.domain.lowercased()) {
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
                HStack(spacing: KFSpace.s12) {
                    KFSymbolTile(systemImage: "key.viewfinder")
                    VStack(alignment: .leading, spacing: KFSpace.s2) {
                        Text(kfTr("autofill.systemStatus"))
                            .font(.kf(.body, weight: .medium))
                            .foregroundStyle(Indigo21.ink)
                        Text(systemAutoFillEnabled ? kfTr("autofill.enabled") : kfTr("autofill.disabled"))
                            .font(.kf(.footnote))
                            .foregroundStyle(systemAutoFillEnabled ? Indigo21.ok : Indigo21.sub)
                    }
                    Spacer()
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
                            .font(.kf(.footnote, weight: .semibold))
                            .foregroundStyle(Indigo21.onAction)
                            .padding(.horizontal, KFSpace.s12)
                            .frame(height: KFSize.controlSm)
                            .background(Indigo21.action, in: RoundedRectangle(cornerRadius: KFRadius.sm, style: .continuous))
                    }
                    .buttonStyle(KFPressStyle())
                }
                .padding(.horizontal, KFLayout.rowPaddingH)
                .padding(.vertical, KFLayout.rowPaddingV)
                .frame(minHeight: KFSize.listRowMin)

                InsetDivider(leadingIcon: KFSize.logoSm)

                // Row 2: Face ID / Touch ID Quick Unlock (zero KDF RAM inside AutoFill Extension)
                HStack(spacing: KFSpace.s12) {
                    KFSymbolTile(systemImage: "faceid")
                    VStack(alignment: .leading, spacing: KFSpace.s2) {
                        Text(kfTr("autofill.biometryTitle"))
                            .font(.kf(.body, weight: .medium))
                            .foregroundStyle(Indigo21.ink)
                        Text(kfTr("autofill.biometrySub"))
                            .font(.kf(.footnote))
                            .foregroundStyle(Indigo21.sub)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                    Spacer(minLength: KFSpace.s8)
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
                    .tint(Indigo21.action)
                }
                .padding(.horizontal, KFLayout.rowPaddingH)
                .padding(.vertical, KFLayout.rowPaddingV)
                .frame(minHeight: KFSize.listRowMin)

                if systemAutoFillEnabled {
                    InsetDivider(leadingIcon: KFSize.logoSm)
                    Button {
                        vault.scheduleAutoFillIndexSync()
                        isErrorBanner = false
                        statusBanner = "✓ \(kfTr("autofill.syncIndexNow"))"
                    } label: {
                        HStack(spacing: KFSpace.s12) {
                            KFSymbolTile(systemImage: "arrow.clockwise")
                            Text(kfTr("autofill.syncIndexNow"))
                                .font(.kf(.body, weight: .medium))
                                .foregroundStyle(Indigo21.ink)
                            Spacer()
                        }
                        .padding(.horizontal, KFLayout.rowPaddingH)
                        .padding(.vertical, KFLayout.rowPaddingV)
                        .frame(minHeight: KFSize.listRowMin)
                        .contentShape(Rectangle())
                    }
                    .buttonStyle(.plain)
                }

                if let statusBanner {
                    InsetDivider()
                    Text(statusBanner)
                        .font(.kf(.footnote, weight: .medium))
                        .foregroundStyle(isErrorBanner ? Indigo21.danger : Indigo21.ok)
                        .padding(.horizontal, KFLayout.rowPaddingH)
                        .padding(.vertical, KFLayout.rowPaddingV)
                }
            }
        }
        .task {
            vault.refreshBiometricQuickUnlockFlag()
            systemAutoFillEnabled = await AutoFillIdentitySync.isSystemAutoFillEnabled()
        }
    }
}
