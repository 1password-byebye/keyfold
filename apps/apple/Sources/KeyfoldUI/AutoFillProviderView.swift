import KeyfoldCore
import SwiftUI

/// Result returned by `AutoFillProviderView` when completing a Passkey assertion.
public struct AutoFillPasskeyAssertionPayload: Sendable, Equatable {
    public let userHandle: Data
    public let relyingParty: String
    public let signature: Data
    public let clientDataHash: Data
    public let authenticatorData: Data
    public let credentialID: Data

    public init(
        userHandle: Data,
        relyingParty: String,
        signature: Data,
        clientDataHash: Data,
        authenticatorData: Data,
        credentialID: Data
    ) {
        self.userHandle = userHandle
        self.relyingParty = relyingParty
        self.signature = signature
        self.clientDataHash = clientDataHash
        self.authenticatorData = authenticatorData
        self.credentialID = credentialID
    }
}

/// Result returned by `AutoFillProviderView` when completing a Passkey registration.
public struct AutoFillPasskeyRegistrationPayload: Sendable, Equatable {
    public let relyingParty: String
    public let clientDataHash: Data
    public let credentialID: Data
    public let attestationObject: Data

    public init(
        relyingParty: String,
        clientDataHash: Data,
        credentialID: Data,
        attestationObject: Data
    ) {
        self.relyingParty = relyingParty
        self.clientDataHash = clientDataHash
        self.credentialID = credentialID
        self.attestationObject = attestationObject
    }
}

/// Describes why the OS woke Keyfold's AutoFill Credential Provider Extension.
public enum AutoFillRequestMode: Sendable, Equatable {
    case credentialList(domains: [String])
    case providePassword(recordRef: AutoFillRecordRef?, domains: [String])
    case provideOneTimeCode(recordRef: AutoFillRecordRef?, domains: [String])
    case providePasskeyAssertion(
        recordRef: AutoFillRecordRef?,
        rpID: String,
        credentialID: Data,
        clientDataHash: Data
    )
    case passkeyCredentialList(
        domains: [String],
        rpID: String,
        clientDataHash: Data,
        allowedCredentials: [Data]
    )
    case registerPasskey(
        rpID: String,
        userName: String,
        userHandle: Data,
        clientDataHash: Data,
        excludedCredentialIDs: [Data] = []
    )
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
    public let onCompletePasskeyAssertion: (AutoFillPasskeyAssertionPayload) -> Void
    public let onCompletePasskeyRegistration: (AutoFillPasskeyRegistrationPayload) -> Void
    public let onMatchedExcludedCredential: () -> Void

    @State private var masterPassword: String = ""
    @State private var revealPassword: Bool = false
    @State private var searchText: String = ""
    @State private var didAttemptAutoBiometry: Bool = false
    @State private var passkeyError: String?
    @State private var selectedSaveTarget: PasskeySaveTarget = .createNew
    @State private var hasUserPickedSaveTarget: Bool = false

    public init(
        vault: VaultController,
        mode: AutoFillRequestMode,
        onCancel: @escaping () -> Void,
        onSelectPassword: @escaping (String, String) -> Void,
        onSelectOneTimeCode: @escaping (String) -> Void,
        onSelectTextToInsert: @escaping (String) -> Void,
        onCompletePasskeyAssertion: @escaping (AutoFillPasskeyAssertionPayload) -> Void = { _ in },
        onCompletePasskeyRegistration: @escaping (AutoFillPasskeyRegistrationPayload) -> Void = { _ in },
        onMatchedExcludedCredential: @escaping () -> Void = {}
    ) {
        self.vault = vault
        self.mode = mode
        self.onCancel = onCancel
        self.onSelectPassword = onSelectPassword
        self.onSelectOneTimeCode = onSelectOneTimeCode
        self.onSelectTextToInsert = onSelectTextToInsert
        self.onCompletePasskeyAssertion = onCompletePasskeyAssertion
        self.onCompletePasskeyRegistration = onCompletePasskeyRegistration
        self.onMatchedExcludedCredential = onMatchedExcludedCredential
    }

    private var requestedDomains: [String] {
        switch mode {
        case let .credentialList(domains),
             let .providePassword(_, domains),
             let .provideOneTimeCode(_, domains):
            return domains
        case let .providePasskeyAssertion(_, rpID, _, _),
             let .registerPasskey(rpID, _, _, _, _):
            return rpID.isEmpty ? [] : [rpID]
        case let .passkeyCredentialList(domains, rpID, _, _):
            return domains.isEmpty ? (rpID.isEmpty ? [] : [rpID]) : domains
        case .textToInsert:
            return []
        }
    }

    private var requestedRecordRef: AutoFillRecordRef? {
        switch mode {
        case let .providePassword(ref, _),
             let .provideOneTimeCode(ref, _),
             let .providePasskeyAssertion(ref, _, _, _):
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
        .onChange(of: vault.activeProfile?.id) { _, _ in
            hasUserPickedSaveTarget = false
            selectedSaveTarget = .createNew
            passkeyError = nil
        }
        .onChange(of: vault.unlockSessionID) { _, _ in
            hasUserPickedSaveTarget = false
            selectedSaveTarget = .createNew
            passkeyError = nil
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
                            hasUserPickedSaveTarget = false
                            selectedSaveTarget = .createNew
                            passkeyError = nil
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
                    if let passkeyError {
                        Text(passkeyError)
                            .font(.system(size: 13))
                            .foregroundStyle(Indigo21.danger)
                            .padding(.horizontal, 4)
                    }
                    switch mode {
                    case .textToInsert:
                        textInsertionList
                    case let .registerPasskey(rpID, userName, userHandle, clientDataHash, excludedCredentialIDs):
                        passkeyRegistrationPanel(
                            rpID: rpID,
                            userName: userName,
                            userHandle: userHandle,
                            clientDataHash: clientDataHash,
                            excludedCredentialIDs: excludedCredentialIDs
                        )
                    case let .providePasskeyAssertion(_, rpID, credID, clientDataHash):
                        passkeySelectionList(
                            rpID: rpID,
                            clientDataHash: clientDataHash,
                            allowedCredentials: credID.isEmpty ? [] : [credID]
                        )
                    case let .passkeyCredentialList(_, rpID, clientDataHash, allowed):
                        let pkMatches = vault.matchingPasskeys(forRpID: rpID, allowedCredentialIDs: allowed)
                        if !pkMatches.isEmpty {
                            passkeySelectionList(
                                rpID: rpID,
                                clientDataHash: clientDataHash,
                                allowedCredentials: allowed
                            )
                        }
                        // Hybrid request contract: always retain password choices alongside passkeys.
                        credentialSelectionList
                    default:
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

    @ViewBuilder
    private func passkeySelectionList(
        rpID: String,
        clientDataHash: Data,
        allowedCredentials: [Data]
    ) -> some View {
        let q = searchText.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let matches: [(rowKey: String, item: LoginItem, passkey: PasskeyRecord)] = vault
            .matchingPasskeys(forRpID: rpID, allowedCredentialIDs: allowedCredentials)
            .filter { pair in
                guard !q.isEmpty else { return true }
                return pair.item.title.lowercased().contains(q)
                    || pair.passkey.userName.lowercased().contains(q)
                    || pair.passkey.rpId.lowercased().contains(q)
            }
            .map { pair in
                // Composite identity (`item.id + rpId + credentialId`) so duplicate credentials across
                // multiple vaults or `keepBoth` imports keep distinct SwiftUI row identities (`F374`).
                (
                    rowKey: "\(pair.item.id.uuidString)|\(pair.passkey.rpId.lowercased())|\(pair.passkey.credentialId)",
                    item: pair.item,
                    passkey: pair.passkey
                )
            }

        Text(kfTr("passkey.signInTitle"))
            .font(.system(size: 13, weight: .semibold))
            .foregroundStyle(Indigo21.brand)
            .padding(.horizontal, 4)

        if matches.isEmpty {
            GroupedCard {
                VStack(spacing: 8) {
                    Image(systemName: "person.badge.key")
                        .font(.system(size: 28))
                        .foregroundStyle(Indigo21.sub)
                    Text(kfTr("passkey.noMatching", ["rpId": rpID]))
                        .font(.system(size: 14))
                        .foregroundStyle(Indigo21.sub)
                        .multilineTextAlignment(.center)
                }
                .frame(maxWidth: .infinity)
                .padding(20)
            }
        } else {
            GroupedCard {
                ForEach(
                    Array(matches.enumerated()),
                    id: \.element.rowKey
                ) { idx, pair in
                    if idx > 0 { InsetDivider(leading: 60) }
                    Button {
                        deliverPasskeyAssertion(
                            item: pair.item,
                            passkey: pair.passkey,
                            rpID: rpID,
                            clientDataHash: clientDataHash
                        )
                    } label: {
                        HStack(spacing: 12) {
                            PlatformLogoView(domain: pair.passkey.rpId, title: pair.item.title, size: 36, itemKind: .login)
                            VStack(alignment: .leading, spacing: 2) {
                                Text(pair.item.title)
                                    .font(.system(size: 15.5, weight: .semibold))
                                    .foregroundStyle(Indigo21.ink)
                                    .lineLimit(1)
                                Text("\(pair.passkey.displayAccountLabel) · \(pair.passkey.rpId)")
                                    .font(.system(size: 13))
                                    .foregroundStyle(Indigo21.sub)
                                    .lineLimit(1)
                            }
                            Spacer()
                            Label(kfTr("passkey.badge"), systemImage: "person.badge.key.fill")
                                .font(.system(size: 12, weight: .semibold))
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
            }
        }
    }

    @ViewBuilder
    private func passkeyRegistrationPanel(
        rpID: String,
        userName: String,
        userHandle: Data,
        clientDataHash: Data,
        excludedCredentialIDs: [Data]
    ) -> some View {
        let candidates = vault.items.filter { VaultController.loginMatchesRegistrationRP($0, rpID: rpID) }
        let vaultNameByID = Dictionary(uniqueKeysWithValues: vault.vaults.map { ($0.id, $0.name) })
        let createDestinationVaultID = vault.defaultVault?.id
        let cleanUser = userName.trimmingCharacters(in: .whitespacesAndNewlines)
        // Scope duplicate-creation blocking strictly to items that actually collide with
        // `.createNew`'s destination vault (`vault.defaultVault`, `F471`), exact-case username
        // (`F301`), AND overlapping `item.domains` (`F491`), so attachable passkey-only candidates
        // or cross-vault Logins NEVER hide `.createNew`.
        let exactUserCandidate = candidates.first(where: {
            VaultController.loginBlocksNewPasskeyCreation(
                $0,
                rpID: rpID,
                username: cleanUser,
                destinationVaultID: createDestinationVaultID
            )
        })
        let effectiveSaveTarget = VaultController.resolvedPasskeySaveTarget(
            hasUserPicked: hasUserPickedSaveTarget,
            selected: selectedSaveTarget,
            candidates: candidates,
            exactUserCandidate: exactUserCandidate
        )
        let excludedMatches = excludedCredentialIDs.isEmpty
            ? []
            : vault.matchingPasskeys(forRpID: rpID, allowedCredentialIDs: excludedCredentialIDs)

        GroupedCard {
            VStack(alignment: .leading, spacing: 12) {
                HStack(spacing: 12) {
                    PlatformLogoView(domain: rpID, title: rpID, size: 42, itemKind: .login)
                    VStack(alignment: .leading, spacing: 3) {
                        Text(kfTr("passkey.registerTitle"))
                            .font(.system(size: 16, weight: .semibold))
                            .foregroundStyle(Indigo21.ink)
                        Text(rpID)
                            .font(.system(size: 13, design: .monospaced))
                            .foregroundStyle(Indigo21.brand)
                        if !userName.isEmpty {
                            Text(userName)
                                .font(.system(size: 13.5))
                                .foregroundStyle(Indigo21.sub)
                        }
                    }
                    Spacer()
                }
                Text(kfTr("passkey.registerSub"))
                    .font(.system(size: 13))
                    .foregroundStyle(Indigo21.sub)
                    .fixedSize(horizontal: false, vertical: true)
            }
            .padding(16)
        }

        if !excludedMatches.isEmpty {
            DesignCallout(
                icon: "exclamationmark.triangle.fill",
                title: rpID,
                message: kfTr("passkey.excludedAutoFillSub"),
                tone: .danger
            )
            IndigoSecondaryButton(kfTr("app.close"), systemImage: "xmark") {
                vault.lockCurrentSession()
                onMatchedExcludedCredential()
            }
        } else {
            if !candidates.isEmpty {
                GroupedCard {
                    VStack(spacing: 0) {
                        if exactUserCandidate == nil {
                            Button {
                                hasUserPickedSaveTarget = true
                                selectedSaveTarget = .createNew
                            } label: {
                                HStack(spacing: 10) {
                                    Image(systemName: effectiveSaveTarget == .createNew ? "checkmark.circle.fill" : "circle")
                                        .foregroundStyle(effectiveSaveTarget == .createNew ? Indigo21.brand : Indigo21.hint)
                                    Text(kfTr("passkey.saveTargetNew"))
                                        .font(.system(size: 14, weight: .medium))
                                        .foregroundStyle(Indigo21.ink)
                                    Spacer()
                                }
                                .padding(.horizontal, 14)
                                .padding(.vertical, 11)
                                .contentShape(Rectangle())
                            }
                            .buttonStyle(.plain)
                        }

                        ForEach(Array(candidates.enumerated()), id: \.element.id) { idx, existing in
                            if exactUserCandidate == nil || idx > 0 {
                                InsetDivider(leading: 40)
                            }
                            Button {
                                hasUserPickedSaveTarget = true
                                selectedSaveTarget = .attachTo(existing.id)
                            } label: {
                                HStack(spacing: 10) {
                                    Image(systemName: effectiveSaveTarget == .attachTo(existing.id) ? "checkmark.circle.fill" : "circle")
                                        .foregroundStyle(effectiveSaveTarget == .attachTo(existing.id) ? Indigo21.brand : Indigo21.hint)
                                    VStack(alignment: .leading, spacing: 1) {
                                        Text(kfTr("passkey.saveTargetAttach", ["title": existing.title]))
                                            .font(.system(size: 14, weight: .medium))
                                            .foregroundStyle(Indigo21.ink)
                                        let candidateVaultName = vault.vaults.count > 1 ? (vaultNameByID[existing.vaultID] ?? "") : ""
                                        let subLabel: String = {
                                            if !existing.username.isEmpty && !candidateVaultName.isEmpty {
                                                return "\(existing.username) · \(candidateVaultName)"
                                            }
                                            return existing.username.isEmpty ? candidateVaultName : existing.username
                                        }()
                                        if !subLabel.isEmpty {
                                            Text(subLabel)
                                                .font(.system(size: 12.5))
                                                .foregroundStyle(Indigo21.sub)
                                        }
                                    }
                                    Spacer()
                                }
                                .padding(.horizontal, 14)
                                .padding(.vertical, 11)
                                .contentShape(Rectangle())
                            }
                            .buttonStyle(.plain)
                        }
                    }
                }
            }

            IndigoPrimaryButton(kfTr("passkey.registerConfirm"), systemImage: "person.badge.key.fill") {
                // Re-check excluded credentials right before key generation.
                if !excludedCredentialIDs.isEmpty,
                   !vault.matchingPasskeys(forRpID: rpID, allowedCredentialIDs: excludedCredentialIDs).isEmpty {
                    vault.lockCurrentSession()
                    onMatchedExcludedCredential()
                    return
                }
                do {
                    let result = try vault.registerPasskey(
                        rpID: rpID,
                        originHost: rpID,
                        rpName: "",
                        userName: userName,
                        userDisplayName: userName,
                        userHandle: userHandle,
                        saveTarget: effectiveSaveTarget,
                        excludedCredentialIDs: excludedCredentialIDs
                    )
                    let payload = AutoFillPasskeyRegistrationPayload(
                        relyingParty: result.passkey.rpId,
                        clientDataHash: clientDataHash,
                        credentialID: result.created.credentialID,
                        attestationObject: result.created.attestationObject
                    )
                    vault.lockCurrentSession()
                    onCompletePasskeyRegistration(payload)
                } catch PasskeyVaultError.excludedCredentialExists {
                    vault.lockCurrentSession()
                    onMatchedExcludedCredential()
                } catch {
                    passkeyError = error.localizedDescription
                }
            }
        }
    }

    private func deliverPasskeyAssertion(
        item: LoginItem,
        passkey: PasskeyRecord,
        rpID: String,
        clientDataHash: Data
    ) {
        do {
            let signed = try vault.signPasskeyAssertion(
                itemID: item.id,
                credentialID: passkey.credentialId,
                rpID: rpID,
                originHost: rpID,
                clientDataHash: clientDataHash
            )
            guard let credIDData = signed.passkey.credentialIDData else {
                passkeyError = PasskeyVaultError.passkeyNotFound.localizedDescription
                return
            }
            let payload = AutoFillPasskeyAssertionPayload(
                userHandle: signed.passkey.userHandleData,
                relyingParty: signed.passkey.rpId,
                signature: signed.assertion.signatureDer,
                clientDataHash: clientDataHash,
                authenticatorData: signed.assertion.authenticatorData,
                credentialID: credIDData
            )
            vault.lockCurrentSession()
            onCompletePasskeyAssertion(payload)
        } catch {
            passkeyError = error.localizedDescription
        }
    }

    private func autoDeliverIfDirectRequest() {
        switch mode {
        case let .providePasskeyAssertion(ref, rpID, credID, clientDataHash):
            let credB64 = credID.base64URLEncodedString()
            if let ref,
               let target = vault.items.first(where: { $0.id == ref.itemID && $0.itemKind == .login }),
               let pk = target.passkeys.first(where: { $0.credentialId == credB64 && $0.rpId == rpID.lowercased() }) {
                deliverPasskeyAssertion(item: target, passkey: pk, rpID: rpID, clientDataHash: clientDataHash)
                return
            }
            let matches = vault.matchingPasskeys(forRpID: rpID, allowedCredentialIDs: credID.isEmpty ? [] : [credID])
            if matches.count == 1, let only = matches.first {
                deliverPasskeyAssertion(item: only.item, passkey: only.passkey, rpID: rpID, clientDataHash: clientDataHash)
            }
            return
        case .providePassword, .provideOneTimeCode:
            break
        case .credentialList, .passkeyCredentialList, .registerPasskey, .textToInsert:
            return
        }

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
        default:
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
