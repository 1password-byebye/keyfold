import AuthenticationServices
import Foundation

/// Parsed logical reference stored in `ASCredentialIdentity.recordIdentifier`.
/// Contains ONLY opaque space ID + item UUID — zero plaintext secrets or titles.
public struct AutoFillRecordRef: Sendable, Equatable {
    public let spaceID: String
    public let itemID: UUID

    public init(spaceID: String, itemID: UUID) {
        self.spaceID = spaceID
        self.itemID = itemID
    }

    public var encoded: String {
        "\(spaceID)|\(itemID.uuidString)"
    }

    public static func parse(_ raw: String?) -> AutoFillRecordRef? {
        guard let raw else { return nil }
        let parts = raw.split(separator: "|", maxSplits: 1)
        guard parts.count == 2,
              !parts[0].isEmpty,
              let uuid = UUID(uuidString: String(parts[1])) else {
            return nil
        }
        return AutoFillRecordRef(spaceID: String(parts[0]), itemID: uuid)
    }
}

/// Non-sensitive metadata entry indexed into `ASCredentialIdentityStore` so iOS/macOS
/// can surface Keyfold login suggestions in the keyboard bar without exposing secrets.
public struct AutoFillIndexEntry: Sendable, Equatable {
    public let domain: String
    public let username: String
    public let recordRef: AutoFillRecordRef
    /// `false` for records saved without a username or password: they are never offered as a
    /// password suggestion, but can still supply a one-time code.
    public let hasPassword: Bool
    public let hasOTP: Bool
    public let rank: Int

    public init(
        domain: String,
        username: String,
        recordRef: AutoFillRecordRef,
        hasPassword: Bool = true,
        hasOTP: Bool,
        rank: Int
    ) {
        self.domain = domain
        self.username = username
        self.recordRef = recordRef
        self.hasPassword = hasPassword
        self.hasOTP = hasOTP
        self.rank = rank
    }
}

/// Bridges Keyfold's strict-domain `.login` items to Apple's `ASCredentialIdentityStore`
/// and `ASSettingsHelper` (iOS 18+ / macOS 15+).
///
/// Security invariants:
/// - ONLY `.login` items are ever indexed; API keys, servers, databases, and secure notes
///   are strictly excluded.
/// - ZERO passwords, TOTP secrets, or notes ever leave Keyfold's encrypted vault into the OS store.
/// - Punycode (`xn--`) homograph domains are rejected fail-closed.
public enum AutoFillIdentitySync {
    /// Extracts an exact lowercase ASCII hostname from an `ASCredentialServiceIdentifier`,
    /// rejecting Punycode homograph labels (`xn--`) and malformed hosts.
    public static func normalizeDomain(from rawIdentifier: String, isURL: Bool) -> String? {
        let trimmed = rawIdentifier.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return nil }

        let host: String
        if isURL || trimmed.contains("://") {
            guard let url = URL(string: trimmed), let h = url.host else { return nil }
            host = h.lowercased()
        } else {
            host = trimmed.lowercased()
        }

        return DomainDirectory.isValidNormalizedHost(host) ? host : nil
    }

    public static func normalizeDomains(from serviceIdentifiers: [ASCredentialServiceIdentifier]) -> [String] {
        var seen = Set<String>()
        var result: [String] = []
        for sid in serviceIdentifiers {
            if let dom = normalizeDomain(from: sid.identifier, isURL: sid.type == .URL), seen.insert(dom).inserted {
                result.append(dom)
            }
        }
        return result
    }

    /// Builds deterministic, non-sensitive AutoFill index entries strictly from `.login` items.
    /// Emits entries for every saved domain and its registrable site domain so iOS/macOS QuickType
    /// surfaces logins across subdomains and secondary domains (e.g. `apple.com` + `icloud.com`).
    public static func buildIndexEntries(
        items: [LoginItem],
        spaceID: String,
        defaultAccountIDs: [String: UUID] = [:]
    ) -> [AutoFillIndexEntry] {
        var entries: [AutoFillIndexEntry] = []
        for item in items {
            guard item.itemKind == .login else { continue }
            let cleanUser = item.username.trimmingCharacters(in: .whitespacesAndNewlines)
            let hasPassword = !cleanUser.isEmpty && !item.password.isEmpty
            let hasOTP = item.primaryOTPField != nil
            // Nothing the system could fill in: skip. Code-only records are labelled by title.
            guard hasPassword || hasOTP else { continue }
            let label = cleanUser.isEmpty ? item.title : cleanUser

            var indexedDomains: [String] = []
            var seen: Set<String> = []
            for rawDom in item.domains {
                guard let validDomain = normalizeDomain(from: rawDom, isURL: false) else { continue }
                if seen.insert(validDomain).inserted {
                    indexedDomains.append(validDomain)
                }
                if !DomainDirectory.isInternalHost(validDomain) && !DomainDirectory.isIPv4(validDomain) {
                    let reg = DomainDirectory.registrableDomain(for: validDomain)
                    if !reg.isEmpty && !DomainDirectory.isBarePublicSuffix(reg) && seen.insert(reg).inserted {
                        indexedDomains.append(reg)
                    }
                }
            }

            for dom in indexedDomains {
                let reg = DomainDirectory.registrableDomain(for: dom)
                var rank = 1
                if defaultAccountIDs[dom] == item.id
                    || defaultAccountIDs[reg] == item.id
                    || defaultAccountIDs[item.groupKey] == item.id {
                    rank += 100
                }
                if item.isFavorite {
                    rank += 20
                }
                entries.append(
                    AutoFillIndexEntry(
                        domain: dom,
                        username: label,
                        recordRef: AutoFillRecordRef(spaceID: spaceID, itemID: item.id),
                        hasPassword: hasPassword,
                        hasOTP: hasOTP,
                        rank: rank
                    )
                )
            }
        }
        return entries
    }

    /// Synchronizes `.login` non-sensitive metadata (domain + username + opaque record ID)
    /// into Apple's `ASCredentialIdentityStore` if the user has enabled Keyfold AutoFill.
    public static func syncToSystemStore(
        items: [LoginItem],
        spaceID: String,
        defaultAccountIDs: [String: UUID] = [:]
    ) async {
        let store = ASCredentialIdentityStore.shared
        let state = await store.state()
        guard state.isEnabled else { return }

        let entries = buildIndexEntries(items: items, spaceID: spaceID, defaultAccountIDs: defaultAccountIDs)
        var identities: [any ASCredentialIdentity] = []
        identities.reserveCapacity(entries.count * 2)

        for entry in entries {
            let service = ASCredentialServiceIdentifier(identifier: entry.domain, type: .domain)
            if entry.hasPassword {
                let pwdIdentity = ASPasswordCredentialIdentity(
                    serviceIdentifier: service,
                    user: entry.username,
                    recordIdentifier: entry.recordRef.encoded
                )
                pwdIdentity.rank = entry.rank
                identities.append(pwdIdentity)
            }

            if entry.hasOTP {
                let otpIdentity = ASOneTimeCodeCredentialIdentity(
                    serviceIdentifier: service,
                    label: entry.username,
                    recordIdentifier: entry.recordRef.encoded
                )
                otpIdentity.rank = entry.rank
                identities.append(otpIdentity)
            }
        }

        try? await store.replaceCredentialIdentities(identities)
    }

    /// Clears all Keyfold entries from the system AutoFill QuickType store.
    public static func clearSystemStore() async {
        let store = ASCredentialIdentityStore.shared
        let state = await store.state()
        guard state.isEnabled else { return }
        try? await store.removeAllCredentialIdentities()
    }

    /// Returns whether the user has turned on Keyfold in System Settings -> AutoFill & Passwords.
    public static func isSystemAutoFillEnabled() async -> Bool {
        let state = await ASCredentialIdentityStore.shared.state()
        return state.isEnabled
    }

    /// Uses Apple's iOS 18+ / macOS 15+ `ASSettingsHelper` prompt to let the user enable
    /// Keyfold AutoFill in one tap without digging through System Settings.
    @MainActor
    public static func requestEnableAutoFill() async -> Bool {
        let enabled = await ASSettingsHelper.requestToTurnOnCredentialProviderExtension()
        if !enabled {
            try? await ASSettingsHelper.openCredentialProviderAppSettings()
        }
        return await isSystemAutoFillEnabled()
    }

    /// Opens the system AutoFill & Passwords settings pane directly.
    @MainActor
    public static func openAutoFillSettings() async {
        try? await ASSettingsHelper.openCredentialProviderAppSettings()
    }
}
