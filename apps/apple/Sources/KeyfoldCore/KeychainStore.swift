import Foundation
import LocalAuthentication
import Security

public enum KeychainError: LocalizedError, Equatable, Sendable {
    case itemNotFound
    case accessControlCreationFailed
    case biometryUnavailable
    case osStatus(OSStatus)

    public var errorDescription: String? {
        switch self {
        case .itemNotFound:
            return "这台设备缺少解锁信息，请用应急卡恢复。"
        case .accessControlCreationFailed:
            return "无法设置快速解锁，请检查系统的安全设置。"
        case .biometryUnavailable:
            return "当前设备未启用 Face ID / Touch ID 或锁屏密码，无法开启生物识别快速解锁"
        case .osStatus(let status):
            if status == errSecMissingEntitlement {
                return "Keyfold 没有访问系统钥匙串的权限，请检查应用签名和权限设置（-34018）。"
            }
            if status == errSecUserCanceled || status == errSecAuthFailed {
                return "生物识别或系统密码验证未通过"
            }
            return "无法访问系统钥匙串（错误码 \(status)）。"
        }
    }
}

/// Abstracts device-bound Secret Key and optional biometry-gated Quick Unlock Root Key storage.
public protocol SecretKeyStore: Sendable {
    func saveSecretKey(_ secretKey: Data, forVaultID vaultID: Data, requireBiometry: Bool) throws
    func loadSecretKey(forVaultID vaultID: Data) throws -> Data
    func deleteSecretKey(forVaultID vaultID: Data) throws
    func hasSecretKey(forVaultID vaultID: Data) -> Bool

    func saveQuickUnlockSecret(_ secret: Data, ticket: Data, forVaultID vaultID: Data) throws
    func loadQuickUnlockSecret(forVaultID vaultID: Data, localizedReason: String) throws -> Data
    func deleteQuickUnlockRootKey(forVaultID vaultID: Data) throws
    func quickTicket(forVaultID vaultID: Data) -> Data?
    func renewQuickTicket(_ ticket: Data, replacing previous: Data, forVaultID vaultID: Data)
    func removeLegacyQuickUnlock(forVaultID vaultID: Data)
    /// Dismisses the system prompt that `loadQuickUnlockSecret` is waiting for.
    func cancelQuickUnlock()
}

public extension SecretKeyStore {
    func cancelQuickUnlock() {}
}

/// Production Apple Keychain store enforcing `WhenPasscodeSetThisDeviceOnly`,
/// optional `biometryCurrentSet`, shared Keychain Access Group (for AutoFill extensions),
/// and non-synchronizable local-only storage.
public final class AppleKeychainStore: SecretKeyStore, Sendable {
    private let service: String
    private let quickUnlockService: String
    private let accessGroup: String?
    private let prompt = PromptContext()

    /// The prompt blocks its own thread, so another thread has to end it.
    private final class PromptContext: @unchecked Sendable {
        private let lock = NSLock()
        private var context: LAContext?
        func set(_ context: LAContext?) { lock.withLock { self.context = context } }
        func cancel() { lock.withLock { context }?.invalidate() }
    }

    public init(
        service: String = KeyfoldBuild.keychainService("vault.secret-key"),
        quickUnlockService: String = KeyfoldBuild.keychainService("vault.quick-unlock-root-key"),
        accessGroup: String? = KeyfoldAppGroup.keychainAccessGroup
    ) {
        self.service = service
        self.quickUnlockService = quickUnlockService
        self.accessGroup = accessGroup
    }

    private func accountName(for vaultID: Data) -> String {
        "vault_" + vaultID.map { String(format: "%02x", $0) }.joined()
    }

    private func applyAccessGroup(to query: inout [String: Any], includeGroup: Bool) {
        if includeGroup, let accessGroup, !accessGroup.isEmpty {
            query[kSecAttrAccessGroup as String] = accessGroup
        } else {
            query.removeValue(forKey: kSecAttrAccessGroup as String)
        }
    }

    public func saveSecretKey(_ secretKey: Data, forVaultID vaultID: Data, requireBiometry: Bool) throws {
        let account = accountName(for: vaultID)
        try? deleteSecretKey(forVaultID: vaultID)

        var query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecValueData as String: secretKey,
            kSecAttrSynchronizable as String: kCFBooleanFalse as Any,
        ]
        applyAccessGroup(to: &query, includeGroup: true)

        #if os(macOS)
        query[kSecUseDataProtectionKeychain as String] = true
        #endif

        let biometryAvailable: Bool = {
            guard requireBiometry else { return false }
            let context = LAContext()
            var authError: NSError?
            return context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &authError)
        }()

        if biometryAvailable {
            var error: Unmanaged<CFError>?
            if let access = SecAccessControlCreateWithFlags(
                kCFAllocatorDefault,
                kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly,
                .biometryCurrentSet,
                &error
            ) {
                query[kSecAttrAccessControl as String] = access
            } else {
                query[kSecAttrAccessible as String] = kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly
            }
        } else {
            query[kSecAttrAccessible as String] = kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly
        }

        var status = SecItemAdd(query as CFDictionary, nil)
        // If this build is ad-hoc / unsigned without the shared keychain-access-groups entitlement,
        // retry using the app's default access group (still strictly non-synchronizable / local-only).
        if status == errSecMissingEntitlement {
            applyAccessGroup(to: &query, includeGroup: false)
            status = SecItemAdd(query as CFDictionary, nil)
        }
        // On simulators without a device passcode or biometry enrolled, fall back to
        // AfterFirstUnlockThisDeviceOnly (never synchronizable to iCloud).
        #if targetEnvironment(simulator)
        if status != errSecSuccess && status != errSecMissingEntitlement {
            query.removeValue(forKey: kSecAttrAccessControl as String)
            query[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
            status = SecItemAdd(query as CFDictionary, nil)
        }
        #elseif os(macOS)
        // Ad-hoc signed local macOS dev builds lack a provisioning profile for the
        // Data Protection Keychain (-34018); fall back cleanly to the local macOS
        // Login Keychain (still strictly non-synchronizable / local-only).
        if status == errSecMissingEntitlement || status == errSecParam || status == errSecAuthFailed {
            query.removeValue(forKey: kSecUseDataProtectionKeychain as String)
            applyAccessGroup(to: &query, includeGroup: false)
            query.removeValue(forKey: kSecAttrAccessControl as String)
            query[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
            status = SecItemAdd(query as CFDictionary, nil)
        }
        #endif

        guard status == errSecSuccess else {
            throw KeychainError.osStatus(status)
        }
    }

    public func loadSecretKey(forVaultID vaultID: Data) throws -> Data {
        let account = accountName(for: vaultID)
        var query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne,
            kSecAttrSynchronizable as String: kCFBooleanFalse as Any,
        ]
        applyAccessGroup(to: &query, includeGroup: true)
        #if os(macOS)
        query[kSecUseDataProtectionKeychain as String] = true
        #endif

        var result: AnyObject?
        var status = SecItemCopyMatching(query as CFDictionary, &result)
        if status == errSecMissingEntitlement || status == errSecItemNotFound {
            applyAccessGroup(to: &query, includeGroup: false)
            result = nil
            status = SecItemCopyMatching(query as CFDictionary, &result)
        }
        #if os(macOS)
        if status == errSecMissingEntitlement || status == errSecItemNotFound {
            query.removeValue(forKey: kSecUseDataProtectionKeychain as String)
            result = nil
            status = SecItemCopyMatching(query as CFDictionary, &result)
        }
        #endif
        if status == errSecItemNotFound {
            throw KeychainError.itemNotFound
        }
        guard status == errSecSuccess, let data = result as? Data else {
            throw KeychainError.osStatus(status)
        }
        return data
    }

    public func deleteSecretKey(forVaultID vaultID: Data) throws {
        let account = accountName(for: vaultID)
        var lastStatus: OSStatus = errSecItemNotFound
        for includeGroup in [true, false] {
            var query: [String: Any] = [
                kSecClass as String: kSecClassGenericPassword,
                kSecAttrService as String: service,
                kSecAttrAccount as String: account,
                kSecAttrSynchronizable as String: kCFBooleanFalse as Any,
            ]
            applyAccessGroup(to: &query, includeGroup: includeGroup)
            #if os(macOS)
            query[kSecUseDataProtectionKeychain as String] = true
            let s1 = SecItemDelete(query as CFDictionary)
            if s1 == errSecSuccess { lastStatus = s1 }
            query.removeValue(forKey: kSecUseDataProtectionKeychain as String)
            let s2 = SecItemDelete(query as CFDictionary)
            if s2 == errSecSuccess { lastStatus = s2 }
            #else
            let s = SecItemDelete(query as CFDictionary)
            if s == errSecSuccess { lastStatus = s }
            #endif
        }
        guard lastStatus == errSecSuccess || lastStatus == errSecItemNotFound else {
            throw KeychainError.osStatus(lastStatus)
        }
    }

    public func hasSecretKey(forVaultID vaultID: Data) -> Bool {
        let account = accountName(for: vaultID)
        for includeGroup in [true, false] {
            var query: [String: Any] = [
                kSecClass as String: kSecClassGenericPassword,
                kSecAttrService as String: service,
                kSecAttrAccount as String: account,
                kSecReturnAttributes as String: true,
                kSecMatchLimit as String: kSecMatchLimitOne,
                kSecAttrSynchronizable as String: kCFBooleanFalse as Any,
            ]
            applyAccessGroup(to: &query, includeGroup: includeGroup)
            #if os(macOS)
            query[kSecUseDataProtectionKeychain as String] = true
            let s1 = SecItemCopyMatching(query as CFDictionary, nil)
            if s1 == errSecSuccess || s1 == errSecInteractionNotAllowed { return true }
            query.removeValue(forKey: kSecUseDataProtectionKeychain as String)
            let s2 = SecItemCopyMatching(query as CFDictionary, nil)
            if s2 == errSecSuccess || s2 == errSecInteractionNotAllowed { return true }
            #else
            let s = SecItemCopyMatching(query as CFDictionary, nil)
            if s == errSecSuccess || s == errSecInteractionNotAllowed { return true }
            #endif
        }
        return false
    }

    // MARK: - Device unlock. Only the non-secret ticket is readable without a prompt.

    private func quickQuery(_ vaultID: Data, _ suffix: String) -> [String: Any] {
        var query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: quickUnlockService + suffix,
            kSecAttrAccount as String: accountName(for: vaultID),
            kSecAttrSynchronizable as String: false,
        ]
        applyAccessGroup(to: &query, includeGroup: true)
        #if os(macOS)
        query[kSecUseDataProtectionKeychain as String] = true
        #endif
        return query
    }

    public func saveQuickUnlockSecret(_ secret: Data, ticket: Data, forVaultID vaultID: Data) throws {
        let context = LAContext()
        let mode = RustCryptoCore.quickInfo(ticket, 0)
        if mode & 1 != 0 && !context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: nil) {
            throw KeychainError.biometryUnavailable
        }
        guard context.canEvaluatePolicy(.deviceOwnerAuthentication, error: nil) else {
            throw KeychainError.biometryUnavailable
        }
        let flags: SecAccessControlCreateFlags
        switch mode {
        case 1: flags = .biometryCurrentSet
        case 2: flags = .devicePasscode
        case 3: flags = [.biometryCurrentSet, .or, .devicePasscode]
        default: throw KeychainError.accessControlCreationFailed
        }
        guard let access = SecAccessControlCreateWithFlags(
            kCFAllocatorDefault, kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly, flags, nil
        ) else { throw KeychainError.accessControlCreationFailed }
        var query = quickQuery(vaultID, ".v1")
        query[kSecAttrAccessControl as String] = access
        query[kSecValueData as String] = secret
        try deleteQuickUnlockRootKey(forVaultID: vaultID)
        let status = SecItemAdd(query as CFDictionary, nil)
        guard status == errSecSuccess else { throw KeychainError.osStatus(status) }
        var metadata = quickQuery(vaultID, ".ticket")
        metadata[kSecAttrAccessible as String] = kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly
        metadata[kSecValueData as String] = ticket
        let saved = SecItemAdd(metadata as CFDictionary, nil)
        guard saved == errSecSuccess else {
            try? deleteQuickUnlockRootKey(forVaultID: vaultID)
            throw KeychainError.osStatus(saved)
        }
    }

    public func loadQuickUnlockSecret(forVaultID vaultID: Data, localizedReason: String) throws -> Data {
        let context = LAContext()
        prompt.set(context)
        defer {
            prompt.set(nil)
            context.invalidate()
        }
        context.localizedReason = localizedReason
        context.touchIDAuthenticationAllowableReuseDuration = 0
        var query = quickQuery(vaultID, ".v1")
        query[kSecReturnData as String] = true
        query[kSecUseAuthenticationContext as String] = context
        var result: AnyObject?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        guard status == errSecSuccess, let data = result as? Data else { throw KeychainError.osStatus(status) }
        return data
    }

    public func cancelQuickUnlock() { prompt.cancel() }

    public func quickTicket(forVaultID vaultID: Data) -> Data? {
        var query = quickQuery(vaultID, ".ticket")
        let context = LAContext()
        context.interactionNotAllowed = true
        query[kSecUseAuthenticationContext as String] = context
        query[kSecReturnData as String] = true
        var result: AnyObject?
        guard SecItemCopyMatching(query as CFDictionary, &result) == errSecSuccess else { return nil }
        return result as? Data
    }

    public func renewQuickTicket(_ ticket: Data, replacing previous: Data, forVaultID vaultID: Data) {
        guard quickTicket(forVaultID: vaultID) == previous else { return }
        let changes = [kSecValueData as String: ticket]
        _ = SecItemUpdate(quickQuery(vaultID, ".ticket") as CFDictionary, changes as CFDictionary)
    }

    public func deleteQuickUnlockRootKey(forVaultID vaultID: Data) throws {
        for suffix in [".ticket", ".v1"] {
            let status = SecItemDelete(quickQuery(vaultID, suffix) as CFDictionary)
            guard status == errSecSuccess || status == errSecItemNotFound else {
                throw KeychainError.osStatus(status)
            }
        }
        removeLegacyQuickUnlock(forVaultID: vaultID)
    }

    // Never load an old unbounded root, including legacy macOS/simulator fallback entries.
    public func removeLegacyQuickUnlock(forVaultID vaultID: Data) {
        var query = quickQuery(vaultID, "")
        _ = SecItemDelete(query as CFDictionary)
        applyAccessGroup(to: &query, includeGroup: false)
        _ = SecItemDelete(query as CFDictionary)
        #if os(macOS)
        query.removeValue(forKey: kSecUseDataProtectionKeychain as String)
        _ = SecItemDelete(query as CFDictionary)
        #endif
    }
}

/// Deterministic in-memory Keychain store for unit tests and SwiftUI Previews.
public final class InMemoryKeychainStore: SecretKeyStore, @unchecked Sendable {
    private let lock = NSLock()
    private var storage: [Data: Data] = [:]
    private var quickUnlockStorage: [Data: Data] = [:]
    private var tickets: [Data: Data] = [:]

    public init() {}

    public func saveSecretKey(_ secretKey: Data, forVaultID vaultID: Data, requireBiometry: Bool) throws {
        lock.lock()
        defer { lock.unlock() }
        storage[vaultID] = secretKey
    }

    public func loadSecretKey(forVaultID vaultID: Data) throws -> Data {
        lock.lock()
        defer { lock.unlock() }
        guard let data = storage[vaultID] else { throw KeychainError.itemNotFound }
        return data
    }

    public func deleteSecretKey(forVaultID vaultID: Data) throws {
        lock.lock()
        defer { lock.unlock() }
        storage.removeValue(forKey: vaultID)
    }

    public func hasSecretKey(forVaultID vaultID: Data) -> Bool {
        lock.lock()
        defer { lock.unlock() }
        return storage[vaultID] != nil
    }

    public func saveQuickUnlockSecret(_ secret: Data, ticket: Data, forVaultID vaultID: Data) throws {
        lock.lock()
        defer { lock.unlock() }
        quickUnlockStorage[vaultID] = secret
        tickets[vaultID] = ticket
    }

    public func loadQuickUnlockSecret(forVaultID vaultID: Data, localizedReason: String) throws -> Data {
        lock.lock()
        defer { lock.unlock() }
        guard let data = quickUnlockStorage[vaultID] else { throw KeychainError.itemNotFound }
        return data
    }

    public func deleteQuickUnlockRootKey(forVaultID vaultID: Data) throws {
        lock.lock()
        defer { lock.unlock() }
        quickUnlockStorage.removeValue(forKey: vaultID)
        tickets.removeValue(forKey: vaultID)
    }

    public func quickTicket(forVaultID vaultID: Data) -> Data? {
        lock.withLock { tickets[vaultID] }
    }

    public func renewQuickTicket(_ ticket: Data, replacing previous: Data, forVaultID vaultID: Data) {
        lock.withLock {
            if tickets[vaultID] == previous { tickets[vaultID] = ticket }
        }
    }

    public func removeLegacyQuickUnlock(forVaultID vaultID: Data) {}
}
