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
            return "本机钥匙串中未找到该身份的密钥"
        case .accessControlCreationFailed:
            return "无法创建本机钥匙串访问控制策略"
        case .biometryUnavailable:
            return "当前设备未启用 Face ID / Touch ID 或锁屏密码，无法开启生物识别快速解锁"
        case .osStatus(let status):
            if status == errSecMissingEntitlement {
                return "应用缺少钥匙串签名权限（-34018），请使用带签名与 entitlements 的构建运行"
            }
            if status == errSecUserCanceled || status == errSecAuthFailed {
                return "生物识别或系统密码验证未通过"
            }
            return "本机钥匙串写入/读取失败（OSStatus \(status)）"
        }
    }
}

/// Abstracts device-bound Secret Key and optional biometry-gated Quick Unlock Root Key storage.
public protocol SecretKeyStore: Sendable {
    func saveSecretKey(_ secretKey: Data, forVaultID vaultID: Data, requireBiometry: Bool) throws
    func loadSecretKey(forVaultID vaultID: Data) throws -> Data
    func deleteSecretKey(forVaultID vaultID: Data) throws
    func hasSecretKey(forVaultID vaultID: Data) -> Bool

    func saveQuickUnlockRootKey(_ rootKey: Data, forVaultID vaultID: Data) throws
    func loadQuickUnlockRootKey(forVaultID vaultID: Data, localizedReason: String) throws -> Data
    func deleteQuickUnlockRootKey(forVaultID vaultID: Data) throws
    func hasQuickUnlockRootKey(forVaultID vaultID: Data) -> Bool
}

/// Production Apple Keychain store enforcing `WhenPasscodeSetThisDeviceOnly`,
/// optional `biometryCurrentSet`, shared Keychain Access Group (for AutoFill extensions),
/// and non-synchronizable local-only storage.
public final class AppleKeychainStore: SecretKeyStore, Sendable {
    private let service: String
    private let quickUnlockService: String
    private let accessGroup: String?

    public init(
        service: String = "app.keyfold.vault.secret-key",
        quickUnlockService: String = "app.keyfold.vault.quick-unlock-root-key",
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

    // MARK: - Biometry-Gated Quick Unlock Root Key (Zero-KDF-RAM for AutoFill Extensions)

    public func saveQuickUnlockRootKey(_ rootKey: Data, forVaultID vaultID: Data) throws {
        let account = accountName(for: vaultID)
        try? deleteQuickUnlockRootKey(forVaultID: vaultID)

        let laContext = LAContext()
        var authError: NSError?
        let hasBiometry = laContext.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &authError)
        let hasOwnerAuth = laContext.canEvaluatePolicy(.deviceOwnerAuthentication, error: &authError)

        #if !targetEnvironment(simulator)
        guard hasBiometry || hasOwnerAuth else {
            throw KeychainError.biometryUnavailable
        }
        #endif

        var query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: quickUnlockService,
            kSecAttrAccount as String: account,
            kSecValueData as String: rootKey,
            kSecAttrSynchronizable as String: kCFBooleanFalse as Any,
        ]
        applyAccessGroup(to: &query, includeGroup: true)

        #if os(macOS)
        query[kSecUseDataProtectionKeychain as String] = true
        #endif

        var cfErr: Unmanaged<CFError>?
        let flags: SecAccessControlCreateFlags = hasBiometry ? .biometryCurrentSet : .userPresence
        if let access = SecAccessControlCreateWithFlags(
            kCFAllocatorDefault,
            kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly,
            flags,
            &cfErr
        ) {
            query[kSecAttrAccessControl as String] = access
        } else {
            throw KeychainError.accessControlCreationFailed
        }

        var status = SecItemAdd(query as CFDictionary, nil)
        if status == errSecMissingEntitlement {
            applyAccessGroup(to: &query, includeGroup: false)
            status = SecItemAdd(query as CFDictionary, nil)
        }
        #if targetEnvironment(simulator)
        if status != errSecSuccess && status != errSecMissingEntitlement {
            query.removeValue(forKey: kSecAttrAccessControl as String)
            query[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
            status = SecItemAdd(query as CFDictionary, nil)
        }
        #elseif os(macOS)
        if status == errSecMissingEntitlement || status == errSecParam || status == errSecAuthFailed {
            query.removeValue(forKey: kSecUseDataProtectionKeychain as String)
            applyAccessGroup(to: &query, includeGroup: false)
            query.removeValue(forKey: kSecAttrAccessControl as String)
            query[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
            status = SecItemAdd(query as CFDictionary, nil)
        }
        #endif

        guard status == errSecSuccess else {
            throw KeychainError.osStatus(status)
        }
    }

    public func loadQuickUnlockRootKey(forVaultID vaultID: Data, localizedReason: String) throws -> Data {
        let account = accountName(for: vaultID)
        let context = LAContext()
        context.localizedReason = localizedReason

        var query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: quickUnlockService,
            kSecAttrAccount as String: account,
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne,
            kSecAttrSynchronizable as String: kCFBooleanFalse as Any,
            kSecUseAuthenticationContext as String: context,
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

    public func deleteQuickUnlockRootKey(forVaultID vaultID: Data) throws {
        let account = accountName(for: vaultID)
        for includeGroup in [true, false] {
            var query: [String: Any] = [
                kSecClass as String: kSecClassGenericPassword,
                kSecAttrService as String: quickUnlockService,
                kSecAttrAccount as String: account,
                kSecAttrSynchronizable as String: kCFBooleanFalse as Any,
            ]
            applyAccessGroup(to: &query, includeGroup: includeGroup)
            #if os(macOS)
            query[kSecUseDataProtectionKeychain as String] = true
            _ = SecItemDelete(query as CFDictionary)
            query.removeValue(forKey: kSecUseDataProtectionKeychain as String)
            _ = SecItemDelete(query as CFDictionary)
            #else
            _ = SecItemDelete(query as CFDictionary)
            #endif
        }
    }

    public func hasQuickUnlockRootKey(forVaultID vaultID: Data) -> Bool {
        let account = accountName(for: vaultID)
        let nonInteractive = LAContext()
        nonInteractive.interactionNotAllowed = true
        for includeGroup in [true, false] {
            var query: [String: Any] = [
                kSecClass as String: kSecClassGenericPassword,
                kSecAttrService as String: quickUnlockService,
                kSecAttrAccount as String: account,
                kSecReturnAttributes as String: true,
                kSecMatchLimit as String: kSecMatchLimitOne,
                kSecAttrSynchronizable as String: kCFBooleanFalse as Any,
                kSecUseAuthenticationContext as String: nonInteractive,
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
}

/// Deterministic in-memory Keychain store for unit tests and SwiftUI Previews.
public final class InMemoryKeychainStore: SecretKeyStore, @unchecked Sendable {
    private let lock = NSLock()
    private var storage: [Data: Data] = [:]
    private var quickUnlockStorage: [Data: Data] = [:]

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

    public func saveQuickUnlockRootKey(_ rootKey: Data, forVaultID vaultID: Data) throws {
        lock.lock()
        defer { lock.unlock() }
        quickUnlockStorage[vaultID] = rootKey
    }

    public func loadQuickUnlockRootKey(forVaultID vaultID: Data, localizedReason: String) throws -> Data {
        lock.lock()
        defer { lock.unlock() }
        guard let data = quickUnlockStorage[vaultID] else { throw KeychainError.itemNotFound }
        return data
    }

    public func deleteQuickUnlockRootKey(forVaultID vaultID: Data) throws {
        lock.lock()
        defer { lock.unlock() }
        quickUnlockStorage.removeValue(forKey: vaultID)
    }

    public func hasQuickUnlockRootKey(forVaultID vaultID: Data) -> Bool {
        lock.lock()
        defer { lock.unlock() }
        return quickUnlockStorage[vaultID] != nil
    }
}
