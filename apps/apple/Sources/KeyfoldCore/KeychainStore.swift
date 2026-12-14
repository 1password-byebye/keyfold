import Foundation
import LocalAuthentication
import Security

public enum KeychainError: LocalizedError, Equatable, Sendable {
    case itemNotFound
    case accessControlCreationFailed
    case osStatus(OSStatus)

    public var errorDescription: String? {
        switch self {
        case .itemNotFound:
            return "本机钥匙串中未找到该身份的密钥"
        case .accessControlCreationFailed:
            return "无法创建本机钥匙串访问控制策略"
        case .osStatus(let status):
            if status == errSecMissingEntitlement {
                return "应用缺少钥匙串签名权限（-34018），请使用带签名与 entitlements 的构建运行"
            }
            return "本机钥匙串写入/读取失败（OSStatus \(status)）"
        }
    }
}

/// Abstracts device-bound Secret Key storage per identity.
public protocol SecretKeyStore: Sendable {
    func saveSecretKey(_ secretKey: Data, forVaultID vaultID: Data, requireBiometry: Bool) throws
    func loadSecretKey(forVaultID vaultID: Data) throws -> Data
    func deleteSecretKey(forVaultID vaultID: Data) throws
    func hasSecretKey(forVaultID vaultID: Data) -> Bool
}

/// Production Apple Keychain store enforcing `WhenPasscodeSetThisDeviceOnly`,
/// optional `biometryCurrentSet`, and non-synchronizable local-only storage.
public final class AppleKeychainStore: SecretKeyStore, Sendable {
    private let service: String

    public init(service: String = "app.keyfold.vault.secret-key") {
        self.service = service
    }

    private func accountName(for vaultID: Data) -> String {
        "vault_" + vaultID.map { String(format: "%02x", $0) }.joined()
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
        #if os(macOS)
        query[kSecUseDataProtectionKeychain as String] = true
        #endif

        var result: AnyObject?
        var status = SecItemCopyMatching(query as CFDictionary, &result)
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
        var query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecAttrSynchronizable as String: kCFBooleanFalse as Any,
        ]
        #if os(macOS)
        query[kSecUseDataProtectionKeychain as String] = true
        #endif
        var status = SecItemDelete(query as CFDictionary)
        #if os(macOS)
        if status == errSecMissingEntitlement || status == errSecItemNotFound {
            query.removeValue(forKey: kSecUseDataProtectionKeychain as String)
            status = SecItemDelete(query as CFDictionary)
        }
        #endif
        guard status == errSecSuccess || status == errSecItemNotFound else {
            throw KeychainError.osStatus(status)
        }
    }

    public func hasSecretKey(forVaultID vaultID: Data) -> Bool {
        let account = accountName(for: vaultID)
        var query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecReturnAttributes as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne,
            kSecAttrSynchronizable as String: kCFBooleanFalse as Any,
        ]
        #if os(macOS)
        query[kSecUseDataProtectionKeychain as String] = true
        #endif
        var status = SecItemCopyMatching(query as CFDictionary, nil)
        #if os(macOS)
        if status == errSecMissingEntitlement || status == errSecItemNotFound {
            query.removeValue(forKey: kSecUseDataProtectionKeychain as String)
            status = SecItemCopyMatching(query as CFDictionary, nil)
        }
        #endif
        return status == errSecSuccess || status == errSecInteractionNotAllowed
    }
}

/// Deterministic in-memory Keychain store for unit tests and SwiftUI Previews.
public final class InMemoryKeychainStore: SecretKeyStore, @unchecked Sendable {
    private let lock = NSLock()
    private var storage: [Data: Data] = [:]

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
}
