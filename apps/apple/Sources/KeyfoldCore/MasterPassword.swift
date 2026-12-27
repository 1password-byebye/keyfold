import Foundation
import KeyfoldCoreFFI

/// The shared core's verdict on a new master password. Unlocking and restoring never ask for it.
public struct MasterPasswordStrength: Equatable, Sendable {
    /// Filled bars: 0 empty, 1 not allowed, 2 fair, 3 good, 4 strong.
    public let level: Int
    /// Characters still needed. Level 1 with nothing missing means easy to guess.
    public let missing: Int

    public var isAccepted: Bool { level >= 2 }

    public init(_ password: String, identityName: String) {
        var missing: UInt32 = 0
        var secret = Data(password.utf8)
        defer { secret.resetBytes(in: 0..<secret.count) }
        let level = secret.withUnsafeBytes { password in
            Data(identityName.utf8).withUnsafeBytes { name in
                keyfold_master_password_assess(
                    password.bindMemory(to: UInt8.self).baseAddress, password.count,
                    name.bindMemory(to: UInt8.self).baseAddress, name.count, &missing)
            }
        }
        // A bridge error counts as not allowed.
        self.level = level < 0 ? 1 : Int(level)
        self.missing = Int(missing)
    }

    static func check(_ password: String, identityName: String) throws {
        let found = Self(password, identityName: identityName)
        guard !found.isAccepted else { return }
        throw found.missing > 0 ? VaultActionError.masterPasswordTooShort : .masterPasswordGuessable
    }
}
