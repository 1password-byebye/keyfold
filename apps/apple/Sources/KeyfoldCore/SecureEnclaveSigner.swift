import CryptoKit
import Foundation

public enum DeviceKeyProtection: String, Sendable, Equatable {
    case hardwareSecureEnclave
    case softwareFallback
}

/// Device-specific P-256 signing key.
/// Never derived from the shared vault root key and never synced across devices.
public struct DeviceP256Signer: Sendable {
    public let protection: DeviceKeyProtection
    public let publicKeyX963: Data
    private let rawPrivateRepresentation: Data

    public init() throws {
        if SecureEnclave.isAvailable {
            do {
                let seKey = try SecureEnclave.P256.Signing.PrivateKey()
                self.protection = .hardwareSecureEnclave
                self.publicKeyX963 = seKey.publicKey.x963Representation
                self.rawPrivateRepresentation = seKey.dataRepresentation
                return
            } catch {
                // Fall through to software key in restricted test/simulator sandboxes.
            }
        }
        let swKey = P256.Signing.PrivateKey()
        self.protection = .softwareFallback
        self.publicKeyX963 = swKey.publicKey.x963Representation
        self.rawPrivateRepresentation = swKey.rawRepresentation
    }

    /// Sign canonical message bytes and return 64-byte raw `r || s` ECDSA signature
    /// compatible with `keyfold-crypto` Rust P-256 verification.
    public func sign(message: Data) throws -> Data {
        switch protection {
        case .hardwareSecureEnclave:
            let seKey = try SecureEnclave.P256.Signing.PrivateKey(dataRepresentation: rawPrivateRepresentation)
            let sig = try seKey.signature(for: message)
            return sig.rawRepresentation
        case .softwareFallback:
            let swKey = try P256.Signing.PrivateKey(rawRepresentation: rawPrivateRepresentation)
            let sig = try swKey.signature(for: message)
            return sig.rawRepresentation
        }
    }

    public var shortFingerprint: String {
        let digest = SHA256.hash(data: publicKeyX963)
        let hex = digest.prefix(4).map { String(format: "%02x", $0) }.joined()
        return "P256:\(hex)"
    }
}
