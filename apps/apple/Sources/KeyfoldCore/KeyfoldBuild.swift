import Foundation
import KeyfoldCoreFFI

/// Names that keep a debug build away from an installed release: vaults, keychain items,
/// browser connections and LAN peers. Decided at compile time, so debug code cannot open
/// release data. `project.yml` sets the matching bundle IDs, entitlements and Info.plist values.
public enum KeyfoldBuild {
    #if DEBUG
    public static let isDebug = true
    #else
    public static let isDebug = false
    #endif

    static let idSuffix = isDebug ? ".debug" : ""
    public static let displayName = isDebug ? "Keyfold Debug" : "Keyfold"
    public static let bonjourType = isDebug ? "_keyfold-debug._tcp" : "_keyfold._tcp"
    public static let nativeHostName = "app.keyfold\(idSuffix).native_host"
    static let discoveryPort: UInt16 = isDebug ? 42852 : 42851
    /// Unsigned builds have no container of their own, so the file name has to differ too.
    /// Short because a socket path is limited to 104 bytes.
    static let socketPrefix = isDebug ? "kfd" : "kf"
    public static let cliName = isDebug ? "kfold-debug" : "kfold"

    /// The access group separates signed builds. Unsigned builds fall back to the login
    /// keychain, which has no groups.
    public static func keychainService(_ name: String) -> String {
        "app.keyfold\(idSuffix).\(name)"
    }

    /// The signed update feed for a Mac app of this version, next to the manifest that the other
    /// platforms read. Nil for development versions, which never update themselves.
    public static func updateFeed(version: String) -> URL? {
        var out = KeyfoldBuffer(ptr: nil, len: 0, cap: 0)
        defer { keyfold_buffer_free(out) }
        let status = Array(version.utf8).withUnsafeBufferPointer {
            keyfold_update_manifest_url($0.baseAddress, $0.count, &out)
        }
        guard status == KF_OK, let bytes = out.ptr else { return nil }
        let manifest = String(decoding: UnsafeBufferPointer(start: bytes, count: out.len), as: UTF8.self)
        return URL(string: manifest)?.deletingPathExtension().appendingPathExtension("xml")
    }
}
