import CryptoKit
import Foundation
import KeyfoldCoreFFI

/// A `backup.*` locale key. The Rust core returns the same keys.
public struct VaultBackupError: LocalizedError, Equatable, Sendable {
    public let key: String
    public var errorDescription: String? { kfTr(key) }

    static let failed = Self(key: "backup.failed")
    static let damaged = Self(key: "backup.damaged")
    static let localDamaged = Self(key: "backup.localDamaged")
    static let restoreLocked = Self(key: "backup.restoreLocked")
    static let sessionChanged = Self(key: "backup.sessionChanged")
    static let insideVault = Self(key: "backup.insideVault")
    static let exists = Self(key: "backup.exists")
    static let badKit = Self(key: "backup.badKit")
    static let wrongSecret = Self(key: "backup.wrongSecret")
}

/// Kept beside the encrypted records. Holds no names and no secrets.
struct LastBackup: Codable, Sendable {
    let atMs: Int64
    let fingerprint: String

    /// A password change counts, because an older backup still needs the older password.
    static func fingerprint(objectsDigest: String, wrap: Data) -> String {
        Data(SHA256.hash(data: Data(objectsDigest.utf8) + wrap)).hexLowercased
    }
}

/// A complete encrypted backup that is not saved anywhere yet.
public struct PreparedBackup: Sendable {
    public let fileName: String
    public let file: Data
    let last: LastBackup
    let spaceID: String
}

public struct VaultBackupStatus: Equatable, Sendable {
    public let lastAt: Date?
    /// Records or the master password changed after the last backup.
    public let changed: Bool
    /// This device holds the only copy, and it has no recent backup.
    public let remind: Bool

    public var text: String {
        guard let lastAt else { return kfTr("backup.never") }
        let style = Date.FormatStyle(date: .abbreviated, time: .shortened)
            .locale(Locale(identifier: KeyfoldLocaleBox.shared.effectiveLprojCode()))
        return kfTr(changed ? "backup.changed" : "backup.last", ["date": lastAt.formatted(style)])
    }
}

struct OpenedBackup: Sendable {
    let createdMs: Int64
    let name: String
    let glyph: String
    let objects: [(id: String, bytes: Data)]
}

/// Swift side of `keyfold_crypto::backup`. All format rules and checks live there.
enum BackupBridge {
    static func build(rootKey: Data, wrap: Data, createdMs: Int64, name: String, glyph: String, objects: [Data]) throws -> Data {
        var framed = Data(capacity: objects.reduce(0) { $0 + $1.count + 4 })
        for object in objects {
            guard let length = UInt32(exactly: object.count) else { throw VaultBackupError.localDamaged }
            withUnsafeBytes(of: length.bigEndian) { framed.append(contentsOf: $0) }
            framed.append(object)
        }
        guard rootKey.count == 32 else { throw KeyfoldCryptoError.invalidLength }
        let name = Data(name.utf8), glyph = Data(glyph.utf8)
        return try output { out in
            rootKey.withBytes { root, _ in
                wrap.withBytes { wrap, wrapCount in
                    name.withBytes { name, nameCount in
                        glyph.withBytes { glyph, glyphCount in
                            framed.withBytes { records, recordsCount in
                                keyfold_backup_build(root, wrap, wrapCount, createdMs, name, nameCount,
                                                     glyph, glyphCount, records, recordsCount, out)
                            }
                        }
                    }
                }
            }
        }
    }

    static func wrappedRoot(in file: Data) throws -> Data {
        try output { out in file.withBytes { keyfold_backup_wrap($0, $1, out) } }
    }

    static func open(_ file: Data, rootKey: Data) throws -> OpenedBackup {
        guard rootKey.count == 32 else { throw KeyfoldCryptoError.invalidLength }
        var createdMs: Int64 = 0
        var name = KeyfoldBuffer(ptr: nil, len: 0, cap: 0)
        var glyph = KeyfoldBuffer(ptr: nil, len: 0, cap: 0)
        defer { keyfold_buffer_free(name); keyfold_buffer_free(glyph) }
        let framed = try output { out in
            file.withBytes { file, count in
                rootKey.withBytes { root, _ in keyfold_backup_open(file, count, root, &createdMs, &name, &glyph, out) }
            }
        }
        var objects: [(id: String, bytes: Data)] = []
        var rest = framed[...]
        while !rest.isEmpty {
            let length = rest.prefix(4).reduce(0) { $0 << 8 | Int($1) }
            let object = Data(rest.dropFirst(4).prefix(length))
            guard rest.count >= 4, object.count == length else { throw VaultBackupError.damaged }
            objects.append((Data(SHA256.hash(data: object)).hexLowercased, object))
            rest = rest.dropFirst(4 + length)
        }
        return OpenedBackup(createdMs: createdMs, name: string(name), glyph: string(glyph), objects: objects)
    }

    static func shouldRemind(hasRecords: Bool, otherCopy: Bool, lastMs: Int64?, changed: Bool) -> Bool {
        keyfold_backup_reminder(hasRecords, otherCopy, lastMs ?? -1, changed, Date().millisecondsSince1970) != 0
    }

    static func fileName(identity: String, date: Date) -> String {
        let day = date.formatted(Date.ISO8601FormatStyle(timeZone: .current).year().month().day())
        let name = try? output { out in
            Data(identity.utf8).withBytes { identity, identityCount in
                Data(day.utf8).withBytes { keyfold_backup_file_name(identity, identityCount, $0, $1, out) }
            }
        }
        return name.map { String(decoding: $0, as: UTF8.self) } ?? "Keyfold-Backup.kfbackup"
    }

    private static func string(_ buffer: KeyfoldBuffer) -> String {
        guard let ptr = buffer.ptr else { return "" }
        return String(decoding: UnsafeBufferPointer(start: ptr, count: buffer.len), as: UTF8.self)
    }

    /// Code 1 carries the locale key of a user-facing error in the output buffer.
    private static func output(_ call: (UnsafeMutablePointer<KeyfoldBuffer>) -> Int32) throws -> Data {
        var buffer = KeyfoldBuffer(ptr: nil, len: 0, cap: 0)
        defer { keyfold_buffer_free(buffer) }
        switch call(&buffer) {
        case KF_OK: return buffer.ptr.map { Data(bytes: $0, count: buffer.len) } ?? Data()
        case 1: throw VaultBackupError(key: string(buffer))
        case let code: throw KeyfoldCryptoError.from(code: code)
        }
    }
}

extension Date {
    var millisecondsSince1970: Int64 { Int64((timeIntervalSince1970 * 1000).rounded()) }
}

private extension Data {
    func withBytes<T>(_ body: (UnsafePointer<UInt8>?, Int) throws -> T) rethrows -> T {
        try withUnsafeBytes { try body($0.bindMemory(to: UInt8.self).baseAddress, count) }
    }
}
