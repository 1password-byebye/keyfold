#if os(macOS)
import Darwin
import Foundation

// Both processes run the same sandboxed executable. The socket lives in
// Keyfold's own container. No TCP listener or access to a browser profile.
enum BrowserSocket {
    private static let limit = 1_048_576

    static var path: String {
        URL(fileURLWithPath: NSHomeDirectory()).appendingPathComponent("Library/Caches/\(KeyfoldBuild.socketPrefix)-browser.sock").path
    }

    static func socket(at path: String, listening: Bool) throws -> Int32 {
        var addr = sockaddr_un()
        addr.sun_family = sa_family_t(AF_UNIX)
        addr.sun_len = UInt8(MemoryLayout<sockaddr_un>.size)
        let name = path.utf8CString
        guard name.count <= MemoryLayout.size(ofValue: addr.sun_path) else { throw BrowserError.invalid_frame }
        withUnsafeMutableBytes(of: &addr.sun_path) { dest in name.withUnsafeBytes { dest.copyBytes(from: $0) } }
        let fd = Darwin.socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else { throw BrowserError.invalid_frame }
        configure(fd)
        let status = withUnsafePointer(to: &addr) { pointer in
            pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) { address in
                let length = socklen_t(MemoryLayout<sockaddr_un>.size)
                return listening ? Darwin.bind(fd, address, length) : Darwin.connect(fd, address, length)
            }
        }
        guard status == 0, !listening || (chmod(path, 0o600) == 0 && listen(fd, 8) == 0)
        else { close(fd); throw BrowserError.invalid_frame }
        return fd
    }

    private static func configure(_ fd: Int32) {
        var enabled: Int32 = 1
        _ = setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &enabled, socklen_t(MemoryLayout.size(ofValue: enabled)))
        _ = fcntl(fd, F_SETFD, FD_CLOEXEC)
    }

    private static func read(_ handle: FileHandle, count: Int) throws -> Data {
        guard (1...limit).contains(count) else { throw BrowserError.invalid_frame }
        var bytes = Data()
        while bytes.count < count {
            guard let part = try handle.read(upToCount: count - bytes.count), !part.isEmpty
            else { throw BrowserError.invalid_frame }
            bytes.append(part)
        }
        return bytes
    }

    static func frame(_ handle: FileHandle) throws -> Data {
        let length = try read(handle, count: 4).withUnsafeBytes { $0.loadUnaligned(as: UInt32.self).littleEndian }
        return try read(handle, count: Int(length))
    }

    static func send(_ body: Data, to handle: FileHandle) throws {
        guard (1...limit).contains(body.count) else { throw BrowserError.invalid_frame }
        try handle.write(contentsOf: withUnsafeBytes(of: UInt32(body.count).littleEndian) { Data($0) } + body)
    }

    static func relay(input: FileHandle, output: FileHandle, path: String) {
        do {
            let peer = FileHandle(fileDescriptor: try socket(at: path, listening: false), closeOnDealloc: true)
            defer { try? peer.close() }
            while true {
                try send(frame(input), to: peer)
                try send(frame(peer), to: output)
            }
        } catch {
            try? send(Data(#"{"type":"error","error":"desktop_offline"}"#.utf8), to: output)
        }
    }

    static func listenForConnections(at path: String, bridge: MacBrowserBridge) throws {
        let dir = URL(fileURLWithPath: path).deletingLastPathComponent()
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        if let active = try? socket(at: path, listening: false) {
            close(active)
            throw BrowserError.invalid_frame
        }
        unlink(path)
        let listener = try socket(at: path, listening: true)
        DispatchQueue.global(qos: .utility).async {
            let slots = DispatchSemaphore(value: 12)
            defer { close(listener); unlink(path) }
            while true {
                let fd = Darwin.accept(listener, nil, nil)
                if fd < 0 {
                    if errno == EINTR { continue }
                    break
                }
                guard slots.wait(timeout: .now()) == .success else { close(fd); continue }
                configure(fd)
                DispatchQueue.global(qos: .userInitiated).async {
                    let id = UUID()
                    let handle = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
                    defer {
                        try? handle.close()
                        DispatchQueue.main.sync { bridge.disconnect(id) }
                        slots.signal()
                    }
                    do {
                        while true {
                            let request = try frame(handle)
                            let response = try DispatchQueue.main.sync { try bridge.receive(request, from: id) }
                            try send(response, to: handle)
                        }
                    } catch {
                        // A malformed, replayed or incomplete message terminates this session.
                    }
                }
            }
        }
    }
}
#endif
