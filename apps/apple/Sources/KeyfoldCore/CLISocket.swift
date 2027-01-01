#if os(macOS)
import Darwin
import Foundation

/// Sandboxed Unix Domain Socket & full-duplex stdio relay dedicated to the `kfold` CLI (`KFCLI1`).
///
/// Unlike `BrowserSocket.relay`, `CLISocket.relay` forwards full-duplex in both directions
/// concurrently so the host can emit a two-phase `awaiting_approval` frame followed later by
/// the final encrypted RPC response without deadlocking, and `Ctrl+C` in the terminal
/// immediately propagates EOF to dismiss any pending desktop approval prompt.
enum CLISocket {
    private static let limit = 1_048_576

    static var path: String {
        URL(fileURLWithPath: NSHomeDirectory())
            .appendingPathComponent("Library/Caches/\(KeyfoldBuild.socketPrefix)-cli.sock")
            .path
    }

    static func socket(at path: String, listening: Bool) throws -> Int32 {
        var addr = sockaddr_un()
        addr.sun_family = sa_family_t(AF_UNIX)
        addr.sun_len = UInt8(MemoryLayout<sockaddr_un>.size)
        let name = path.utf8CString
        guard name.count <= MemoryLayout.size(ofValue: addr.sun_path) else {
            throw CLIError.simple(.invalidRequest, "CLI socket path exceeds SUN_LEN")
        }
        withUnsafeMutableBytes(of: &addr.sun_path) { dest in
            name.withUnsafeBytes { dest.copyBytes(from: $0) }
        }
        let fd = Darwin.socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else { throw CLIError.simple(.invalidRequest, "socket() failed") }
        configure(fd)
        let status = withUnsafePointer(to: &addr) { pointer in
            pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) { address in
                let length = socklen_t(MemoryLayout<sockaddr_un>.size)
                return listening ? Darwin.bind(fd, address, length) : Darwin.connect(fd, address, length)
            }
        }
        guard status == 0, !listening || (chmod(path, 0o600) == 0 && listen(fd, 16) == 0) else {
            close(fd)
            throw CLIError.simple(.invalidRequest, "Unable to bind or connect CLI socket")
        }
        return fd
    }

    private static func configure(_ fd: Int32) {
        var enabled: Int32 = 1
        _ = setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &enabled, socklen_t(MemoryLayout.size(ofValue: enabled)))
        _ = fcntl(fd, F_SETFD, FD_CLOEXEC)
    }

    private static func readExact(_ fd: Int32, count: Int) throws -> Data {
        guard (1...limit).contains(count) else {
            throw CLIError.simple(.invalidRequest, "Frame length out of bounds")
        }
        var bytes = Data(count: count)
        var offset = 0
        while offset < count {
            let n = bytes.withUnsafeMutableBytes { raw -> ssize_t in
                guard let base = raw.baseAddress else { return -1 }
                return Darwin.read(fd, base.advanced(by: offset), count - offset)
            }
            if n < 0 {
                if errno == EINTR { continue }
                throw CLIError.simple(.invalidRequest, "Socket read failed")
            }
            if n == 0 {
                throw CLIError.simple(.invalidRequest, "Socket EOF")
            }
            offset += n
        }
        return bytes
    }

    private static func writeAll(_ fd: Int32, data: Data) throws {
        var offset = 0
        while offset < data.count {
            let n = data.withUnsafeBytes { raw -> ssize_t in
                guard let base = raw.baseAddress else { return -1 }
                return Darwin.write(fd, base.advanced(by: offset), data.count - offset)
            }
            if n < 0 {
                if errno == EINTR { continue }
                throw CLIError.simple(.invalidRequest, "Socket write failed")
            }
            if n == 0 {
                throw CLIError.simple(.invalidRequest, "Socket write closed")
            }
            offset += n
        }
    }

    static func readFrame(fd: Int32) throws -> Data {
        let lenBytes = try readExact(fd, count: 4)
        let length = lenBytes.withUnsafeBytes { $0.loadUnaligned(as: UInt32.self).littleEndian }
        return try readExact(fd, count: Int(length))
    }

    static func writeFrame(_ body: Data, to fd: Int32) throws {
        guard (1...limit).contains(body.count) else {
            throw CLIError.simple(.invalidRequest, "Reply frame too large")
        }
        var packet = Data(capacity: 4 + body.count)
        withUnsafeBytes(of: UInt32(body.count).littleEndian) { packet.append(contentsOf: $0) }
        packet.append(body)
        try writeAll(fd, data: packet)
    }

    /// Blind full-duplex stdio <-> sandbox Unix socket relay executed by `KeyfoldMac --cli-relay`.
    static func relay(inputFd: Int32 = STDIN_FILENO, outputFd: Int32 = STDOUT_FILENO, path: String = path) {
        let peerFd: Int32
        do {
            peerFd = try socket(at: path, listening: false)
        } catch {
            try? writeFrame(Data(#"{"v":1,"type":"error","error":"desktop_offline"}"#.utf8), to: outputFd)
            return
        }

        let group = DispatchGroup()

        group.enter()
        DispatchQueue.global(qos: .userInitiated).async {
            defer {
                _ = Darwin.shutdown(peerFd, SHUT_WR)
                group.leave()
            }
            while true {
                guard let frame = try? readFrame(fd: inputFd),
                      (try? writeFrame(frame, to: peerFd)) != nil
                else { break }
            }
        }

        group.enter()
        DispatchQueue.global(qos: .userInitiated).async {
            defer {
                _ = Darwin.shutdown(peerFd, SHUT_RD)
                group.leave()
            }
            while true {
                guard let frame = try? readFrame(fd: peerFd),
                      (try? writeFrame(frame, to: outputFd)) != nil
                else { break }
            }
        }

        group.wait()
        close(peerFd)
    }

    /// Starts accepting local `KFCLI1` connections on the dedicated CLI Unix domain socket.
    /// Returns a cancellation handle that closes the listener and unlinks the socket.
    static func listenForConnections(at path: String, bridge: MacCLIBridge) throws -> ListenerHandle {
        let dir = URL(fileURLWithPath: path).deletingLastPathComponent()
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        if let active = try? socket(at: path, listening: false) {
            close(active)
            throw CLIError.simple(.invalidRequest, "CLI socket already active")
        }
        unlink(path)
        let listener = try socket(at: path, listening: true)
        let handle = ListenerHandle(fd: listener, path: path)

        DispatchQueue.global(qos: .utility).async {
            let slots = DispatchSemaphore(value: 16)
            defer { handle.stop() }
            while true {
                let fd = Darwin.accept(listener, nil, nil)
                if fd < 0 {
                    if errno == EINTR { continue }
                    break
                }
                guard slots.wait(timeout: .now()) == .success else {
                    close(fd)
                    continue
                }
                configure(fd)
                DispatchQueue.global(qos: .userInitiated).async {
                    let connID = UUID()
                    defer {
                        close(fd)
                        Task { @MainActor in bridge.disconnect(connID) }
                        slots.signal()
                    }
                    runConnectionLoop(fd: fd, connID: connID, bridge: bridge)
                }
            }
        }

        return handle
    }

    private static func runConnectionLoop(fd: Int32, connID: UUID, bridge: MacCLIBridge) {
        let sem = DispatchSemaphore(value: 0)
        let task = Task {
            await serveConnection(fd: fd, connID: connID, bridge: bridge)
            sem.signal()
        }
        sem.wait()
        task.cancel()
    }

    private static func serveConnection(fd: Int32, connID: UUID, bridge: MacCLIBridge) async {
        // 1. Handshake frame (blocking read on utility thread via detached call).
        guard let helloData = try? await readFrameAsync(fd: fd),
              let helloObj = try? JSONSerialization.jsonObject(with: helloData) as? BrowserJSON
        else { return }

        guard var tunnel = try? CLITunnel(hello: helloObj),
              let helloReply = try? JSONSerialization.data(withJSONObject: tunnel.reply),
              (try? writeFrame(helloReply, to: fd)) != nil
        else {
            try? writeFrame(Data(#"{"v":1,"type":"error","error":"handshake_failed"}"#.utf8), to: fd)
            return
        }

        // 2. Encrypted RPC loop with two-phase `awaiting_approval` & EOF disconnect detection.
        while true {
            guard let rawFrame = try? await readFrameAsync(fd: fd),
                  let frameObj = try? JSONSerialization.jsonObject(with: rawFrame) as? BrowserJSON,
                  let plainData = try? tunnel.openData(frameObj)
            else { return }

            // Watch socket readability while waiting for human approval so Ctrl+C cancels prompt immediately.
            let watcher = DisconnectWatcher(fd: fd) {
                Task { @MainActor in bridge.cancelPending(for: connID) }
            }
            watcher.start()

            // Safe single-owner tunnel sealing closure for pending notification + final reply.
            let pendingBox = TunnelBox(tunnel: tunnel, fd: fd)
            let replyData = await bridge.handleDecryptedRequest(
                plainData,
                connectionID: connID,
                isConnected: { !hasEnded(fd) },
                notifyPending: { pendingData in
                    _ = pendingBox.sealAndSendData(pendingData)
                }
            )
            watcher.stop()

            let finalSent = pendingBox.sealAndSendData(replyData)
            tunnel = pendingBox.tunnel
            if !finalSent { return }
        }
    }

    /// Whether the other side has finished, as it does when the command is interrupted.
    fileprivate static func hasEnded(_ fd: Int32) -> Bool {
        var peekByte: UInt8 = 0
        let n = recv(fd, &peekByte, 1, MSG_PEEK | MSG_DONTWAIT)
        return n == 0 || (n < 0 && errno != EAGAIN && errno != EWOULDBLOCK)
    }

    private static func readFrameAsync(fd: Int32) async throws -> Data {
        try await withCheckedThrowingContinuation { cont in
            DispatchQueue.global(qos: .userInitiated).async {
                do {
                    cont.resume(returning: try readFrame(fd: fd))
                } catch {
                    cont.resume(throwing: error)
                }
            }
        }
    }

    final class ListenerHandle: @unchecked Sendable {
        private let lock = NSLock()
        private var fd: Int32
        private let path: String

        init(fd: Int32, path: String) {
            self.fd = fd
            self.path = path
        }

        func stop() {
            lock.lock()
            let current = fd
            fd = -1
            lock.unlock()
            if current >= 0 {
                close(current)
                unlink(path)
            }
        }
    }
}

/// Synchronized holder for `CLITunnel` during an in-flight RPC so an optional
/// `awaiting_approval` frame and the final reply strictly advance `sendSeq` in order.
private final class TunnelBox: @unchecked Sendable {
    private let lock = NSLock()
    var tunnel: CLITunnel
    private let fd: Int32

    init(tunnel: CLITunnel, fd: Int32) {
        self.tunnel = tunnel
        self.fd = fd
    }

    func sealAndSendData(_ payloadData: Data) -> Bool {
        lock.lock()
        defer { lock.unlock() }
        guard let wire = try? tunnel.sealData(payloadData) else { return false }
        return (try? CLISocket.writeFrame(wire, to: fd)) != nil
    }
}

/// Monitors a connected client fd with `DispatchSourceRead` while the host waits for
/// human Touch ID / Master Password approval; fires `onDisconnect` on EOF (`Ctrl+C`).
private final class DisconnectWatcher: @unchecked Sendable {
    private let fd: Int32
    private let onDisconnect: @Sendable () -> Void
    private var source: DispatchSourceRead?
    private let lock = NSLock()

    init(fd: Int32, onDisconnect: @escaping @Sendable () -> Void) {
        self.fd = fd
        self.onDisconnect = onDisconnect
    }

    func start() {
        let src = DispatchSource.makeReadSource(fileDescriptor: fd, queue: DispatchQueue.global(qos: .utility))
        src.setEventHandler { [weak self] in
            guard let self, CLISocket.hasEnded(self.fd) else { return }
            self.stop()
            self.onDisconnect()
        }
        lock.lock()
        source = src
        lock.unlock()
        src.resume()
    }

    func stop() {
        lock.lock()
        let src = source
        source = nil
        lock.unlock()
        src?.cancel()
    }
}
#endif
