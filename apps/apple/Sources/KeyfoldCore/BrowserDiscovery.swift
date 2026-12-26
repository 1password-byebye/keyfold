#if os(macOS)
import Foundation
import Network

/// The sandboxed app cannot register a native host in a browser profile on
/// first launch. This transport carries the same encrypted KFNM1 frames,
/// exclusively on IPv4 loopback. An Origin is a filter, never a grant.
@MainActor
final class BrowserDiscovery {
    static let port = KeyfoldBuild.discoveryPort
    private let listener: NWListener
    private weak var bridge: MacBrowserBridge?
    private var peers: [UUID: NWConnection] = [:]
    private var deadlines: [UUID: Task<Void, Never>] = [:]
    private let limit = 1_048_576

    init(bridge: MacBrowserBridge, origins: Set<String>, port: UInt16 = port) throws {
        guard !origins.isEmpty, let endpoint = NWEndpoint.Port(rawValue: port) else {
            throw BrowserError.invalid_client
        }
        self.bridge = bridge
        let parameters = NWParameters.tcp
        parameters.requiredLocalEndpoint = .hostPort(host: .ipv4(.loopback), port: endpoint)
        parameters.requiredInterfaceType = .loopback
        let options = NWProtocolWebSocket.Options()
        options.maximumMessageSize = limit
        options.autoReplyPing = true
        let protocolName = "keyfold.kfnm1.v1"
        options.setClientRequestHandler(.main) { protocols, headers in
            let values = headers.filter { $0.name.lowercased() == "origin" }
            guard protocols == [protocolName], values.count == 1,
                  let origin = values.first?.value, origins.contains(origin)
            else { return .init(status: .reject, subprotocol: nil) }
            return .init(status: .accept, subprotocol: protocolName)
        }
        parameters.defaultProtocolStack.applicationProtocols.insert(options, at: 0)
        listener = try NWListener(using: parameters)
        listener.newConnectionHandler = { [weak self] peer in
            Task { @MainActor in
                guard let self else { peer.cancel(); return }
                self.accept(peer)
            }
        }
        listener.stateUpdateHandler = { [weak self] state in
            Task { @MainActor in
                guard let self else { return }
                switch state {
                case .ready:
                    self.bridge?.discoveryReady(true)
                case .failed, .cancelled:
                    self.bridge?.discoveryReady(false)
                default: break
                }
            }
        }
        listener.start(queue: .main)
    }

    func stop() {
        listener.cancel()
        for id in Array(peers.keys) { close(id) }
    }

    private func accept(_ peer: NWConnection) {
        guard case .hostPort(.ipv4(let address), _) = peer.endpoint, address.isLoopback,
              peers.count < 12 else { peer.cancel(); return }
        let id = UUID()
        peers[id] = peer
        peer.stateUpdateHandler = { [weak self] state in
            switch state {
            case .failed, .cancelled: Task { @MainActor in self?.close(id) }
            default: break
            }
        }
        peer.start(queue: .main)
        receive(id, timeout: 8)
    }

    private func close(_ id: UUID) {
        deadlines.removeValue(forKey: id)?.cancel()
        guard let peer = peers.removeValue(forKey: id) else { return }
        peer.cancel()
        bridge?.disconnect(id)
    }

    private func receive(_ id: UUID, timeout: Int) {
        guard let peer = peers[id] else { return }
        deadlines[id]?.cancel()
        deadlines[id] = Task { [weak self] in
            do { try await Task.sleep(for: .seconds(timeout)) } catch { return }
            self?.close(id)
        }
        peer.receiveMessage { [weak self] data, context, complete, error in
            let metadata = context?.protocolMetadata(definition: NWProtocolWebSocket.definition)
                as? NWProtocolWebSocket.Metadata
            let valid = complete && error == nil && metadata?.opcode == .text
            Task { @MainActor in
                guard let self, let peer = self.peers[id] else { return }
                guard valid, let data, data.count <= self.limit,
                      let response = try? self.bridge?.receive(data, from: id, requiresCode: true),
                      response.count <= self.limit else { self.close(id); return }
                let context = NWConnection.ContentContext(identifier: "KFNM1",
                    metadata: [NWProtocolWebSocket.Metadata(opcode: .text)])
                peer.send(content: response, contentContext: context, isComplete: true,
                          completion: .contentProcessed { [weak self] error in
                    Task { @MainActor in
                        if error != nil { self?.close(id) } else { self?.receive(id, timeout: 150) }
                    }
                })
            }
        }
    }
}
#endif
