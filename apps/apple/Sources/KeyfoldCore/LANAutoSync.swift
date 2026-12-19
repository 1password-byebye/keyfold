import Foundation
import Network

/// One outbound transfer at a time for the currently unlocked identity.
/// Only the locator's paired results and authenticated, session-local addresses enter this queue.
@MainActor
final class LANAutoSync {
    private weak var vault: VaultController?
    private var endpoints: [String: NWEndpoint] = [:]
    private var due: [String: ContinuousClock.Instant] = [:]
    private var failures: [String: Int] = [:]
    private var timer: Task<Void, Never>?
    private var transfer: Task<Void, Never>?
    private var enabled = false

    init(vault: VaultController) {
        self.vault = vault
    }

    func update(_ peers: [DiscoveredBonjourPeer], localID: String) {
        enabled = true
        var next = endpoints.filter {
            if case .hostPort = $0.value { return true }
            return false
        }
        for peer in peers { next[peer.id] = peer.endpoint }
        for id in endpoints.keys where next[id] == nil { clearPending(id) }
        for (id, endpoint) in next where endpoints[id] != endpoint {
            // Give one side the first turn. A matching inbound checkpoint cancels the
            // other side's delayed attempt, even if only one side can browse.
            due[id] = .now + .milliseconds(localID < id ? 150 : 1_200)
            failures[id] = nil
        }
        endpoints = next
        schedule()
    }

    func remember(_ endpoint: NWEndpoint, for id: String, afterPairing: Bool = false) {
        guard case .hostPort = endpoint else { return }
        endpoints[id] = endpoint
        if afterPairing {
            due[id] = .now + .seconds(2)
            schedule()
        }
    }

    func changed(except source: String? = nil) {
        for id in endpoints.keys where id != source {
            due[id] = .now + .milliseconds(400)
            failures[id] = nil
        }
        schedule()
    }

    func clearPending(_ id: String) {
        due[id] = nil
        failures[id] = nil
        if vault?.lanSyncFailures[id] != nil { vault?.lanSyncFailures[id] = nil }
    }

    func stop() {
        enabled = false
        timer?.cancel()
        transfer?.cancel()
        transfer = nil
        endpoints.removeAll()
        due.removeAll()
        failures.removeAll()
        vault?.lanSyncFailures.removeAll()
    }

    func schedule() {
        timer?.cancel()
        guard enabled, transfer == nil, vault?.isSyncing == false,
              let deadline = due.values.min() else { return }
        timer = Task { [weak self] in
            do { try await Task.sleep(until: deadline, clock: .continuous) }
            catch { return }
            self?.startNext()
        }
    }

    private func startNext() {
        guard let vault, !vault.isSyncing, let id = due.min(by: { $0.value < $1.value })?.key,
              let address = endpoints[id] else { return }
        due[id] = nil
        transfer = Task { [weak self] in
            guard let self, !Task.isCancelled else { return }
            defer {
                if !Task.isCancelled {
                    transfer = nil
                    schedule()
                }
            }
            do {
                let result = try await vault.syncWithLANPeer(endpoint: address, expectedDeviceID: id)
                guard !result.checkpointVerified, !result.peerLockedDelivered, result.missingParentHex == nil else { return }
                retry(id, address, message: "两端仍有更改，稍后自动重试。")
            } catch VaultActionError.importInProgress {
                // Postponed by the vault: the end of the import schedules every peer again.
            } catch LANPeerError.fingerprintMismatch {
                if !Task.isCancelled, endpoints[id] == address {
                    vault.lanSyncFailures[id] = "无法核验设备身份，请检查两端解锁的身份。"
                }
            } catch {
                retry(id, address, message: "连接中断，稍后自动重试。")
            }
        }
    }

    private func retry(_ id: String, _ address: NWEndpoint, message: String) {
        guard !Task.isCancelled, endpoints[id] == address, due[id] == nil else { return }
        let delays = [2, 5, 15, 60]
        let index = min(failures[id] ?? 0, delays.count - 1)
        failures[id] = index + 1
        due[id] = .now + .seconds(delays[index])
        vault?.lanSyncFailures[id] = message
    }
}
