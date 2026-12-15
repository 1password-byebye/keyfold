import KeyfoldCore
import Network
import SwiftUI

extension VaultController {
    /// Choose actions from the current vault's contents, never from a device role.
    var hasLocalRecords: Bool { !items.isEmpty || !conflicts.isEmpty || vaults.count > 1 }
}

/// One foreground browser, with distinct actions for paired peers and temporary receivers.
struct NearbyDevicesView: View {
    @ObservedObject var vault: VaultController
    let onReceiveIdentity: () -> Void
    @ObservedObject private var browser: BonjourPeerLocator
    @State private var addDevice: AddDevice?
    @State private var result: String?
    @State private var syncError: String?

    init(vault: VaultController, onReceiveIdentity: @escaping () -> Void) {
        self.vault = vault
        self.onReceiveIdentity = onReceiveIdentity
        browser = vault.lanBrowser
    }

    private struct AddDevice: Identifiable {
        let id = UUID()
        let receiver: DiscoveredBonjourPeer?
    }

    private var needsDiscovery: Bool { vault.hasLocalRecords || vault.hasLANPeers }

    var body: some View {
        let paired = vault.recognizedPeers(browser.discoveredPeers)
        let receivers = vault.hasLocalRecords ? browser.pairingReceivers : []
        GroupedCard {
            VStack(alignment: .leading, spacing: 14) {
                HStack {
                    Label("局域网", systemImage: "laptopcomputer.and.iphone")
                        .font(.headline)
                    Spacer()
                    if vault.hasLocalRecords {
                        Button {
                            addDevice = AddDevice(receiver: nil)
                        } label: {
                            Label(kfTr("sync.pairTabSend"), systemImage: "square.and.arrow.up")
                                .font(.subheadline.weight(.semibold))
                                .foregroundStyle(Indigo21.brand)
                        }
                        .buttonStyle(.plain)
                    }
                }

                if needsDiscovery, let error = browser.discoveryError ?? vault.lanServerError {
                    DiscoveryFailure(message: error) {
                        browser.startBrowsing()
                        Task { await vault.prepareForLANSync() }
                    }
                }

                if vault.hasLANPeers {
                    if let label = vault.lanDeviceLabel {
                        Text("本机标识 " + label).font(.caption.monospaced()).foregroundStyle(Indigo21.sub)
                    }
                    if browser.discoveryError == nil {
                        Text(kfTr(paired.isEmpty ? "sync.autoWaiting" : "sync.autoLAN"))
                            .font(.subheadline).foregroundStyle(Indigo21.sub)
                    }
                    ForEach(paired) { peer in
                        Button {
                            if let endpoint = peer.endpoint { Task { await sync(endpoint) } }
                        } label: {
                            HStack {
                                Image(systemName: "checkmark.shield.fill").foregroundStyle(Indigo21.ok)
                                VStack(alignment: .leading, spacing: 3) {
                                    Text(peer.displayName).font(.body.weight(.medium))
                                    if let failure = vault.lanSyncFailures[peer.id] {
                                        Text(failure).font(.caption).foregroundStyle(Indigo21.danger)
                                    } else if let date = vault.activeProfile?.trustedPeers
                                        .first(where: { $0.deviceIDHex == peer.id })?.lastVerifiedAt {
                                        Text("上次同步 \(date.formatted(date: .omitted, time: .standard))")
                                            .font(.caption).foregroundStyle(Indigo21.sub)
                                    }
                                }
                                Spacer()
                                Label(kfTr("sync.now"), systemImage: "arrow.triangle.2.circlepath")
                                    .font(.subheadline.bold()).foregroundStyle(Indigo21.brand)
                            }
                            .padding(12).background(Indigo21.tint, in: RoundedRectangle(cornerRadius: 12))
                            .contentShape(Rectangle())
                        }
                        .buttonStyle(.plain)
                        .disabled(vault.isSyncing)
                    }
                    if vault.isSyncing {
                        ProgressView("正在同步…")
                    } else if let result {
                        Text(result).font(.subheadline).foregroundStyle(Indigo21.ok)
                    } else if let syncError {
                        Text(syncError).font(.subheadline).foregroundStyle(Indigo21.danger)
                    }
                } else if !vault.hasLocalRecords {
                    Text("这个身份还没有记录").font(.body.weight(.semibold))
                    Text("记录在另一台设备上？先在本机开启接收，再到那台设备的「同步」页选择本机代号。")
                        .font(.subheadline).foregroundStyle(Indigo21.sub)
                    IndigoPrimaryButton(kfTr("auth.receivePairing"), systemImage: "square.and.arrow.down",
                                        action: onReceiveIdentity)
                } else if receivers.isEmpty {
                    Text("还没有配对的设备")
                        .font(.body.weight(.semibold))
                    Text("在另一台设备上选择「\(kfTr("auth.receivePairing"))」。连上同一局域网后，它的代号会自动出现在这里。")
                        .font(.subheadline).foregroundStyle(Indigo21.sub)
                }

                if !receivers.isEmpty {
                    PairingReceiversList(receivers: receivers) { peer in
                        addDevice = AddDevice(receiver: peer)
                    }
                }

                if vault.hasLANPeers {
                    ManualLANConnection(actionTitle: kfTr("sync.now"), localPort: vault.lanListeningPort) { endpoint in
                        Task { await sync(endpoint) }
                    }.disabled(vault.isSyncing)
                }
            }
            .padding(16)
            .frame(maxWidth: .infinity, alignment: .leading)
            .foregroundStyle(Indigo21.ink)
        }
        .task(id: needsDiscovery) {
            if needsDiscovery { browser.startBrowsing() }
            else { browser.stopBrowsing() }
        }
        .onDisappear { if !vault.hasLANPeers { browser.stopBrowsing() } }
        .onChange(of: vault.isSyncing) { _, syncing in
            if syncing {
                syncError = nil
                result = nil
            }
        }
        .sheet(item: $addDevice) { request in
            AuthorizeDeviceView(vault: vault, initialPeer: request.receiver)
        }
    }

    private func sync(_ endpoint: NWEndpoint) async {
        guard !vault.isSyncing else { return }
        result = nil
        syncError = nil
        do {
            let summary = try await vault.syncWithLANPeer(endpoint: endpoint)
            if summary.checkpointVerified {
                result = "同步完成 · 上传 \(summary.uploadedCount) 条，下载 \(summary.downloadedCount) 条"
            } else if summary.peerLockedDelivered {
                // The other device is locked. It holds the same ciphertext and verifies it on unlock.
                result = kfTr("sync.state.peerDelivered")
            } else {
                syncError = "两端版本尚未一致，请再次同步。"
            }
        } catch { syncError = error.localizedDescription }
    }
}

struct PairingReceiversList: View {
    let receivers: [DiscoveredBonjourPeer]
    let select: (DiscoveredBonjourPeer) -> Void

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text("选择另一台设备上显示的代号")
                .font(.subheadline).foregroundStyle(Indigo21.sub)
            ForEach(receivers) { peer in
                Button { select(peer) } label: {
                    HStack {
                        Image(systemName: "dot.radiowaves.left.and.right")
                        Text(String(peer.displayName.suffix(8))).font(.body.monospaced().bold())
                        Spacer()
                        Text("核对两台设备上的字符").font(.subheadline.weight(.medium))
                        Image(systemName: "chevron.right").font(.caption.bold())
                    }
                    .foregroundStyle(Indigo21.brand)
                    .padding(12).background(Indigo21.tint, in: RoundedRectangle(cornerRadius: 12))
                    .contentShape(Rectangle())
                }.buttonStyle(.plain)
            }
        }
    }
}

struct DiscoveryFailure: View {
    let message: String
    let retry: () -> Void

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            DesignCallout(icon: "wifi.exclamationmark", title: "局域网连接暂不可用",
                          message: "请检查网络和系统设置中的「本地网络」权限。\n\(message)", tone: .pending)
            Button("重新查找", action: retry)
        }
    }
}

struct ManualLANConnection: View {
    let actionTitle: String
    var localPort: UInt16? = nil
    let connect: (NWEndpoint) -> Void
    @State private var address = ""
    @State private var port = ""

    private var endpoint: NWEndpoint? {
        let host = address.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !host.isEmpty, let number = UInt16(port.trimmingCharacters(in: .whitespacesAndNewlines)),
              number > 0, let port = NWEndpoint.Port(rawValue: number) else { return nil }
        return .hostPort(host: NWEndpoint.Host(host), port: port)
    }

    var body: some View {
        DisclosureGroup("找不到设备？手动连接") {
            VStack(alignment: .leading, spacing: 10) {
                if let localPort {
                    Text("本机端口 \(String(localPort))，供另一台设备手动连接").foregroundStyle(Indigo21.sub)
                }
                HStack {
                    TextField("另一台设备的 IP 或主机名", text: $address)
                        #if os(iOS)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                        #endif
                    TextField("端口", text: $port)
                        .frame(width: 86)
                        #if os(iOS)
                        .keyboardType(.numberPad)
                        #endif
                }.textFieldStyle(.roundedBorder)
                Button(actionTitle) { if let endpoint { connect(endpoint) } }
                    .buttonStyle(.borderedProminent).tint(Indigo21.action)
                    .disabled(endpoint == nil)
            }.padding(.top, 8)
        }.font(.subheadline)
    }
}
