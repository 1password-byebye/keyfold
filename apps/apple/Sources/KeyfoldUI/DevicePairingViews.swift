import KeyfoldCore
import Network
import SwiftUI

/// The receiver displays the pairing code. Only the device adding it has a code field.
struct ReceiveIdentityView: View {
    @ObservedObject var vault: VaultController
    @Environment(\.dismiss) private var dismiss
    @State private var attempt = 0
    @State private var starting = true
    @State private var startError: String?

    var body: some View {
        PairingPage(title: kfTr("auth.receivePairing")) {
            if starting {
                ProgressView("正在开启接收…").frame(maxWidth: .infinity)
            } else if let notice = vault.lastPairedNotice {
                DesignCallout(icon: "checkmark.shield", title: "配对成功", message: notice, tone: .ok)
                Text("解锁后，在「同步」中选择刚才的设备，取回密码和其他记录。")
                    .foregroundStyle(Indigo21.sub)
                IndigoPrimaryButton("前往解锁") { dismiss() }
            } else if let offer = vault.activePairingOffer, let code = vault.pairingCode,
                      let fingerprint = vault.activePairingFingerprint {
                Label("等待另一台设备连接", systemImage: "antenna.radiowaves.left.and.right")
                    .font(.title3.bold()).foregroundStyle(Indigo21.brand)
                Text("将两台设备连到同一局域网。在存有记录的设备上解锁 Keyfold，打开「同步」，选择下方代号。")
                    .foregroundStyle(Indigo21.sub)

                GroupedCard {
                    HStack {
                        Text("本机代号")
                        Spacer()
                        Text(String(offer.serviceName.suffix(8))).font(.title3.monospaced().bold())
                    }.padding(16)
                    InsetDivider()
                    PairingFingerprint(fingerprint: fingerprint)
                    InsetDivider()
                    VStack(spacing: 6) {
                        Text("一次性配对码").font(.subheadline).foregroundStyle(Indigo21.sub)
                        Text(code)
                            .font(.system(size: 34, weight: .bold, design: .monospaced))
                            .tracking(3).foregroundStyle(Indigo21.brand).privacySensitive()
                        HStack(spacing: 4) {
                            Text("剩余")
                            Text(Date(timeIntervalSince1970: TimeInterval(offer.expiresAtUnix)), style: .timer)
                                .monospacedDigit().fixedSize()
                        }
                        .font(.caption).foregroundStyle(Indigo21.sub)
                    }.padding(16)
                }
                Text("确认两台设备的 6 组指纹完全一致后，在存有记录的设备上输入配对码。本机无需输入。")
                    .font(.subheadline).foregroundStyle(Indigo21.sub)
                if let port = vault.lanListeningPort {
                    DisclosureGroup("另一台设备找不到本机？") {
                        Text("请检查两台设备的本地网络权限。也可以在另一台设备上打开「\(kfTr("sync.pairTabSend"))」，手动填写本机 IP 和端口 \(String(port))。")
                            .padding(.top, 6).foregroundStyle(Indigo21.sub)
                    }.font(.subheadline)
                }
            } else {
                DesignCallout(
                    icon: "exclamationmark.circle", title: "接收已停止",
                    message: startError ?? vault.lanServerError ?? vault.lastErrorMessage ?? "配对码已过期或验证失败，请重新生成。", tone: .pending
                )
                IndigoPrimaryButton("重新开启接收") { attempt += 1 }
            }
        }
        .task(id: attempt) {
            starting = true
            startError = nil
            defer { starting = false }
            do { _ = try await vault.startReceivingPairing() }
            catch { startError = error.localizedDescription }
        }
        .onDisappear { vault.cancelReceivingPairing() }
    }
}

/// Opened from an identity that already contains records.
struct AuthorizeDeviceView: View {
    @ObservedObject var vault: VaultController
    var initialPeer: DiscoveredBonjourPeer? = nil
    @Environment(\.dismiss) private var dismiss
    @StateObject private var browser = BonjourPeerLocator()
    @State private var selection: Selection?
    @State private var code = ""
    @State private var errorMessage: String?
    @State private var busy = false
    @State private var completedPeer: String?

    private struct Selection {
        let endpoint: NWEndpoint
        let offer: PairingOfferDTO
        let fingerprint: String
        let profileID: UUID
    }

    var body: some View {
        PairingPage(title: kfTr("sync.pairTabSend"), busy: busy) {
            if !vault.isUnlocked {
                DesignCallout(icon: "lock", title: "请先解锁要同步的身份", tone: .pending)
            } else if let completedPeer {
                DesignCallout(icon: "checkmark.shield", title: "已与「\(completedPeer)」配对",
                              message: "在「\(completedPeer)」上输入主密码解锁，再打开「同步」，选择本机并点「取回记录」。", tone: .ok)
                IndigoPrimaryButton("完成") { dismiss() }
            } else if let selection {
                Text("核对「\(selection.offer.receiverDeviceName)」上的 6 组指纹")
                    .font(.title3.bold())
                Text("设备代号 " + String(selection.offer.serviceName.suffix(8))).monospaced()
                GroupedCard { PairingFingerprint(fingerprint: selection.fingerprint) }
                Text("确认 6 组指纹一致后，输入另一台设备上显示的配对码，允许它同步「\(vault.activeProfile?.displayName ?? "")」。还需在那台设备上输入主密码才能取回记录。")
                    .foregroundStyle(Indigo21.sub)
                SecureField("8 位配对码", text: $code)
                    .font(.title3.monospaced())
                    .textFieldStyle(.roundedBorder)
                    #if os(iOS)
                    .keyboardType(.numberPad)
                    #endif
                IndigoPrimaryButton(kfTr("sync.pairConfirmSend"), isLoading: busy,
                                    disabled: code.utf8.count != 8 || !code.utf8.allSatisfy { (48...57).contains($0) }) {
                    Task { await authorize(selection) }
                }
                Button("指纹不一致，取消配对", role: .destructive) { dismiss() }
                    .frame(maxWidth: .infinity).disabled(busy)
            } else {
                Text("准备同步「\(vault.activeProfile?.displayName ?? "")」")
                    .font(.title3.bold())
                Text("让另一台设备连接同一局域网，打开 Keyfold，选择「\(kfTr("auth.receivePairing"))」。在下方选择它显示的代号。")
                    .foregroundStyle(Indigo21.sub)
                if busy {
                    ProgressView("正在连接…")
                } else if let error = browser.discoveryError {
                    DiscoveryFailure(message: error) { browser.startBrowsing() }
                } else if browser.pairingReceivers.isEmpty {
                    Label("正在查找等待接收的设备…", systemImage: "antenna.radiowaves.left.and.right")
                        .foregroundStyle(Indigo21.brand)
                } else {
                    PairingReceiversList(receivers: browser.pairingReceivers) { peer in
                        if let endpoint = peer.endpoint { Task { await connect(endpoint) } }
                    }
                }
                ManualLANConnection(actionTitle: kfTr("sync.pairFetchOffer")) { endpoint in
                    Task { await connect(endpoint) }
                }.disabled(busy)
            }
            if let errorMessage {
                Text(errorMessage).foregroundStyle(Indigo21.danger)
            }
        }
        .interactiveDismissDisabled(busy)
        .task {
            guard vault.isUnlocked else { return }
            browser.startBrowsing()
            if let endpoint = initialPeer?.endpoint { await connect(endpoint) }
        }
        .onDisappear {
            browser.stopBrowsing()
            code = ""
        }
        .onChange(of: vault.isUnlocked) { _, unlocked in
            if !unlocked { dismiss() }
        }
    }

    private func connect(_ endpoint: NWEndpoint) async {
        guard !busy, vault.isUnlocked, let id = vault.activeProfile?.id else { return }
        busy = true
        errorMessage = nil
        defer { busy = false }
        do {
            let (offer, fingerprint) = try await vault.fetchPeerPairingOffer(endpoint: endpoint)
            selection = Selection(endpoint: endpoint, offer: offer, fingerprint: fingerprint, profileID: id)
        } catch { errorMessage = error.localizedDescription }
    }

    private func authorize(_ target: Selection) async {
        guard !busy, vault.isUnlocked, vault.activeProfile?.id == target.profileID else { return }
        busy = true
        defer {
            busy = false
            code = ""
            selection = nil
        }
        do {
            completedPeer = try await vault.completeXWingPairingAsSender(
                offer: target.offer, code: code, endpoint: target.endpoint
            )
        } catch {
            errorMessage = "配对失败，请在另一台设备上重新开启接收。\(error.localizedDescription)"
        }
    }
}

private struct PairingPage<Content: View>: View {
    let title: String
    var busy = false
    @ViewBuilder let content: () -> Content
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 18) {
                HStack {
                    Text(title).font(.title2.bold())
                    Spacer()
                    IndigoRoundButton(systemImage: "xmark") { dismiss() }
                        .accessibilityLabel(kfTr("app.close"))
                        .disabled(busy)
                }
                content()
            }
            .foregroundStyle(Indigo21.ink)
            .padding(Indigo21.gutter)
            .frame(maxWidth: 560)
        }
        .frame(maxWidth: .infinity)
        .background(Indigo21.bg.ignoresSafeArea())
        #if os(macOS)
        .frame(width: 500, height: 590)
        #else
        .toolbar(.hidden, for: .navigationBar)
        #endif
    }
}

private struct PairingFingerprint: View {
    let fingerprint: String

    var body: some View {
        let groups = fingerprint.components(separatedBy: " · ")
        VStack(spacing: 8) {
            Text("安全指纹").font(.subheadline).foregroundStyle(Indigo21.sub)
            Text(groups.count == 6
                 ? groups.prefix(3).joined(separator: "  ") + "\n" + groups.suffix(3).joined(separator: "  ")
                 : fingerprint)
                .font(.system(size: 19, weight: .semibold, design: .monospaced))
                .lineSpacing(5).multilineTextAlignment(.center)
        }
        .frame(maxWidth: .infinity)
        .padding(16)
    }
}
