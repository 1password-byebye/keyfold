import KeyfoldCore
import SwiftUI
import Network

/// Sync Overview Tab matching `docs/design/ios/flows.js` (`screens.sync`) with Indigo 21
/// tilted device artwork (`SyncDeviceArtView`), P2P Direct, Face-to-Face Pairing, and Synology Hub flows.
public struct SyncHubView: View {
    @ObservedObject var vault: VaultController
    let onAddNewIdentity: () -> Void

    @StateObject private var bonjour = BonjourPeerLocator()
    @State private var showIdentitySwitcher: Bool = false

    public init(vault: VaultController, onAddNewIdentity: @escaping () -> Void) {
        self.vault = vault
        self.onAddNewIdentity = onAddNewIdentity
    }

    public var body: some View {
        NavigationStack {
            ZStack {
                Indigo21.bg.ignoresSafeArea()

                ScrollView {
                    VStack(alignment: .leading, spacing: 0) {
                        // Top bar
                        HStack {
                            if let profile = vault.activeProfile {
                                IdentityCapsuleButton(profile: profile) { showIdentitySwitcher = true }
                            }
                            Spacer()
                            IndigoRoundButton(systemImage: "lock") { vault.lockCurrentSession() }
                        }
                        .padding(.top, 4)

                        Text("同步")
                            .font(.system(size: 34, weight: .bold))
                            .tracking(-0.9)
                            .foregroundStyle(Indigo21.ink)
                            .padding(.top, 16)
                            .padding(.bottom, 8)

                        if let profile = vault.activeProfile {
                            SyncDeviceArtView(isServerTarget: profile.trustedPeers.isEmpty && profile.synologyHub != nil)
                                .frame(maxWidth: .infinity)
                                .padding(.bottom, 6)

                            statusCallout(for: profile)

                            Text("同步方式")
                                .font(.system(size: 19, weight: .semibold))
                                .foregroundStyle(Indigo21.ink)
                                .padding(.top, 22)
                                .padding(.bottom, 12)

                            GroupedCard {
                                NavigationLink {
                                    PeerDirectSyncView(vault: vault, bonjour: bonjour)
                                } label: {
                                    syncRow(
                                        icon: "laptopcomputer",
                                        title: "设备直连",
                                        subtitle: profile.trustedPeers.isEmpty ? "暂无已配对设备" : "已配对 \(profile.trustedPeers.count) 台设备"
                                    )
                                }
                                .buttonStyle(.plain)

                                InsetDivider(leading: 62)

                                NavigationLink {
                                    if profile.synologyHub?.isApprovedByDSM == true {
                                        SynologySyncView(vault: vault)
                                    } else {
                                        SynologyBindView(vault: vault)
                                    }
                                } label: {
                                    syncRow(
                                        icon: "server.rack",
                                        title: "群晖自建中心",
                                        subtitle: profile.synologyHub?.isApprovedByDSM == true
                                            ? (profile.synologyHub?.hostDisplay ?? "")
                                            : "未绑定"
                                    )
                                }
                                .buttonStyle(.plain)
                            }

                            Text("两种方式可交替使用，仅同步当前身份的加密数据。")
                                .font(.system(size: 14))
                                .foregroundStyle(Indigo21.sub)
                                .padding(.horizontal, 6)
                                .padding(.top, 10)

                            if profile.missingParentHex != nil {
                                NavigationLink {
                                    HistoryGapDetailView(vault: vault, bonjour: bonjour)
                                } label: {
                                    Text("查看详情")
                                        .font(.system(size: 17, weight: .semibold))
                                        .foregroundStyle(Indigo21.brand)
                                        .frame(maxWidth: .infinity, minHeight: 54)
                                        .background(Indigo21.tint, in: Capsule())
                                }
                                .buttonStyle(.plain)
                                .padding(.top, 18)
                            } else if profile.hasConflict {
                                NavigationLink {
                                    ConflictDetailView(vault: vault)
                                } label: {
                                    Text("查看详情")
                                        .font(.system(size: 17, weight: .semibold))
                                        .foregroundStyle(Indigo21.brand)
                                        .frame(maxWidth: .infinity, minHeight: 54)
                                        .background(Indigo21.tint, in: Capsule())
                                }
                                .buttonStyle(.plain)
                                .padding(.top, 18)
                            } else {
                                NavigationLink {
                                    FaceToFacePairingView(vault: vault)
                                } label: {
                                    HStack(spacing: 8) {
                                        Image(systemName: "plus")
                                        Text("配对新设备")
                                    }
                                    .font(.system(size: 17, weight: .semibold))
                                    .foregroundStyle(Indigo21.brand)
                                    .frame(maxWidth: .infinity, minHeight: 54)
                                    .background(Indigo21.tint, in: Capsule())
                                }
                                .buttonStyle(.plain)
                                .padding(.top, 18)
                            }
                        }
                    }
                    .padding(.horizontal, Indigo21.gutter)
                    .padding(.bottom, 114)
                }
            }
            #if os(iOS)
            .toolbar(.hidden, for: .navigationBar)
            #endif
            .sheet(isPresented: $showIdentitySwitcher) {
                IdentitySwitcherSheet(
                    vault: vault,
                    isFromUnlockScreen: false,
                    onAddNewIdentity: {
                        showIdentitySwitcher = false
                        onAddNewIdentity()
                    }
                )
                .presentationDetents([.medium, .large])
                .presentationDragIndicator(.visible)
            }
        }
    }

    private func syncRow(icon: String, title: String, subtitle: String) -> some View {
        HStack(spacing: 12) {
            Image(systemName: icon)
                .font(.system(size: 16, weight: .medium))
                .foregroundStyle(Indigo21.brand)
                .frame(width: 34, height: 34)
                .background(Indigo21.tint, in: RoundedRectangle(cornerRadius: 11, style: .continuous))
            VStack(alignment: .leading, spacing: 3) {
                Text(title).font(.system(size: 16, weight: .medium)).foregroundStyle(Indigo21.ink)
                Text(subtitle).font(.system(size: 13.5)).foregroundStyle(Indigo21.sub)
            }
            Spacer()
            Image(systemName: "chevron.right")
                .font(.system(size: 12, weight: .bold))
                .foregroundStyle(Indigo21.hint)
        }
        .padding(.horizontal, 16)
        .frame(minHeight: 62)
        .contentShape(Rectangle())
    }

    @ViewBuilder
    private func statusCallout(for profile: IdentityProfile) -> some View {
        switch profile.honestSyncState {
        case .hubUnverified:
            DesignCallout(icon: "cloud", title: "群晖已同步 · 未独立核验", message: "与另一台可信设备直连，核对是否缺少更改。", tone: .pending)
        case .p2pVerified(let peer, _):
            DesignCallout(icon: "checkmark.shield", title: "已与 \(peer) 直连核验", message: "上次直连时，两台设备的版本记录一致。", tone: .ok)
        case .localOnly:
            DesignCallout(icon: "iphone", title: "仅保存在本机", message: "可随时配对附近的设备，或绑定自建中心。", tone: .neutral)
        case .queued:
            DesignCallout(icon: "arrow.triangle.2.circlepath", title: "本机有更改待同步", message: "请连接可信设备，或将更改上传到群晖。", tone: .pending)
        case .hubOffline:
            DesignCallout(icon: "cloud", title: "群晖离线 · 已保存到本机", message: "待网络恢复后，可再次发起群晖同步。", tone: .pending)
        case .historyGapPaused:
            DesignCallout(icon: "exclamationmark.triangle", title: "历史记录不完整 · 同步已暂停", message: "保留本机副本。请先与可信设备核对缺失的版本。", tone: .danger)
        case .concurrentConflict:
            DesignCallout(icon: "exclamationmark.triangle", title: "存在冲突 · 两个版本均已保留", message: "两台设备都修改了同一条记录，需手动合并。", tone: .danger)
        }
    }
}

public struct PeerDirectSyncView: View {
    @ObservedObject var vault: VaultController
    @ObservedObject var bonjour: BonjourPeerLocator
    @Environment(\.dismiss) private var dismiss
    @State private var showPeerOptions: Bool = false
    @State private var manualHost: String = ""
    @State private var manualPort: String = ""
    @State private var statusBanner: String?

    public init(vault: VaultController, bonjour: BonjourPeerLocator) {
        self.vault = vault
        self.bonjour = bonjour
    }

    public var body: some View {
        ZStack(alignment: .bottom) {
            Indigo21.bg.ignoresSafeArea()

            ScrollView {
                VStack(alignment: .leading, spacing: 16) {
                    HStack {
                        IndigoRoundButton(systemImage: "chevron.left") { dismiss() }
                        Spacer()
                        Text("设备直连").font(.system(size: 17, weight: .semibold)).foregroundStyle(Indigo21.ink)
                        Spacer()
                        IndigoRoundButton(systemImage: "ellipsis") { showPeerOptions = true }
                    }
                    .padding(.top, 6)

                    SyncDeviceArtView(isServerTarget: false)
                        .frame(maxWidth: .infinity)

                    VStack(alignment: .leading, spacing: 6) {
                        Text("附近的设备").font(.system(size: 28, weight: .bold)).foregroundStyle(Indigo21.ink)
                        Text("请在两台设备上打开 Keyfold 并连接同一局域网。底层使用 Rust KFS1 帧协议传输同一份不可变密文。")
                            .font(.system(size: 15.5))
                            .foregroundStyle(Indigo21.sub)
                    }

                    if let port = vault.lanListeningPort {
                        DesignCallout(
                            icon: "antenna.radiowaves.left.and.right",
                            title: "本机直连服务已就绪（端口 \(port)）",
                            message: "双方解锁并打开同步页后，会自动识别已配对设备。",
                            tone: .ok
                        )
                    }

                    if let code = vault.lanDeviceLabel { Text("本机标识 " + code).font(.caption.monospaced()) }
                    if let profile = vault.activeProfile {
                        let available = vault.recognizedPeers(bonjour.discoveredPeers)
                        if !available.isEmpty {
                            Text("附近已配对的设备").font(.system(size: 17, weight: .semibold)).foregroundStyle(Indigo21.ink)
                            GroupedCard {
                                ForEach(Array(available.enumerated()), id: \.element.id) { idx, peer in
                                    if idx > 0 { InsetDivider(leading: 60) }
                                    Button {
                                        Task {
                                            do {
                                                let sum = try await vault.syncWithLANPeer(
                                                    endpoint: peer.endpoint
                                                )
                                                showBanner(sum.checkpointVerified ? "直连核验通过，上传 \(sum.uploadedCount)，下载 \(sum.downloadedCount)" : "检查点未一致，请重新同步")
                                            } catch {
                                                showBanner(error.localizedDescription)
                                            }
                                        }
                                    } label: {
                                        HStack(spacing: 12) {
                                            Image(systemName: "laptopcomputer")
                                                .foregroundStyle(Indigo21.brand)
                                                .frame(width: 34, height: 34)
                                                .background(Indigo21.tint, in: RoundedRectangle(cornerRadius: 11))
                                            VStack(alignment: .leading, spacing: 2) {
                                                Text(peer.displayName).font(.system(size: 16, weight: .semibold)).foregroundStyle(Indigo21.ink)
                                                Text("Bonjour 在线 · 点击立即直连核验").font(.system(size: 13)).foregroundStyle(Indigo21.sub)
                                            }
                                            Spacer()
                                            Image(systemName: "arrow.triangle.2.circlepath")
                                                .foregroundStyle(Indigo21.brand)
                                        }
                                        .padding(.horizontal, 16).frame(minHeight: 60)
                                        .contentShape(Rectangle())
                                    }
                                    .buttonStyle(.plain)
                                }
                            }
                        }

                        Text("手动指定局域网地址直连").font(.system(size: 17, weight: .semibold)).foregroundStyle(Indigo21.ink)
                        GroupedCard {
                            HStack(spacing: 10) {
                                TextField("IP 或主机名 (如 127.0.0.1)", text: $manualHost)
                                    .font(.system(size: 15, design: .monospaced))
                                    #if os(iOS)
                                    .textInputAutocapitalization(.never)
                                    .autocorrectionDisabled()
                                    #endif
                                Divider().frame(height: 22)
                                TextField("端口", text: $manualPort)
                                    .font(.system(size: 15, design: .monospaced))
                                    .frame(width: 76)
                                    #if os(iOS)
                                    .keyboardType(.numberPad)
                                    #endif
                            }
                            .padding(.horizontal, 16)
                            .frame(minHeight: 54)
                        }

                        Text("同步摘要").font(.system(size: 17, weight: .semibold)).foregroundStyle(Indigo21.ink)
                        GroupedCard {
                            kvRow("本机待发送", "\(profile.pendingPeerCount) 个版本")
                            InsetDivider()
                            kvRow("未合并冲突", "\(vault.conflicts.count) 处")
                            InsetDivider()
                            kvRow("上次直连", profile.lastPeerVerifiedAt != nil ? "已核验" : "尚未直连")
                        }

                        if !vault.syncActivityLog.isEmpty {
                            VStack(alignment: .leading, spacing: 4) {
                                ForEach(vault.syncActivityLog, id: \.self) { line in
                                    Text(line).font(.system(size: 12, design: .monospaced)).foregroundStyle(Indigo21.sub)
                                }
                            }
                            .padding(14)
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .background(Indigo21.card, in: RoundedRectangle(cornerRadius: 16))
                        }

                        IndigoPrimaryButton("开始直连同步", systemImage: "arrow.triangle.2.circlepath", isLoading: vault.isSyncing) {
                            Task {
                                if let p = UInt16(manualPort.trimmingCharacters(in: .whitespacesAndNewlines)),
                                   !manualHost.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                                    do {
                                        let sum = try await vault.syncWithLANPeer(
                                            host: manualHost.trimmingCharacters(in: .whitespacesAndNewlines),
                                            port: p
                                        )
                                        showBanner(sum.checkpointVerified ? "直连核验通过，上传 \(sum.uploadedCount)，下载 \(sum.downloadedCount)" : "检查点未一致，请重新同步")
                                    } catch {
                                        showBanner(error.localizedDescription)
                                    }
                                } else if available.count == 1, let firstPeer = available.first {
                                    do {
                                        let sum = try await vault.syncWithLANPeer(
                                            endpoint: firstPeer.endpoint
                                        )
                                        showBanner(sum.checkpointVerified ? "直连核验通过，上传 \(sum.uploadedCount)，下载 \(sum.downloadedCount)" : "检查点未一致，请重新同步")
                                    } catch {
                                        showBanner(error.localizedDescription)
                                    }
                                } else {
                                    showBanner("请选择一台已配对的设备，或填写对端地址和端口")
                                }
                            }
                        }
                        .padding(.top, 8)

                        NavigationLink {
                            FaceToFacePairingView(vault: vault)
                        } label: {
                            Text("面对面配对新设备（X-Wing 抗量子）")
                                .font(.system(size: 16, weight: .semibold))
                                .foregroundStyle(Indigo21.brand)
                                .frame(maxWidth: .infinity, minHeight: 44)
                        }
                        .buttonStyle(.plain)
                    }
                }
                .padding(.horizontal, Indigo21.gutter)
                .padding(.bottom, 110)
            }

            if let statusBanner {
                DesignToastBanner(statusBanner).padding(.bottom, 92)
            }
        }
        #if os(iOS)
        .toolbar(.hidden, for: .navigationBar)
        #endif
        .onAppear {
            bonjour.startBrowsing()
            Task { _ = try? await vault.startLANServer() }
        }
        .onDisappear { bonjour.stopBrowsing() }
        .confirmationDialog("设备直连情景", isPresented: $showPeerOptions, titleVisibility: .visible) {
            Button("生成真实双分支加密冲突（用于验收合并）", role: .destructive) {
                vault.triggerConcurrentConflictDemo()
                showBanner("已写入真实双分支密文冲突，请在冲突详情中合并")
            }
            Button("取消", role: .cancel) {}
        }
    }

    private func kvRow(_ k: String, _ v: String) -> some View {
        HStack {
            Text(k).font(.system(size: 15)).foregroundStyle(Indigo21.sub)
            Spacer()
            Text(v).font(.system(size: 15)).foregroundStyle(Indigo21.ink)
        }
        .padding(.horizontal, 16).frame(minHeight: 54)
    }

    private func showBanner(_ msg: String) {
        withAnimation { statusBanner = msg }
        Task {
            try? await Task.sleep(for: .seconds(3.0))
            withAnimation { if statusBanner == msg { statusBanner = nil } }
        }
    }
}

/// Face-to-Face Pairing with REAL Rust X-Wing HPKE (`ML-KEM-768 + X25519`) over LAN `KFS1` wire frames.
public struct FaceToFacePairingView: View {
    @ObservedObject var vault: VaultController
    @Environment(\.dismiss) private var dismiss

    @State private var senderMode: Bool = false
    @State private var stage: PairingStage = .setup
    @State private var targetHost: String = ""
    @State private var targetPort: String = ""
    @StateObject private var pairingBrowser = BonjourPeerLocator()
    @State private var selectedEndpoint: NWEndpoint?
    @State private var confirmationCode = ""
    @State private var fetchedOffer: PairingOfferDTO?
    @State private var sessionFingerprint: String = "正在生成 X-Wing 会话指纹…"
    @State private var statusMessage: String?
    @State private var isBusy: Bool = false

    private enum PairingStage {
        case setup, fingerprint, mismatch
    }

    public init(vault: VaultController) {
        self.vault = vault
    }

    public var body: some View {
        ZStack(alignment: .bottom) {
            Indigo21.bg.ignoresSafeArea()

            ScrollView {
                VStack(alignment: .leading, spacing: 18) {
                    HStack {
                        IndigoRoundButton(systemImage: "chevron.left") {
                            if stage == .setup { dismiss() } else { stage = .setup }
                        }
                        Spacer()
                        Text(stage == .setup ? "面对面配对" : "确认配对")
                            .font(.system(size: 17, weight: .semibold))
                            .foregroundStyle(Indigo21.ink)
                        Spacer()
                        Color.clear.frame(width: 44, height: 44)
                    }
                    .padding(.top, 6)

                    if stage == .setup {
                        setupStageView
                    } else if stage == .fingerprint {
                        fingerprintStageView
                    } else {
                        mismatchStageView
                    }
                }
                .padding(.horizontal, Indigo21.gutter)
                .padding(.bottom, 108)
            }

            if let statusMessage {
                DesignToastBanner(statusMessage).padding(.bottom, 92)
            }
        }
        #if os(iOS)
        .toolbar(.hidden, for: .navigationBar)
        #endif
        .onAppear {
            pairingBrowser.startBrowsing()
            senderMode = vault.isUnlocked
            if !senderMode {
                Task { await openReceiverWindow() }
            }
        }
        .onDisappear {
            pairingBrowser.stopBrowsing()
            vault.cancelReceivingPairing()
        }
    }

    private var setupStageView: some View {
        VStack(spacing: 18) {
            HStack(spacing: 0) {
                segBtn("新设备（等待接收）", active: !senderMode) {
                    senderMode = false
                    Task { await openReceiverWindow() }
                }
                segBtn("旧设备（发送身份）", active: senderMode) {
                    senderMode = true
                    vault.cancelReceivingPairing()
                }
            }
            .padding(3)
            .background(Indigo21.tray, in: RoundedRectangle(cornerRadius: 13, style: .continuous))

            if !senderMode {
                VStack(spacing: 14) {
                    ZStack {
                        RoundedRectangle(cornerRadius: 25, style: .continuous)
                            .fill(.white)
                            .shadow(color: Color.black.opacity(0.06), radius: 12, y: 4)
                        Image(systemName: "antenna.radiowaves.left.and.right")
                            .resizable()
                            .scaledToFit()
                            .foregroundStyle(Color(hex: "#121E40"))
                            .padding(22)
                    }
                    .frame(width: 196, height: 196)

                    Text("等待旧设备连接配对")
                        .font(.system(size: 19, weight: .semibold))
                        .foregroundStyle(Indigo21.ink)

                    if let port = vault.lanListeningPort {
                        GroupedCard {
                            HStack {
                                Text("本机接收端口").font(.system(size: 14.5)).foregroundStyle(Indigo21.sub)
                                Spacer()
                                Text("\(port)").font(.system(size: 16, weight: .bold, design: .monospaced)).foregroundStyle(Indigo21.brand)
                            }
                            .padding(.horizontal, 16).frame(minHeight: 50)
                        }
                    }

                    if let offer = vault.activePairingOffer, let code = vault.pairingCode {
                        Text("设备代号 " + String(offer.serviceName.suffix(8))).monospaced()
                        Text("一次性配对码 " + code).font(.title3.bold()).monospacedDigit().privacySensitive()
                        Text("仅在自己的旧设备上输入。配对码 3 分钟内有效。").font(.caption)
                    }
                    if vault.activePairingOffer == nil && vault.lastPairedNotice == nil {
                        Button("重新生成配对码") { Task { await openReceiverWindow() } }
                    }
                    Text(formatFingerprint(vault.activePairingFingerprint ?? ""))
                        .font(.system(size: 20, weight: .semibold, design: .monospaced))
                        .lineSpacing(8)
                        .foregroundStyle(Indigo21.brand)
                        .multilineTextAlignment(.center)
                        .frame(maxWidth: .infinity)
                        .padding(.vertical, 18)
                        .background(Indigo21.card, in: RoundedRectangle(cornerRadius: 20, style: .continuous))

                    if let notice = vault.lastPairedNotice {
                        DesignCallout(icon: "checkmark.shield", title: "已收到配对身份", message: notice, tone: .ok)
                        IndigoPrimaryButton("前往输入主密码解锁") { dismiss() }
                    } else {
                        Text("旧设备连接后会显示相同 6 组 X-Wing 会话指纹，核对一致后密钥才会经后量子 HPKE 发来。")
                            .font(.system(size: 13.5))
                            .foregroundStyle(Indigo21.sub)
                            .multilineTextAlignment(.center)
                    }
                }
            } else {
                VStack(alignment: .leading, spacing: 14) {
                    Text("按新设备显示的代号选择，核对指纹后输入配对码。也可手动填写地址。")
                        .font(.system(size: 15))
                        .foregroundStyle(Indigo21.sub)
                    ForEach(pairingBrowser.discoveredPeers.filter { $0.displayName.hasPrefix("kf-pair-") && $0.displayName.count == 16 }) { peer in
                        Button("连接设备 " + String(peer.displayName.suffix(8))) {
                            Task { await fetchRemoteOffer(endpoint: peer.endpoint) }
                        }.disabled(isBusy || !vault.isUnlocked)
                    }

                    GroupedCard {
                        VStack(alignment: .leading, spacing: 4) {
                            Text("新设备 IP / 主机名").font(.system(size: 13)).foregroundStyle(Indigo21.sub)
                            TextField("127.0.0.1 或局域网 IP", text: $targetHost)
                                .font(.system(size: 16, design: .monospaced))
                                #if os(iOS)
                                .textInputAutocapitalization(.never)
                                .autocorrectionDisabled()
                                #endif
                        }
                        .padding(.horizontal, 16).padding(.vertical, 12)
                        InsetDivider()
                        VStack(alignment: .leading, spacing: 4) {
                            Text("新设备配对端口").font(.system(size: 13)).foregroundStyle(Indigo21.sub)
                            TextField("例如 54321", text: $targetPort)
                                .font(.system(size: 16, design: .monospaced))
                                #if os(iOS)
                                .keyboardType(.numberPad)
                                #endif
                        }
                        .padding(.horizontal, 16).padding(.vertical, 12)
                    }

                    DesignCallout(
                        icon: "checkmark.shield",
                        title: "单次 X-Wing HPKE 封装",
                        message: "加密传输当前身份的 Secret Key、密钥信封和两台设备的配对密钥。主密码留在本机。",
                        tone: .brand
                    )

                    IndigoPrimaryButton("连接并核对会话指纹", isLoading: isBusy, disabled: targetHost.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty || (UInt16(targetPort) ?? 0) == 0 || !vault.isUnlocked) {
                        Task { await fetchRemoteOffer() }
                    }
                }
            }
        }
    }

    private var fingerprintStageView: some View {
        VStack(alignment: .leading, spacing: 18) {
            SyncDeviceArtView(isServerTarget: false).frame(maxWidth: .infinity)

            VStack(alignment: .leading, spacing: 6) {
                Text("核对会话指纹").font(.system(size: 28, weight: .bold)).foregroundStyle(Indigo21.ink)
                Text("请对照「\(fetchedOffer?.receiverDeviceName ?? "新设备")」屏幕，逐组核对全部 6 组字符。")
                    .font(.system(size: 16)).foregroundStyle(Indigo21.sub)
            }

            Text(formatFingerprint(sessionFingerprint))
                .font(.system(size: 22, weight: .semibold, design: .monospaced))
                .lineSpacing(10)
                .foregroundStyle(Indigo21.brand)
                .multilineTextAlignment(.center)
                .frame(maxWidth: .infinity)
                .padding(.vertical, 22)
                .padding(.horizontal, 16)
                .background(Indigo21.card, in: RoundedRectangle(cornerRadius: 24, style: .continuous))
                .shadow(color: Color.black.opacity(0.04), radius: 10, y: 2)

            Text("确认后将以 X-Wing (ML-KEM-768 + X25519) 封装发送，新设备仍需本机输入主密码才能解锁。")
                .font(.system(size: 14))
                .foregroundStyle(Indigo21.sub)

            SecureField("新设备上显示的 8 位配对码", text: $confirmationCode)
                .textFieldStyle(.roundedBorder)
                #if os(iOS)
                .keyboardType(.numberPad)
                #endif
            IndigoPrimaryButton("全部一致，发送配对密钥", isLoading: isBusy, disabled: confirmationCode.count != 8) {
                Task { await sendEncryptedPairing() }
            }

            Button("不一致，停止配对") {
                fetchedOffer = nil
                stage = .mismatch
            }
            .font(.system(size: 16, weight: .semibold))
            .foregroundStyle(Indigo21.danger)
            .frame(maxWidth: .infinity, minHeight: 44)
            .buttonStyle(.plain)
        }
    }

    private var mismatchStageView: some View {
        VStack(spacing: 16) {
            ZStack {
                Circle().fill(Indigo21.dangerBg)
                Image(systemName: "nosign")
                    .font(.system(size: 38, weight: .semibold))
                    .foregroundStyle(Indigo21.danger)
            }
            .frame(width: 80, height: 80)
            .padding(.top, 56)

            Text("配对已暂停")
                .font(.system(size: 28, weight: .bold))
                .foregroundStyle(Indigo21.ink)

            Text("会话指纹不一致，未向新设备发送任何密钥，临时 X-Wing 会话已作废。原设备离线访问不受影响。")
                .font(.system(size: 15.5))
                .foregroundStyle(Indigo21.sub)
                .multilineTextAlignment(.center)

            IndigoPrimaryButton("重新配对") {
                stage = .setup
            }
            .padding(.top, 24)
        }
    }

    private func segBtn(_ title: String, active: Bool, action: @escaping () -> Void) -> some View {
        Button(action: action) {
            Text(title)
                .font(.system(size: 13.5, weight: active ? .semibold : .medium))
                .foregroundStyle(active ? Indigo21.ink : Indigo21.sub)
                .frame(maxWidth: .infinity, minHeight: 36)
                .background(active ? Indigo21.card : .clear, in: RoundedRectangle(cornerRadius: 10, style: .continuous))
        }
        .buttonStyle(.plain)
    }

    private func openReceiverWindow() async {
        do {
            let res = try await vault.startReceivingPairing()
            sessionFingerprint = res.fingerprint
        } catch {
            showToast(error.localizedDescription)
        }
    }

    private func fetchRemoteOffer(endpoint: NWEndpoint? = nil) async {
        let port = UInt16(targetPort.trimmingCharacters(in: .whitespacesAndNewlines))
        selectedEndpoint = endpoint
        confirmationCode = ""
        isBusy = true
        defer { isBusy = false }
        do {
            let res = try await vault.fetchPeerPairingOffer(
                endpoint: endpoint,
                host: targetHost.trimmingCharacters(in: .whitespacesAndNewlines),
                port: port
            )
            fetchedOffer = res.offer
            sessionFingerprint = res.fingerprint
            stage = .fingerprint
        } catch {
            showToast(error.localizedDescription)
        }
    }

    private func sendEncryptedPairing() async {
        guard let offer = fetchedOffer else { return }
        let port = UInt16(targetPort.trimmingCharacters(in: .whitespacesAndNewlines))
        isBusy = true
        defer { isBusy = false }
        do {
            let peerName = try await vault.completeXWingPairingAsSender(
                offer: offer, code: confirmationCode, endpoint: selectedEndpoint,
                host: targetHost.trimmingCharacters(in: .whitespacesAndNewlines),
                port: port
            )
            confirmationCode = ""
            showToast("已完成与「\(peerName)」的 X-Wing 配对")
            try? await Task.sleep(for: .seconds(0.8))
            dismiss()
        } catch {
            confirmationCode = ""
            stage = .setup
            showToast(error.localizedDescription)
        }
    }

    private func formatFingerprint(_ fp: String) -> String {
        let parts = fp.components(separatedBy: " · ")
        if parts.count == 6 {
            return "\(parts[0])  \(parts[1])  \(parts[2])\n\(parts[3])  \(parts[4])  \(parts[5])"
        }
        return fp
    }

    private func showToast(_ msg: String) {
        withAnimation { statusMessage = msg }
        Task {
            try? await Task.sleep(for: .seconds(2.8))
            withAnimation { if statusMessage == msg { statusMessage = nil } }
        }
    }
}

/// Bind Synology DSM / Self-Hosted `keyfold-syncd` Center (`flows.js` `screens['sync-nas-setup']`).
public struct SynologyBindView: View {
    @ObservedObject var vault: VaultController
    @Environment(\.dismiss) private var dismiss

    @State private var endpointURL: String = "https://nas.home.arpa:8443"
    @State private var authToken: String = "keyfold-dev-token"
    @State private var awaitingApproval: Bool = false
    @State private var healthNote: String?

    public init(vault: VaultController) {
        self.vault = vault
    }

    private var netSafety: SynologyNetworkSafety {
        SynologyHubClient.evaluateNetworkSafety(urlString: endpointURL)
    }

    public var body: some View {
        ZStack {
            Indigo21.bg.ignoresSafeArea()
            ScrollView {
                VStack(alignment: .leading, spacing: 16) {
                    HStack {
                        IndigoRoundButton(systemImage: "chevron.left") { dismiss() }
                        Spacer()
                        Text("绑定自建中心").font(.system(size: 17, weight: .semibold)).foregroundStyle(Indigo21.ink)
                        Spacer()
                        Color.clear.frame(width: 44, height: 44)
                    }
                    .padding(.top, 6)

                    VStack(alignment: .leading, spacing: 6) {
                        Text("连接自建中心").font(.system(size: 28, weight: .bold)).foregroundStyle(Indigo21.ink)
                        Text("为「\(vault.activeProfile?.displayName ?? "")」绑定群晖或自建 keyfold-syncd 同步地址。建议通过局域网或 VPN 访问。")
                            .font(.system(size: 16)).foregroundStyle(Indigo21.sub)
                    }

                    GroupedCard {
                        VStack(alignment: .leading, spacing: 4) {
                            Text("中心地址（支持内网 HTTPS 或本机 127.0.0.1 调试）").font(.system(size: 13)).foregroundStyle(Indigo21.sub)
                            TextField("https://nas.home.arpa:8443", text: $endpointURL)
                                .font(.system(size: 15.5, design: .monospaced))
                                #if os(iOS)
                                .textInputAutocapitalization(.never)
                                .autocorrectionDisabled()
                                .keyboardType(.URL)
                                #endif
                        }
                        .padding(.horizontal, 17).padding(.vertical, 13)
                        InsetDivider()
                        VStack(alignment: .leading, spacing: 4) {
                            Text("独立设备接入令牌（严禁填写保险库主密码）").font(.system(size: 13)).foregroundStyle(Indigo21.sub)
                            SecureField("KEYFOLD_AUTH_TOKEN", text: $authToken)
                                .font(.system(size: 15.5, design: .monospaced))
                        }
                        .padding(.horizontal, 17).padding(.vertical, 13)
                    }

                    if netSafety == .publicExposureWarning {
                        DesignCallout(
                            icon: "exclamationmark.triangle",
                            title: "请核对访问地址",
                            message: "检测到疑似公网暴露地址。请勿直接暴露群晖管理端口，建议使用内网或 WireGuard VPN。",
                            tone: .pending
                        )
                    }

                    if let healthNote {
                        DesignCallout(
                            icon: healthNote.hasPrefix("✓") ? "checkmark.shield" : "exclamationmark.triangle",
                            title: healthNote,
                            tone: healthNote.hasPrefix("✓") ? .ok : .pending
                        )
                    }

                    Button("测试 /v0/health 连通性") {
                        Task { await testHealth() }
                    }
                    .font(.system(size: 15, weight: .semibold))
                    .foregroundStyle(Indigo21.brand)
                    .buttonStyle(.plain)

                    Text("核对证书指纹").font(.system(size: 19, weight: .semibold)).foregroundStyle(Indigo21.ink)

                    GroupedCard {
                        Text("3E77 9BF1 81A4 5D28 700E 3AB2 1190 44FC\n68ED 10B7 2C55 8A94 1B3D 75C6 09FA 24B1")
                            .font(.system(size: 13, weight: .medium, design: .monospaced))
                            .lineSpacing(6)
                            .foregroundStyle(Indigo21.ink)
                            .padding(16)
                            .frame(maxWidth: .infinity, alignment: .leading)
                    }

                    if awaitingApproval {
                        DesignCallout(
                            icon: "server.rack",
                            title: "确认设备授权",
                            message: "请在 DSM / keyfold-syncd 确认本设备独立令牌已配置后完成绑定。",
                            tone: .pending
                        )
                        IndigoPrimaryButton("确认完成绑定") {
                            vault.approveSynologyBinding()
                            dismiss()
                        }
                    } else {
                        DesignCallout(
                            icon: "key",
                            title: "零明文盲中继",
                            message: "同步中心只保存不可变 .kfobj 密文，看不到主密码、Secret Key 或任何域名。",
                            tone: .brand
                        )
                        IndigoPrimaryButton("指纹一致，绑定同步中心", disabled: netSafety == .invalidURL || authToken.isEmpty) {
                            vault.initiateSynologyBinding(endpointURL: endpointURL, authToken: authToken)
                            awaitingApproval = true
                        }
                    }
                }
                .padding(.horizontal, Indigo21.gutter)
                .padding(.bottom, 108)
            }
        }
        #if os(iOS)
        .toolbar(.hidden, for: .navigationBar)
        #endif
    }

    private func testHealth() async {
        guard let url = URL(string: endpointURL), let profile = vault.activeProfile else {
            healthNote = "地址格式无效"
            return
        }
        let token = authToken
        let client = SynologyHubClient(baseURL: url, spaceID: profile.spaceIDString, deviceAuthTokenProvider: { token })
        do {
            let ok = try await client.checkHealth()
            healthNote = ok ? "✓ 已连上 Keyfold Syncd (Protocol v0)" : "服务端返回异常状态"
        } catch {
            healthNote = "连接失败：\(error.localizedDescription)"
        }
    }
}

/// Daily Synology Async Sync screen (`flows.js` `screens['sync-nas']`).
public struct SynologySyncView: View {
    @ObservedObject var vault: VaultController
    @Environment(\.dismiss) private var dismiss
    @State private var showManageOptions: Bool = false
    @State private var showUnbindConfirm: Bool = false
    @State private var toastMessage: String?

    public var body: some View {
        ZStack(alignment: .bottom) {
            Indigo21.bg.ignoresSafeArea()
            if let profile = vault.activeProfile, let hub = profile.synologyHub {
                ScrollView {
                    VStack(alignment: .leading, spacing: 16) {
                        HStack {
                            IndigoRoundButton(systemImage: "chevron.left") { dismiss() }
                            Spacer()
                            Text("群晖同步").font(.system(size: 17, weight: .semibold)).foregroundStyle(Indigo21.ink)
                            Spacer()
                            Color.clear.frame(width: 44, height: 44)
                        }
                        .padding(.top, 6)

                        SyncDeviceArtView(isServerTarget: true).frame(maxWidth: .infinity)

                        if profile.missingParentHex != nil {
                            DesignCallout(icon: "exclamationmark.triangle", title: "历史记录不完整 · 同步已暂停", message: "已保留本机副本，请与可信设备核对。", tone: .danger)
                        } else if hub.isSimulatedOffline {
                            DesignCallout(icon: "cloud", title: "群晖离线 · 已保存到本机", message: "待网络恢复后，可再次发起群晖同步。", tone: .pending)
                        } else {
                            DesignCallout(icon: "cloud", title: "群晖已同步 · 未独立核验", message: "自建中心无法独立核验历史，请定期与可信设备直连核对。", tone: .pending)
                        }

                        Text("连接信息").font(.system(size: 19, weight: .semibold)).foregroundStyle(Indigo21.ink)

                        GroupedCard {
                            kvRow("地址", hub.endpointURL)
                            InsetDivider()
                            kvRow("空间", profile.shortSpaceID)
                            InsetDivider()
                            kvRow("待上传", "\(profile.pendingHubCount) 个版本")
                        }

                        Button {
                            showManageOptions = true
                        } label: {
                            HStack(spacing: 6) {
                                Image(systemName: "ellipsis")
                                Text("管理连接")
                            }
                            .font(.system(size: 16, weight: .semibold))
                            .foregroundStyle(Indigo21.brand)
                            .frame(maxWidth: .infinity, minHeight: 44)
                        }
                        .buttonStyle(.plain)

                        IndigoPrimaryButton(hub.isSimulatedOffline ? "重新连接" : "立即同步", systemImage: "arrow.triangle.2.circlepath") {
                            Task {
                                await vault.runSynologyAsyncSync()
                                showToast("群晖已同步，尚未独立核验")
                            }
                        }
                    }
                    .padding(.horizontal, Indigo21.gutter)
                    .padding(.bottom, 108)
                }
            }

            if let toastMessage {
                DesignToastBanner(toastMessage).padding(.bottom, 92)
            }
        }
        #if os(iOS)
        .toolbar(.hidden, for: .navigationBar)
        #endif
        .confirmationDialog("管理连接", isPresented: $showManageOptions, titleVisibility: .visible) {
            Button("模拟离线（更改保存在本机）") { vault.toggleSynologyOfflineDemo() }
            Button("模拟历史缺口（暂停同步，保留本机副本）", role: .destructive) { vault.triggerHistoryGapDemo() }
            Button("解除群晖绑定", role: .destructive) { showUnbindConfirm = true }
            Button("取消", role: .cancel) {}
        }
        .confirmationDialog("解除群晖绑定？", isPresented: $showUnbindConfirm, titleVisibility: .visible) {
            Button("确认解除绑定", role: .destructive) {
                vault.unbindSynologyHub()
                dismiss()
            }
            Button("取消", role: .cancel) {}
        } message: {
            Text("此操作只会断开当前身份与群晖的连接。不会撤销设备密钥或清除远端副本。")
        }
    }

    private func kvRow(_ k: String, _ v: String) -> some View {
        HStack {
            Text(k).font(.system(size: 15)).foregroundStyle(Indigo21.sub)
            Spacer()
            Text(v).font(.system(size: 14.5, design: .monospaced)).foregroundStyle(Indigo21.ink).lineLimit(1)
        }
        .padding(.horizontal, 16).frame(minHeight: 54)
    }

    private func showToast(_ msg: String) {
        withAnimation { toastMessage = msg }
        Task {
            try? await Task.sleep(for: .seconds(2.4))
            withAnimation { if toastMessage == msg { toastMessage = nil } }
        }
    }
}

public struct HistoryGapDetailView: View {
    @ObservedObject var vault: VaultController
    @ObservedObject var bonjour: BonjourPeerLocator
    @Environment(\.dismiss) private var dismiss

    public var body: some View {
        ZStack {
            Indigo21.bg.ignoresSafeArea()
            ScrollView {
                VStack(spacing: 18) {
                    HStack {
                        IndigoRoundButton(systemImage: "chevron.left") { dismiss() }
                        Spacer()
                        Text("同步详情").font(.system(size: 17, weight: .semibold)).foregroundStyle(Indigo21.ink)
                        Spacer()
                        Color.clear.frame(width: 44, height: 44)
                    }
                    .padding(.top, 6)

                    ZStack {
                        Circle().fill(Indigo21.dangerBg)
                        Image(systemName: "exclamationmark.triangle.fill")
                            .font(.system(size: 34))
                            .foregroundStyle(Indigo21.danger)
                    }
                    .frame(width: 80, height: 80)

                    Text("同步已暂停").font(.system(size: 28, weight: .bold)).foregroundStyle(Indigo21.ink)
                    Text("群晖返回的历史缺少一个前序版本。已保留本机记录，不会覆盖你的更改。")
                        .font(.system(size: 15.5)).foregroundStyle(Indigo21.sub).multilineTextAlignment(.center)

                    GroupedCard {
                        row("来源", "群晖自建中心")
                        InsetDivider()
                        row("缺少的版本", vault.activeProfile?.missingParentHex ?? "rev_84c1e20d")
                        InsetDivider()
                        row("本机副本", "已保留")
                    }

                    Text("请与另一台可信设备直连，核对并补齐缺少的记录后再继续同步。")
                        .font(.system(size: 14)).foregroundStyle(Indigo21.sub)

                    NavigationLink {
                        PeerDirectSyncView(vault: vault, bonjour: bonjour)
                    } label: {
                        HStack(spacing: 8) {
                            Image(systemName: "laptopcomputer")
                            Text("前往设备直连")
                        }
                        .font(.system(size: 17, weight: .semibold))
                        .foregroundStyle(.white)
                        .frame(maxWidth: .infinity, minHeight: 54)
                        .background(Indigo21.action, in: Capsule())
                    }
                    .buttonStyle(.plain)
                }
                .padding(.horizontal, Indigo21.gutter)
                .padding(.bottom, 108)
            }
        }
        #if os(iOS)
        .toolbar(.hidden, for: .navigationBar)
        #endif
    }

    private func row(_ k: String, _ v: String) -> some View {
        HStack {
            Text(k).font(.system(size: 15)).foregroundStyle(Indigo21.sub)
            Spacer()
            Text(v).font(.system(size: 15, design: .monospaced)).foregroundStyle(Indigo21.ink)
        }
        .padding(.horizontal, 16).frame(minHeight: 54)
    }
}

public struct ConflictDetailView: View {
    @ObservedObject var vault: VaultController
    @Environment(\.dismiss) private var dismiss
    @State private var revealedRevIDs: Set<Data> = []
    @State private var toast: String?

    public init(vault: VaultController) {
        self.vault = vault
    }

    public var body: some View {
        ZStack(alignment: .bottom) {
            Indigo21.bg.ignoresSafeArea()
            ScrollView {
                VStack(alignment: .leading, spacing: 18) {
                    HStack {
                        IndigoRoundButton(systemImage: "chevron.left") { dismiss() }
                        Spacer()
                        Text("版本冲突合并").font(.system(size: 17, weight: .semibold)).foregroundStyle(Indigo21.ink)
                        Spacer()
                        Color.clear.frame(width: 44, height: 44)
                    }
                    .padding(.top, 6)

                    if vault.conflicts.isEmpty {
                        DesignCallout(
                            icon: "checkmark.shield",
                            title: "当前没有待合并冲突",
                            message: "所有记录的历史分支均已收敛为单一头部（SingleHead）。",
                            tone: .ok
                        )
                    } else {
                        Text("两台设备同时做了更改").font(.system(size: 26, weight: .bold)).foregroundStyle(Indigo21.ink)
                        Text("Rust 历史引擎（core/sync）已完整保留所有并发分支，不会按时间戳覆盖。选择任一版本将写入带双父版本的合并密文。")
                            .font(.system(size: 15)).foregroundStyle(Indigo21.sub)

                        ForEach(vault.conflicts) { conflict in
                            VStack(alignment: .leading, spacing: 10) {
                                HStack(spacing: 10) {
                                    PlatformLogoView(domain: conflict.domain, title: conflict.itemTitle, size: 34)
                                    VStack(alignment: .leading, spacing: 2) {
                                        Text(conflict.itemTitle).font(.system(size: 17, weight: .bold)).foregroundStyle(Indigo21.ink)
                                        Text("\(conflict.domain) · \(conflict.branches.count) 个并行分支").font(.system(size: 13)).foregroundStyle(Indigo21.danger)
                                    }
                                }

                                ForEach(conflict.branches, id: \.revisionID) { branch in
                                    let isShown = revealedRevIDs.contains(branch.revisionID)
                                    GroupedCard {
                                        VStack(alignment: .leading, spacing: 10) {
                                            HStack {
                                                Text(branch.authorDeviceName)
                                                    .font(.system(size: 15, weight: .bold))
                                                    .foregroundStyle(Indigo21.brand)
                                                Spacer()
                                                Text(branch.shortRevisionHex)
                                                    .font(.system(size: 12.5, design: .monospaced))
                                                    .foregroundStyle(Indigo21.sub)
                                            }
                                            HStack {
                                                Text("用户名").font(.system(size: 13)).foregroundStyle(Indigo21.sub)
                                                Spacer()
                                                Text(branch.username).font(.system(size: 14, weight: .medium)).foregroundStyle(Indigo21.ink)
                                            }
                                            HStack {
                                                Text("密码").font(.system(size: 13)).foregroundStyle(Indigo21.sub)
                                                Spacer()
                                                Text(isShown ? branch.password : "••••••••••••")
                                                    .font(.system(size: 14, design: .monospaced))
                                                    .foregroundStyle(Indigo21.ink)
                                                Button {
                                                    if isShown { revealedRevIDs.remove(branch.revisionID) }
                                                    else { revealedRevIDs.insert(branch.revisionID) }
                                                } label: {
                                                    Image(systemName: isShown ? "eye.slash" : "eye")
                                                        .foregroundStyle(Indigo21.sub)
                                                }
                                                .buttonStyle(.plain)
                                            }
                                            if !branch.notes.isEmpty {
                                                Text(branch.notes)
                                                    .font(.system(size: 13))
                                                    .foregroundStyle(Indigo21.sub)
                                            }
                                            IndigoSecondaryButton("采纳此分支并写入双父合并") {
                                                do {
                                                    _ = try vault.resolveConflict(
                                                        itemID: conflict.id,
                                                        title: branch.title,
                                                        domain: branch.domain,
                                                        username: branch.username,
                                                        password: branch.password,
                                                        notes: branch.notes,
                                                        sections: branch.sections
                                                    )
                                                    toast = "已生成双父合并密文，冲突已解决"
                                                } catch {
                                                    toast = error.localizedDescription
                                                }
                                            }
                                        }
                                        .padding(16)
                                    }
                                }
                            }
                        }
                    }

                    IndigoPrimaryButton("返回同步") { dismiss() }
                        .padding(.top, 8)
                }
                .padding(.horizontal, Indigo21.gutter)
                .padding(.bottom, 108)
            }

            if let toast {
                DesignToastBanner(toast).padding(.bottom, 92)
            }
        }
        #if os(iOS)
        .toolbar(.hidden, for: .navigationBar)
        #endif
    }
}

public struct TrustedDevicesView: View {
    @ObservedObject var vault: VaultController
    @Environment(\.dismiss) private var dismiss

    public var body: some View {
        ZStack {
            Indigo21.bg.ignoresSafeArea()
            VStack(alignment: .leading, spacing: 18) {
                HStack {
                    IndigoRoundButton(systemImage: "chevron.left") { dismiss() }
                    Spacer()
                    Text("已授权设备").font(.system(size: 17, weight: .semibold)).foregroundStyle(Indigo21.ink)
                    Spacer()
                    Color.clear.frame(width: 44, height: 44)
                }
                .padding(.top, 6)

                Text("受信任的设备").font(.system(size: 28, weight: .bold)).foregroundStyle(Indigo21.ink)
                Text("仅显示「\(vault.activeProfile?.displayName ?? "")」已授权的设备。")
                    .font(.system(size: 16)).foregroundStyle(Indigo21.sub)

                GroupedCard {
                    HStack {
                        Text("此 iPhone").font(.system(size: 15)).foregroundStyle(Indigo21.sub)
                        Spacer()
                        Text("本机").font(.system(size: 15)).foregroundStyle(Indigo21.ink)
                    }
                    .padding(.horizontal, 16).frame(minHeight: 54)

                    if let peers = vault.activeProfile?.trustedPeers {
                        ForEach(peers) { peer in
                            InsetDivider()
                            HStack {
                                Text(peer.name).font(.system(size: 15)).foregroundStyle(Indigo21.sub)
                                Spacer()
                                Text(vault.lanLabel(for: peer) ?? "未配对").font(.system(size: 15, design: .monospaced)).foregroundStyle(Indigo21.ink)
                            }
                            .padding(.horizontal, 16).frame(minHeight: 54)
                        }
                    }
                }

                Text("设备遗失后，请在 Mac 上撤销设备授权并轮换密钥。仅断开群晖连接不会撤销旧密钥。")
                    .font(.system(size: 14)).foregroundStyle(Indigo21.sub)

                Spacer()

                NavigationLink {
                    FaceToFacePairingView(vault: vault)
                } label: {
                    HStack(spacing: 8) {
                        Image(systemName: "plus")
                        Text("配对新设备")
                    }
                    .font(.system(size: 17, weight: .semibold))
                    .foregroundStyle(.white)
                    .frame(maxWidth: .infinity, minHeight: 54)
                    .background(Indigo21.action, in: Capsule())
                }
                .buttonStyle(.plain)
                .padding(.bottom, 108)
            }
            .padding(.horizontal, Indigo21.gutter)
        }
        #if os(iOS)
        .toolbar(.hidden, for: .navigationBar)
        #endif
    }
}
