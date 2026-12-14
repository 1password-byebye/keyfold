import KeyfoldCore
import SwiftUI

/// Round status illustration (tinted disc + glyph) used on paused / mismatch screens.
private struct SyncStatusHero: View {
    let systemImage: String
    let tone: CalloutTone

    /// Illustration diameter (artwork scale, not a layout token).
    private let diameter: CGFloat = 80

    var body: some View {
        ZStack {
            Circle().fill(tone.background)
            Image(systemName: systemImage)
                .font(.system(size: diameter * 0.42, weight: .semibold))
                .foregroundStyle(tone.foreground)
        }
        .frame(width: diameter, height: diameter)
    }
}

/// Width of the short port input (fits five digits).
private let syncPortFieldWidth: CGFloat = 80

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
                        .frame(height: KFLayout.toolbarHeight)

                        Text("同步")
                            .kfText(.largeTitle)
                            .foregroundStyle(Indigo21.ink)
                            .padding(.top, KFSpace.s12)

                        if let profile = vault.activeProfile {
                            VStack(alignment: .leading, spacing: KFLayout.stackGap) {
                                SyncDeviceArtView(isServerTarget: profile.trustedPeers.isEmpty && profile.synologyHub != nil)
                                    .frame(maxWidth: .infinity)

                                statusCallout(for: profile)
                            }
                            .padding(.top, KFSpace.s8)

                            VStack(alignment: .leading, spacing: KFLayout.sectionHeaderGap) {
                                KFSectionHeader("同步方式")

                                GroupedCard {
                                    NavigationLink {
                                        PeerDirectSyncView(vault: vault, bonjour: bonjour)
                                    } label: {
                                        syncRow(
                                            icon: "laptopcomputer",
                                            title: "设备直连",
                                            subtitle: profile.trustedPeers.isEmpty ? "暂无已配对设备" : "\(profile.trustedPeers[0].name) · 同一局域网"
                                        )
                                    }
                                    .buttonStyle(.plain)

                                    InsetDivider(leadingIcon: KFSize.logoMd)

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
                                    .kfText(.footnote)
                                    .foregroundStyle(Indigo21.sub)
                                    .padding(.horizontal, KFLayout.rowPaddingH)
                            }
                            .padding(.top, KFLayout.sectionGap)

                            Group {
                                if profile.missingParentHex != nil {
                                    NavigationLink {
                                        HistoryGapDetailView(vault: vault, bonjour: bonjour)
                                    } label: {
                                        KFButtonLabel("查看详情", variant: .secondary)
                                    }
                                } else if profile.hasConflict {
                                    NavigationLink {
                                        ConflictDetailView(vault: vault)
                                    } label: {
                                        KFButtonLabel("查看详情", variant: .secondary)
                                    }
                                } else {
                                    NavigationLink {
                                        FaceToFacePairingView(vault: vault)
                                    } label: {
                                        KFButtonLabel("配对新设备", systemImage: "plus", variant: .secondary)
                                    }
                                }
                            }
                            .buttonStyle(KFPressStyle())
                            .padding(.top, KFLayout.sectionGap)
                        }
                    }
                    .padding(.horizontal, KFLayout.gutter)
                    .padding(.bottom, KFFlowInset.scrollBottom)
                    .frame(maxWidth: KFLayout.contentMaxWidth)
                    .frame(maxWidth: .infinity)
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
        KFRow(title, subtitle: subtitle, showsChevron: true, leading: {
            KFIconTile(icon, size: KFSize.logoMd)
        })
    }

    @ViewBuilder
    private func statusCallout(for profile: IdentityProfile) -> some View {
        switch profile.honestSyncState {
        case .hubUnverified:
            DesignCallout(icon: "cloud", title: "群晖已同步 · 未独立核验", message: "与另一台可信设备直连，核对是否缺少更改。", tone: .pending)
        case .p2pVerified:
            DesignCallout(icon: "checkmark.shield", title: "已与 Mac 直连核验", message: "刚刚已与 MacBook Pro 核对双方的版本记录。", tone: .ok)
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
    @State private var manualHost: String = "127.0.0.1"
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
                VStack(alignment: .leading, spacing: 0) {
                    KFNavBar("设备直连", onBack: { dismiss() }) {
                        IndigoRoundButton(systemImage: "ellipsis") { showPeerOptions = true }
                    }

                    VStack(alignment: .leading, spacing: KFLayout.sectionGap) {
                        VStack(alignment: .leading, spacing: KFLayout.stackGap) {
                            SyncDeviceArtView(isServerTarget: false)
                                .frame(maxWidth: .infinity)

                            KFPageIntro(
                                "附近的设备",
                                subtitle: "请在两台设备上打开 Keyfold 并连接同一局域网。底层使用 Rust KFS1 帧协议传输同一份不可变密文。"
                            )

                            if let port = vault.lanListeningPort {
                                DesignCallout(
                                    icon: "antenna.radiowaves.left.and.right",
                                    title: "本机直连服务已就绪（端口 \(port)）",
                                    message: "局域网 Bonjour (_keyfold._tcp) 已广播，另一台 Mac/iPhone 可直接连接同步。",
                                    tone: .ok
                                )
                            }
                        }

                        if let profile = vault.activeProfile {
                            if !bonjour.discoveredPeers.isEmpty {
                                VStack(alignment: .leading, spacing: KFLayout.sectionHeaderGap) {
                                    KFSectionHeader("局域网发现的设备")
                                    GroupedCard {
                                        ForEach(Array(bonjour.discoveredPeers.enumerated()), id: \.element.id) { idx, peer in
                                            if idx > 0 { InsetDivider(leadingIcon: KFSize.logoMd) }
                                            Button {
                                                Task {
                                                    do {
                                                        let sum = try await vault.syncWithLANPeer(
                                                            endpoint: peer.endpoint,
                                                            peerDisplayName: peer.displayName
                                                        )
                                                        showBanner("直连同步完成：上传 \(sum.uploadedCount)，下载 \(sum.downloadedCount)")
                                                    } catch {
                                                        showBanner(error.localizedDescription)
                                                    }
                                                }
                                            } label: {
                                                KFRow(
                                                    peer.displayName,
                                                    subtitle: "Bonjour 在线 · 点击立即直连核验",
                                                    leading: { KFIconTile("laptopcomputer", size: KFSize.logoMd) },
                                                    trailing: {
                                                        Image(systemName: "arrow.triangle.2.circlepath")
                                                            .font(.system(size: KFSize.iconMd, weight: .semibold))
                                                            .foregroundStyle(Indigo21.brand)
                                                    }
                                                )
                                            }
                                            .buttonStyle(.plain)
                                        }
                                    }
                                }
                            }

                            VStack(alignment: .leading, spacing: KFLayout.sectionHeaderGap) {
                                KFSectionHeader("手动指定局域网地址直连")
                                GroupedCard {
                                    HStack(spacing: KFSpace.s12) {
                                        TextField("IP 或主机名 (如 127.0.0.1)", text: $manualHost)
                                            .textFieldStyle(.plain)
                                            .font(.kf(.code))
                                            .foregroundStyle(Indigo21.ink)
                                            #if os(iOS)
                                            .textInputAutocapitalization(.never)
                                            .autocorrectionDisabled()
                                            #endif
                                        Rectangle()
                                            .fill(Indigo21.line)
                                            .frame(width: KFSize.hairline, height: KFSize.iconLg)
                                        TextField("端口", text: $manualPort)
                                            .textFieldStyle(.plain)
                                            .font(.kf(.code))
                                            .foregroundStyle(Indigo21.ink)
                                            .frame(width: syncPortFieldWidth)
                                            #if os(iOS)
                                            .keyboardType(.numberPad)
                                            #endif
                                    }
                                    .padding(.horizontal, KFLayout.rowPaddingH)
                                    .frame(minHeight: KFSize.controlLg)
                                }
                            }

                            VStack(alignment: .leading, spacing: KFLayout.sectionHeaderGap) {
                                KFSectionHeader("同步摘要")
                                GroupedCard {
                                    KFKeyValueRow("本机待发送", value: "\(profile.pendingPeerCount) 个版本")
                                    InsetDivider()
                                    KFKeyValueRow("未合并冲突", value: "\(vault.conflicts.count) 处")
                                    InsetDivider()
                                    KFKeyValueRow("上次直连", value: profile.lastPeerVerifiedAt != nil ? "已核验" : "尚未直连")
                                }

                                if !vault.syncActivityLog.isEmpty {
                                    KFCodeBlock(vault.syncActivityLog.joined(separator: "\n"))
                                        .padding(.top, KFSpace.s4)
                                }
                            }

                            VStack(spacing: KFSpace.s8) {
                                IndigoPrimaryButton("开始直连同步", systemImage: "arrow.triangle.2.circlepath", isLoading: vault.isSyncing) {
                                    Task {
                                        if let p = UInt16(manualPort.trimmingCharacters(in: .whitespacesAndNewlines)),
                                           !manualHost.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                                            do {
                                                let sum = try await vault.syncWithLANPeer(
                                                    host: manualHost.trimmingCharacters(in: .whitespacesAndNewlines),
                                                    port: p
                                                )
                                                showBanner("直连同步完成：上传 \(sum.uploadedCount)，下载 \(sum.downloadedCount)")
                                            } catch {
                                                showBanner(error.localizedDescription)
                                            }
                                        } else if let firstPeer = bonjour.discoveredPeers.first {
                                            do {
                                                let sum = try await vault.syncWithLANPeer(
                                                    endpoint: firstPeer.endpoint,
                                                    peerDisplayName: firstPeer.displayName
                                                )
                                                showBanner("直连同步完成：上传 \(sum.uploadedCount)，下载 \(sum.downloadedCount)")
                                            } catch {
                                                showBanner(error.localizedDescription)
                                            }
                                        } else {
                                            showBanner("请先发现附近设备或填写对端局域网端口")
                                        }
                                    }
                                }

                                NavigationLink {
                                    FaceToFacePairingView(vault: vault)
                                } label: {
                                    Text("面对面配对新设备（X-Wing 抗量子）")
                                        .font(.kf(.callout, weight: .semibold))
                                        .foregroundStyle(Indigo21.brand)
                                        .frame(maxWidth: .infinity, minHeight: KFSize.controlMd)
                                        .contentShape(Rectangle())
                                }
                                .buttonStyle(KFPressStyle())
                            }
                        }
                    }
                    .padding(.top, KFSpace.s8)
                }
                .padding(.horizontal, KFLayout.gutter)
                .padding(.bottom, KFFlowInset.scrollBottom)
                .frame(maxWidth: KFLayout.contentMaxWidth)
                .frame(maxWidth: .infinity)
            }

            if let statusBanner {
                DesignToastBanner(statusBanner).padding(.bottom, KFFlowInset.toastAboveTabBar)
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

    private func showBanner(_ msg: String) {
        withAnimation(KFMotion.standard) { statusBanner = msg }
        Task {
            try? await Task.sleep(for: .seconds(KFMotion.toastSeconds))
            withAnimation(KFMotion.standard) { if statusBanner == msg { statusBanner = nil } }
        }
    }
}

/// Face-to-Face Pairing with REAL Rust X-Wing HPKE (`ML-KEM-768 + X25519`) over LAN `KFS1` wire frames.
public struct FaceToFacePairingView: View {
    @ObservedObject var vault: VaultController
    @Environment(\.dismiss) private var dismiss

    @State private var senderMode: Bool = false
    @State private var stage: PairingStage = .setup
    @State private var targetHost: String = "127.0.0.1"
    @State private var targetPort: String = ""
    @State private var fetchedOffer: PairingOfferDTO?
    @State private var sessionFingerprint: String = "正在生成 X-Wing 会话指纹…"
    @State private var statusMessage: String?
    @State private var isBusy: Bool = false

    /// Placeholder QR tile size (artwork scale).
    private let qrTileSize: CGFloat = 192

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
                VStack(alignment: .leading, spacing: 0) {
                    KFNavBar(stage == .setup ? "面对面配对" : "确认配对", onBack: {
                        if stage == .setup { dismiss() } else { stage = .setup }
                    })

                    Group {
                        if stage == .setup {
                            setupStageView
                        } else if stage == .fingerprint {
                            fingerprintStageView
                        } else {
                            mismatchStageView
                        }
                    }
                    .padding(.top, KFSpace.s8)
                }
                .padding(.horizontal, KFLayout.gutter)
                .padding(.bottom, KFFlowInset.scrollBottom)
                .frame(maxWidth: KFLayout.contentMaxWidth)
                .frame(maxWidth: .infinity)
            }

            if let statusMessage {
                DesignToastBanner(statusMessage).padding(.bottom, KFFlowInset.toastAboveTabBar)
            }
        }
        #if os(iOS)
        .toolbar(.hidden, for: .navigationBar)
        #endif
        .onAppear {
            senderMode = vault.isUnlocked
            if !senderMode {
                Task { await openReceiverWindow() }
            }
        }
        .onDisappear {
            vault.cancelReceivingPairing()
        }
    }

    /// Session fingerprint shown large for face-to-face comparison.
    private func fingerprintCard(_ text: String) -> some View {
        GroupedCard {
            Text(formatFingerprint(text))
                .font(.kf(.title).monospaced())
                .lineSpacing(KFSpace.s8)
                .foregroundStyle(Indigo21.brand)
                .multilineTextAlignment(.center)
                .frame(maxWidth: .infinity)
                .padding(.vertical, KFSpace.s20)
                .padding(.horizontal, KFLayout.cardPadding)
        }
    }

    private var setupStageView: some View {
        VStack(spacing: KFLayout.sectionGap) {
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
            .padding(KFSpace.s2)
            .background(Indigo21.tray, in: RoundedRectangle(cornerRadius: KFRadius.md, style: .continuous))

            if !senderMode {
                VStack(spacing: KFLayout.stackGap) {
                    ZStack {
                        // QR codes need a white quiet zone in both appearances.
                        RoundedRectangle(cornerRadius: KFRadius.xl, style: .continuous)
                            .fill(Color.white)
                            .kfShadow(.e2)
                        Image(systemName: "qrcode")
                            .resizable()
                            .scaledToFit()
                            .foregroundStyle(Indigo21.brandShadow)
                            .padding(KFSpace.s24)
                    }
                    .frame(width: qrTileSize, height: qrTileSize)

                    Text("等待旧设备连接配对")
                        .kfText(.section)
                        .foregroundStyle(Indigo21.ink)
                        .padding(.top, KFSpace.s8)

                    if let port = vault.lanListeningPort {
                        GroupedCard {
                            KFKeyValueRow("本机接收端口", value: "\(port)", monospaced: true, valueColor: Indigo21.brand)
                        }
                    }

                    fingerprintCard(vault.activePairingFingerprint ?? sessionFingerprint)

                    if let notice = vault.lastPairedNotice {
                        DesignCallout(icon: "checkmark.shield", title: "已收到配对身份", message: notice, tone: .ok)
                        IndigoPrimaryButton("前往输入主密码解锁") { dismiss() }
                    } else {
                        Text("旧设备连接后会显示相同 6 组 X-Wing 会话指纹，核对一致后密钥才会经后量子 HPKE 发来。")
                            .kfText(.callout)
                            .foregroundStyle(Indigo21.sub)
                            .multilineTextAlignment(.center)
                    }
                }
            } else {
                VStack(alignment: .leading, spacing: KFLayout.stackGap) {
                    Text("输入新设备的局域网地址与接收端口，拉取其一次性 X-Wing 公钥并核对 6 组会话指纹。")
                        .kfText(.body)
                        .foregroundStyle(Indigo21.sub)
                        .fixedSize(horizontal: false, vertical: true)

                    GroupedCard {
                        KFFormRow("新设备 IP / 主机名") {
                            TextField("127.0.0.1 或局域网 IP", text: $targetHost)
                                .font(.kf(.code))
                                #if os(iOS)
                                .textInputAutocapitalization(.never)
                                .autocorrectionDisabled()
                                #endif
                        }
                        InsetDivider()
                        KFFormRow("新设备配对端口") {
                            TextField("例如 54321", text: $targetPort)
                                .font(.kf(.code))
                                #if os(iOS)
                                .keyboardType(.numberPad)
                                #endif
                        }
                    }

                    DesignCallout(
                        icon: "checkmark.shield",
                        title: "单次 X-Wing HPKE 封装",
                        message: "仅传输当前身份的 Secret Key 与密文 KFW1 包，绝不发送主密码。",
                        tone: .brand
                    )

                    IndigoPrimaryButton("连接并核对会话指纹", isLoading: isBusy, disabled: UInt16(targetPort) == nil || !vault.isUnlocked) {
                        Task { await fetchRemoteOffer() }
                    }
                    .padding(.top, KFSpace.s8)
                }
            }
        }
    }

    private var fingerprintStageView: some View {
        VStack(alignment: .leading, spacing: KFLayout.stackGap) {
            SyncDeviceArtView(isServerTarget: false).frame(maxWidth: .infinity)

            KFPageIntro(
                "核对会话指纹",
                subtitle: "请对照「\(fetchedOffer?.receiverDeviceName ?? "新设备")」屏幕，逐组核对全部 6 组字符。"
            )

            fingerprintCard(sessionFingerprint)

            Text("确认后将以 X-Wing (ML-KEM-768 + X25519) 封装发送，新设备仍需本机输入主密码才能解锁。")
                .kfText(.callout)
                .foregroundStyle(Indigo21.sub)
                .fixedSize(horizontal: false, vertical: true)

            VStack(spacing: KFSpace.s8) {
                IndigoPrimaryButton("全部一致，发送配对密钥", isLoading: isBusy) {
                    Task { await sendEncryptedPairing() }
                }

                KFTextButton("不一致，停止配对", tone: .danger, style: .body) {
                    fetchedOffer = nil
                    stage = .mismatch
                }
                .frame(maxWidth: .infinity, minHeight: KFSize.controlMd)
            }
            .padding(.top, KFSpace.s8)
        }
    }

    private var mismatchStageView: some View {
        VStack(spacing: KFLayout.stackGap) {
            SyncStatusHero(systemImage: "nosign", tone: .danger)
                .padding(.bottom, KFSpace.s4)

            Text("配对已暂停")
                .kfText(.title)
                .foregroundStyle(Indigo21.ink)

            Text("会话指纹不一致，未向新设备发送任何密钥，临时 X-Wing 会话已作废。原设备离线访问不受影响。")
                .kfText(.body)
                .foregroundStyle(Indigo21.sub)
                .multilineTextAlignment(.center)

            IndigoPrimaryButton("重新配对") {
                stage = .setup
            }
            .padding(.top, KFSpace.s20)
        }
        .frame(maxWidth: .infinity)
        .padding(.top, KFSpace.s48)
    }

    /// Segmented-control segment (spec §8): selected = card + e1 + brand semibold, idle = sub.
    private func segBtn(_ title: String, active: Bool, action: @escaping () -> Void) -> some View {
        Button(action: action) {
            Text(title)
                .font(.kf(.callout, weight: active ? .semibold : .medium))
                .foregroundStyle(active ? Indigo21.brand : Indigo21.sub)
                .lineLimit(1)
                .frame(maxWidth: .infinity, minHeight: KFSize.controlSm)
                .background {
                    if active {
                        RoundedRectangle(cornerRadius: KFRadius.sm, style: .continuous)
                            .fill(Indigo21.card)
                            .kfShadow(.e1)
                    }
                }
                .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .animation(KFMotion.quick, value: active)
    }

    private func openReceiverWindow() async {
        do {
            let res = try await vault.startReceivingPairing()
            sessionFingerprint = res.fingerprint
        } catch {
            showToast(error.localizedDescription)
        }
    }

    private func fetchRemoteOffer() async {
        guard let port = UInt16(targetPort.trimmingCharacters(in: .whitespacesAndNewlines)) else { return }
        isBusy = true
        defer { isBusy = false }
        do {
            let res = try await vault.fetchPeerPairingOffer(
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
        guard let offer = fetchedOffer,
              let port = UInt16(targetPort.trimmingCharacters(in: .whitespacesAndNewlines)) else { return }
        isBusy = true
        defer { isBusy = false }
        do {
            let peerName = try await vault.completeXWingPairingAsSender(
                offer: offer,
                host: targetHost.trimmingCharacters(in: .whitespacesAndNewlines),
                port: port
            )
            showToast("已完成与「\(peerName)」的 X-Wing 配对")
            try? await Task.sleep(for: .seconds(0.8))
            dismiss()
        } catch {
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
        withAnimation(KFMotion.standard) { statusMessage = msg }
        Task {
            try? await Task.sleep(for: .seconds(KFMotion.toastSeconds))
            withAnimation(KFMotion.standard) { if statusMessage == msg { statusMessage = nil } }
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
                VStack(alignment: .leading, spacing: 0) {
                    KFNavBar("绑定自建中心", onBack: { dismiss() })

                    VStack(alignment: .leading, spacing: KFLayout.sectionGap) {
                        VStack(alignment: .leading, spacing: KFLayout.stackGap) {
                            KFPageIntro(
                                "连接自建中心",
                                subtitle: "为「\(vault.activeProfile?.displayName ?? "")」绑定群晖或自建 keyfold-syncd 同步地址。建议通过局域网或 VPN 访问。"
                            )
                            .padding(.bottom, KFSpace.s8)

                            GroupedCard {
                                KFFormRow("中心地址（支持内网 HTTPS 或本机 127.0.0.1 调试）") {
                                    TextField("https://nas.home.arpa:8443", text: $endpointURL)
                                        .font(.kf(.code))
                                        #if os(iOS)
                                        .textInputAutocapitalization(.never)
                                        .autocorrectionDisabled()
                                        .keyboardType(.URL)
                                        #endif
                                }
                                InsetDivider()
                                KFFormRow("独立设备接入令牌（严禁填写保险库主密码）") {
                                    SecureField("KEYFOLD_AUTH_TOKEN", text: $authToken)
                                        .font(.kf(.code))
                                }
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

                            KFTextButton("测试 /v0/health 连通性") {
                                Task { await testHealth() }
                            }
                        }

                        VStack(alignment: .leading, spacing: KFLayout.sectionHeaderGap) {
                            KFSectionHeader("核对证书指纹")
                            KFCodeBlock("3E77 9BF1 81A4 5D28 700E 3AB2 1190 44FC\n68ED 10B7 2C55 8A94 1B3D 75C6 09FA 24B1")
                        }

                        VStack(alignment: .leading, spacing: KFLayout.stackGap) {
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
                    }
                    .padding(.top, KFSpace.s8)
                }
                .padding(.horizontal, KFLayout.gutter)
                .padding(.bottom, KFFlowInset.scrollBottom)
                .frame(maxWidth: KFLayout.contentMaxWidth)
                .frame(maxWidth: .infinity)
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
                    VStack(alignment: .leading, spacing: 0) {
                        KFNavBar("群晖同步", onBack: { dismiss() })

                        VStack(alignment: .leading, spacing: KFLayout.sectionGap) {
                            VStack(alignment: .leading, spacing: KFLayout.stackGap) {
                                SyncDeviceArtView(isServerTarget: true).frame(maxWidth: .infinity)

                                if profile.missingParentHex != nil {
                                    DesignCallout(icon: "exclamationmark.triangle", title: "历史记录不完整 · 同步已暂停", message: "已保留本机副本，请与可信设备核对。", tone: .danger)
                                } else if hub.isSimulatedOffline {
                                    DesignCallout(icon: "cloud", title: "群晖离线 · 已保存到本机", message: "待网络恢复后，可再次发起群晖同步。", tone: .pending)
                                } else {
                                    DesignCallout(icon: "cloud", title: "群晖已同步 · 未独立核验", message: "自建中心无法独立核验历史，请定期与可信设备直连核对。", tone: .pending)
                                }
                            }

                            VStack(alignment: .leading, spacing: KFLayout.sectionHeaderGap) {
                                KFSectionHeader("连接信息")
                                GroupedCard {
                                    KFKeyValueRow("地址", value: hub.endpointURL, monospaced: true)
                                    InsetDivider()
                                    KFKeyValueRow("空间", value: profile.shortSpaceID, monospaced: true)
                                    InsetDivider()
                                    KFKeyValueRow("待上传", value: "\(profile.pendingHubCount) 个版本")
                                }
                            }

                            VStack(spacing: KFSpace.s8) {
                                IndigoPrimaryButton(hub.isSimulatedOffline ? "重新连接" : "立即同步", systemImage: "arrow.triangle.2.circlepath") {
                                    Task {
                                        await vault.runSynologyAsyncSync()
                                        showToast("群晖已同步，尚未独立核验")
                                    }
                                }

                                KFTextButton("管理连接", systemImage: "ellipsis", style: .body) {
                                    showManageOptions = true
                                }
                                .frame(maxWidth: .infinity, minHeight: KFSize.controlMd)
                            }
                        }
                        .padding(.top, KFSpace.s8)
                    }
                    .padding(.horizontal, KFLayout.gutter)
                    .padding(.bottom, KFFlowInset.scrollBottom)
                    .frame(maxWidth: KFLayout.contentMaxWidth)
                    .frame(maxWidth: .infinity)
                }
            }

            if let toastMessage {
                DesignToastBanner(toastMessage).padding(.bottom, KFFlowInset.toastAboveTabBar)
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

    private func showToast(_ msg: String) {
        withAnimation(KFMotion.standard) { toastMessage = msg }
        Task {
            try? await Task.sleep(for: .seconds(KFMotion.toastSeconds))
            withAnimation(KFMotion.standard) { if toastMessage == msg { toastMessage = nil } }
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
                VStack(spacing: 0) {
                    KFNavBar("同步详情", onBack: { dismiss() })

                    VStack(spacing: KFLayout.stackGap) {
                        SyncStatusHero(systemImage: "exclamationmark.triangle.fill", tone: .danger)
                            .padding(.bottom, KFSpace.s4)

                        Text("同步已暂停")
                            .kfText(.title)
                            .foregroundStyle(Indigo21.ink)
                        Text("群晖返回的历史缺少一个前序版本。已保留本机记录，不会覆盖你的更改。")
                            .kfText(.body)
                            .foregroundStyle(Indigo21.sub)
                            .multilineTextAlignment(.center)

                        GroupedCard {
                            KFKeyValueRow("来源", value: "群晖自建中心")
                            InsetDivider()
                            KFKeyValueRow("缺少的版本", value: vault.activeProfile?.missingParentHex ?? "rev_84c1e20d", monospaced: true)
                            InsetDivider()
                            KFKeyValueRow("本机副本", value: "已保留")
                        }
                        .padding(.top, KFSpace.s12)

                        Text("请与另一台可信设备直连，核对并补齐缺少的记录后再继续同步。")
                            .kfText(.callout)
                            .foregroundStyle(Indigo21.sub)
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .padding(.horizontal, KFLayout.rowPaddingH)

                        NavigationLink {
                            PeerDirectSyncView(vault: vault, bonjour: bonjour)
                        } label: {
                            KFButtonLabel("前往设备直连", systemImage: "laptopcomputer")
                        }
                        .buttonStyle(KFPressStyle())
                        .padding(.top, KFSpace.s20)
                    }
                    .padding(.top, KFSpace.s24)
                }
                .padding(.horizontal, KFLayout.gutter)
                .padding(.bottom, KFFlowInset.scrollBottom)
                .frame(maxWidth: KFLayout.contentMaxWidth)
                .frame(maxWidth: .infinity)
            }
        }
        #if os(iOS)
        .toolbar(.hidden, for: .navigationBar)
        #endif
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
                VStack(alignment: .leading, spacing: 0) {
                    KFNavBar("版本冲突合并", onBack: { dismiss() })

                    VStack(alignment: .leading, spacing: KFLayout.sectionGap) {
                        if vault.conflicts.isEmpty {
                            DesignCallout(
                                icon: "checkmark.shield",
                                title: "当前没有待合并冲突",
                                message: "所有记录的历史分支均已收敛为单一头部（SingleHead）。",
                                tone: .ok
                            )
                        } else {
                            KFPageIntro(
                                "两台设备同时做了更改",
                                subtitle: "Rust 历史引擎（core/sync）已完整保留所有并发分支，不会按时间戳覆盖。选择任一版本将写入带双父版本的合并密文。"
                            )

                            ForEach(vault.conflicts) { conflict in
                                VStack(alignment: .leading, spacing: KFLayout.stackGap) {
                                    HStack(spacing: KFSpace.s12) {
                                        PlatformLogoView(domain: conflict.domain, title: conflict.itemTitle, size: KFSize.logoMd)
                                        VStack(alignment: .leading, spacing: KFSpace.s2) {
                                            Text(conflict.itemTitle)
                                                .font(.kf(.headline))
                                                .foregroundStyle(Indigo21.ink)
                                            Text("\(conflict.domain) · \(conflict.branches.count) 个并行分支")
                                                .font(.kf(.footnote))
                                                .foregroundStyle(Indigo21.danger)
                                        }
                                    }

                                    ForEach(conflict.branches, id: \.revisionID) { branch in
                                        branchCard(conflict: conflict, branch: branch)
                                    }
                                }
                            }
                        }

                        IndigoPrimaryButton("返回同步") { dismiss() }
                    }
                    .padding(.top, KFSpace.s8)
                }
                .padding(.horizontal, KFLayout.gutter)
                .padding(.bottom, KFFlowInset.scrollBottom)
                .frame(maxWidth: KFLayout.contentMaxWidth)
                .frame(maxWidth: .infinity)
            }

            if let toast {
                DesignToastBanner(toast).padding(.bottom, KFFlowInset.toastAboveTabBar)
            }
        }
        #if os(iOS)
        .toolbar(.hidden, for: .navigationBar)
        #endif
    }

    private func branchCard(conflict: ConflictBranch, branch: LoginItem) -> some View {
        let isShown = revealedRevIDs.contains(branch.revisionID)
        return GroupedCard(padding: KFLayout.cardPadding) {
            VStack(alignment: .leading, spacing: KFSpace.s12) {
                HStack(spacing: KFLayout.inlineGap) {
                    Text(branch.authorDeviceName)
                        .font(.kf(.headline))
                        .foregroundStyle(Indigo21.brand)
                        .lineLimit(1)
                    Spacer(minLength: KFSpace.s4)
                    Text(branch.shortRevisionHex)
                        .font(.kf(.footnote).monospaced())
                        .foregroundStyle(Indigo21.muted)
                }
                HStack(spacing: KFLayout.inlineGap) {
                    Text("用户名")
                        .font(.kf(.callout))
                        .foregroundStyle(Indigo21.sub)
                    Spacer(minLength: KFSpace.s8)
                    Text(branch.username)
                        .font(.kf(.body, weight: .medium))
                        .foregroundStyle(Indigo21.ink)
                        .lineLimit(1)
                }
                HStack(spacing: KFLayout.inlineGap) {
                    Text("密码")
                        .font(.kf(.callout))
                        .foregroundStyle(Indigo21.sub)
                    Spacer(minLength: KFSpace.s8)
                    Text(isShown ? branch.password : "••••••••••••")
                        .font(.kf(.code))
                        .foregroundStyle(Indigo21.ink)
                        .lineLimit(1)
                    KFGhostIconButton(isShown ? "eye.slash" : "eye", tint: Indigo21.sub) {
                        if isShown { revealedRevIDs.remove(branch.revisionID) }
                        else { revealedRevIDs.insert(branch.revisionID) }
                    }
                }
                if !branch.notes.isEmpty {
                    Text(branch.notes)
                        .kfText(.footnote)
                        .foregroundStyle(Indigo21.sub)
                }
                IndigoSecondaryButton("采纳此分支并写入双父合并", size: .medium) {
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
        }
    }
}

public struct TrustedDevicesView: View {
    @ObservedObject var vault: VaultController
    @Environment(\.dismiss) private var dismiss

    public var body: some View {
        ZStack {
            Indigo21.bg.ignoresSafeArea()
            VStack(alignment: .leading, spacing: 0) {
                KFNavBar("已授权设备", onBack: { dismiss() })

                VStack(alignment: .leading, spacing: KFLayout.stackGap) {
                    KFPageIntro("受信任的设备", subtitle: "仅显示「\(vault.activeProfile?.displayName ?? "")」已授权的设备。")
                        .padding(.bottom, KFSpace.s8)

                    GroupedCard {
                        KFKeyValueRow("此 iPhone", value: "本机")

                        if let peers = vault.activeProfile?.trustedPeers {
                            ForEach(peers) { peer in
                                InsetDivider()
                                KFKeyValueRow(peer.name, value: "已配对")
                            }
                        }
                    }

                    Text("设备遗失后，请在 Mac 上撤销设备授权并轮换密钥。仅断开群晖连接不会撤销旧密钥。")
                        .kfText(.footnote)
                        .foregroundStyle(Indigo21.sub)
                        .padding(.horizontal, KFLayout.rowPaddingH)
                }
                .padding(.top, KFSpace.s8)

                Spacer()

                NavigationLink {
                    FaceToFacePairingView(vault: vault)
                } label: {
                    KFButtonLabel("配对新设备", systemImage: "plus")
                }
                .buttonStyle(KFPressStyle())
                .padding(.bottom, KFFlowInset.scrollBottom)
            }
            .padding(.horizontal, KFLayout.gutter)
            .frame(maxWidth: KFLayout.contentMaxWidth)
            .frame(maxWidth: .infinity)
        }
        #if os(iOS)
        .toolbar(.hidden, for: .navigationBar)
        #endif
    }
}
