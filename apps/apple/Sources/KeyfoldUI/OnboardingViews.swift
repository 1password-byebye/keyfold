import KeyfoldCore
import SwiftUI

/// Cold-launch Welcome screen matching `docs/design/ios/flows.js` (`screens.welcome`).
public struct WelcomeView: View {
    @ObservedObject var vault: VaultController
    @ObservedObject private var i18n = KeyfoldLocalizationManager.shared
    let onCreateNew: () -> Void
    let onStartPairing: () -> Void
    let onStartRecovery: () -> Void
    let onGoUnlock: () -> Void

    @State private var showImportOptions: Bool = false

    public init(
        vault: VaultController,
        onCreateNew: @escaping () -> Void,
        onStartPairing: @escaping () -> Void,
        onStartRecovery: @escaping () -> Void,
        onGoUnlock: @escaping () -> Void
    ) {
        self.vault = vault
        self.onCreateNew = onCreateNew
        self.onStartPairing = onStartPairing
        self.onStartRecovery = onStartRecovery
        self.onGoUnlock = onGoUnlock
    }

    public var body: some View {
        ZStack {
            AmbientLockBackground()

            VStack(spacing: 0) {
                HStack {
                    Spacer()
                    KeyfoldLanguageMenuButton()
                }
                .padding(.top, 8)

                Spacer(minLength: 16)

                ZStack {
                    EtchedWavesView(opacity: 0.075)
                        .frame(height: 220)
                    KeyfoldFoldArtwork(width: 148)
                }
                .frame(height: 158)

                Text("Keyfold")
                    .font(.system(size: 41, weight: .bold))
                    .tracking(-1.5)
                    .foregroundStyle(Indigo21.ink)
                    .padding(.top, 10)

                Text(kfTr("app.tagline"))
                    .font(.system(size: 16))
                    .foregroundStyle(Indigo21.sub)
                    .padding(.top, 6)

                Text(kfTr("auth.welcomeMeta"))
                    .font(.system(size: 15))
                    .lineSpacing(5)
                    .foregroundStyle(Indigo21.sub)
                    .multilineTextAlignment(.center)
                    .padding(.top, 42)

                Spacer(minLength: 30)

                VStack(spacing: 12) {
                    IndigoPrimaryButton(kfTr("auth.createFirst"), action: onCreateNew)

                    IndigoSecondaryButton(kfTr("auth.receivePairing")) {
                        showImportOptions = true
                    }

                    if !vault.profiles.isEmpty {
                        Button(action: onGoUnlock) {
                            HStack(spacing: 4) {
                                Text(kfTr("auth.unlockBtn"))
                                Image(systemName: "chevron.right")
                                    .font(.system(size: 12, weight: .bold))
                            }
                            .font(.system(size: 16, weight: .semibold))
                            .foregroundStyle(Indigo21.brand)
                            .frame(minHeight: 44)
                        }
                        .buttonStyle(.plain)
                        .padding(.top, 4)
                    }
                }
                SupportLinks()
                    .padding(.bottom, 4)
            }
            .padding(.horizontal, 30)
        }
        .sheet(isPresented: $showImportOptions) {
            ImportOptionsSheet(
                onPair: {
                    showImportOptions = false
                    onStartPairing()
                },
                onRecover: {
                    showImportOptions = false
                    onStartRecovery()
                }
            )
            .presentationDetents([.height(270)])
            .presentationDragIndicator(.visible)
        }
    }
}

private struct ImportOptionsSheet: View {
    let onPair: () -> Void
    let onRecover: () -> Void
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            HStack {
                Text("导入已有身份")
                    .font(.system(size: 19, weight: .semibold))
                    .foregroundStyle(Indigo21.ink)
                Spacer()
                Button { dismiss() } label: {
                    Image(systemName: "xmark")
                        .font(.system(size: 15, weight: .semibold))
                        .foregroundStyle(Indigo21.sub)
                        .frame(width: 34, height: 34)
                        .background(Indigo21.tray, in: Circle())
                }
                .buttonStyle(.plain)
            }

            GroupedCard {
                Button(action: onPair) {
                    HStack(spacing: 12) {
                        tileIcon("qrcode.viewfinder")
                        VStack(alignment: .leading, spacing: 3) {
                            Text("面对面配对")
                                .font(.system(size: 16, weight: .semibold))
                                .foregroundStyle(Indigo21.ink)
                            Text("使用已解锁的旧设备扫码")
                                .font(.system(size: 13.5))
                                .foregroundStyle(Indigo21.sub)
                        }
                        Spacer()
                        Image(systemName: "chevron.right")
                            .font(.system(size: 13, weight: .semibold))
                            .foregroundStyle(Indigo21.hint)
                    }
                    .padding(.horizontal, 16)
                    .padding(.vertical, 13)
                }
                .buttonStyle(.plain)

                InsetDivider(leading: 62)

                Button(action: onRecover) {
                    HStack(spacing: 12) {
                        tileIcon("creditcard")
                        VStack(alignment: .leading, spacing: 3) {
                            Text("从应急卡恢复")
                                .font(.system(size: 16, weight: .semibold))
                                .foregroundStyle(Indigo21.ink)
                            Text("准备加密备份和对应的主密码")
                                .font(.system(size: 13.5))
                                .foregroundStyle(Indigo21.sub)
                        }
                        Spacer()
                        Image(systemName: "chevron.right")
                            .font(.system(size: 13, weight: .semibold))
                            .foregroundStyle(Indigo21.hint)
                    }
                    .padding(.horizontal, 16)
                    .padding(.vertical, 13)
                }
                .buttonStyle(.plain)
            }
            Spacer(minLength: 0)
        }
        .padding(.horizontal, Indigo21.gutter)
        .padding(.top, 20)
        .background(Indigo21.bg.ignoresSafeArea())
    }

    private func tileIcon(_ sym: String) -> some View {
        Image(systemName: sym)
            .font(.system(size: 17, weight: .medium))
            .foregroundStyle(Indigo21.brand)
            .frame(width: 34, height: 34)
            .background(Indigo21.tint, in: RoundedRectangle(cornerRadius: 11, style: .continuous))
    }
}

/// 3-Step Onboarding Flow matching `create-identity`, `create-password`, `create-emergency` in `flows.js`.
public struct CreateIdentityWizardView: View {
    @ObservedObject var vault: VaultController
    let onCancel: () -> Void
    let onCompleted: () -> Void

    @State private var step: Int = 1
    @State private var displayName: String = "个人"
    @State private var selectedGlyph: IdentityGlyph = .user
    @State private var masterPassword: String = ""
    @State private var repeatPassword: String = ""
    @State private var revealPass: Bool = false
    @State private var revealRepeat: Bool = false

    @State private var receipt: CreatedIdentityReceipt?
    @State private var verifyG3Input: String = ""
    @State private var isWorking: Bool = false
    @State private var toastMessage: String?

    public init(
        vault: VaultController,
        onCancel: @escaping () -> Void,
        onCompleted: @escaping () -> Void
    ) {
        self.vault = vault
        self.onCancel = onCancel
        self.onCompleted = onCompleted
    }

    private var strengthLevel: Int {
        min(4, masterPassword.count / 4)
    }

    private var g3Expected: String {
        guard let groups = receipt?.emergencyKitGroups, groups.count >= 3 else { return "" }
        return groups[2]
    }

    public var body: some View {
        ZStack(alignment: .bottom) {
            Indigo21.bg.ignoresSafeArea()

            VStack(spacing: 0) {
                // Top navigation with 3-bar stepper (`steps(num)`)
                HStack {
                    if step < 3 {
                        IndigoRoundButton(systemImage: "chevron.left") {
                            if step == 1 {
                                onCancel()
                            } else {
                                step -= 1
                            }
                        }
                    } else {
                        Color.clear.frame(width: 44, height: 44)
                    }

                    Spacer()

                    HStack(spacing: 5) {
                        ForEach(1...3, id: \.self) { n in
                            Capsule()
                                .fill(n <= step ? Indigo21.brand : Indigo21.line)
                                .frame(width: 31, height: 5)
                        }
                    }

                    Spacer()
                    Color.clear.frame(width: 44, height: 44)
                }
                .padding(.horizontal, Indigo21.gutter)
                .padding(.top, 12)
                .padding(.bottom, 8)

                ScrollView {
                    VStack(alignment: .leading, spacing: 18) {
                        if step == 1 {
                            step1View
                        } else if step == 2 {
                            step2View
                        } else {
                            step3View
                        }
                    }
                    .padding(.horizontal, Indigo21.gutter)
                    .padding(.top, 10)
                    .padding(.bottom, 32)
                }
            }

            if let toastMessage {
                DesignToastBanner(toastMessage)
                    .padding(.bottom, 24)
            }
        }
    }

    private var step1View: some View {
        VStack(alignment: .leading, spacing: 18) {
            VStack(alignment: .leading, spacing: 8) {
                Text("创建本机身份")
                    .font(.system(size: 28, weight: .bold))
                    .foregroundStyle(Indigo21.ink)
                Text("为身份取个名字，方便区分生活和工作。")
                    .font(.system(size: 16))
                    .foregroundStyle(Indigo21.sub)
            }

            VStack(spacing: 10) {
                IdentityAvatarView(glyph: selectedGlyph, size: 74)
                    .shadow(color: Indigo21.brandBase.opacity(0.22), radius: 12, y: 6)
                Text(displayName.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty ? "新身份" : displayName)
                    .font(.system(size: 19, weight: .semibold))
                    .foregroundStyle(Indigo21.ink)
            }
            .frame(maxWidth: .infinity)
            .padding(.vertical, 14)

            GroupedCard {
                VStack(alignment: .leading, spacing: 4) {
                    Text("身份名称")
                        .font(.system(size: 13))
                        .foregroundStyle(Indigo21.sub)
                    TextField("例如，个人或工作", text: $displayName)
                        .font(.system(size: 17))
                        .foregroundStyle(Indigo21.ink)
                }
                .padding(.horizontal, 17)
                .padding(.vertical, 14)
            }

            VStack(alignment: .leading, spacing: 12) {
                Text("身份图标")
                    .font(.system(size: 19, weight: .semibold))
                    .foregroundStyle(Indigo21.ink)

                HStack {
                    ForEach(IdentityGlyph.allCases, id: \.self) { glyph in
                        let isSelected = selectedGlyph == glyph
                        Button {
                            selectedGlyph = glyph
                        } label: {
                            Image(systemName: glyph.sfSymbol)
                                .font(.system(size: 19, weight: .semibold))
                                .foregroundStyle(isSelected ? .white : Indigo21.brand)
                                .frame(width: 48, height: 48)
                                .background(isSelected ? Indigo21.action : Indigo21.card, in: Circle())
                                .overlay(
                                    Circle().stroke(isSelected ? Indigo21.brand : .clear, lineWidth: 2)
                                        .padding(-3)
                                )
                                .shadow(color: Color.black.opacity(0.05), radius: 6, y: 2)
                        }
                        .buttonStyle(.plain)
                        .accessibilityLabel(glyph.label)
                        if glyph != IdentityGlyph.allCases.last {
                            Spacer()
                        }
                    }
                }
                .padding(.horizontal, 6)
            }

            Text("身份名称仅显示在本机。每个身份都有独立的主密码和同步设置。")
                .font(.system(size: 14))
                .foregroundStyle(Indigo21.sub)
                .padding(.horizontal, 4)

            IndigoPrimaryButton("继续") {
                let clean = displayName.trimmingCharacters(in: .whitespacesAndNewlines)
                if clean.isEmpty {
                    showToast("请填写身份名称")
                } else if vault.profiles.contains(where: { $0.displayName == clean }) {
                    showToast("请选择其他名称，以便区分身份")
                } else {
                    displayName = clean
                    step = 2
                }
            }
            .padding(.top, 16)
        }
    }

    private var step2View: some View {
        VStack(alignment: .leading, spacing: 16) {
            VStack(alignment: .leading, spacing: 8) {
                Text("设置主密码")
                    .font(.system(size: 28, weight: .bold))
                    .foregroundStyle(Indigo21.ink)
                Text("在新设备上恢复保险库时，需要主密码和应急卡中的密钥。")
                    .font(.system(size: 16))
                    .foregroundStyle(Indigo21.sub)
            }

            GroupedCard {
                passwordFieldRow(title: "主密码", placeholder: "输入高强度主密码", text: $masterPassword, revealed: $revealPass)
                InsetDivider()
                passwordFieldRow(title: "确认主密码", placeholder: "再输入一次", text: $repeatPassword, revealed: $revealRepeat)
            }

            // 4-bar meter (`passMeter`)
            HStack(spacing: 6) {
                ForEach(1...4, id: \.self) { n in
                    Capsule()
                        .fill(n <= strengthLevel ? Indigo21.brand : Indigo21.line)
                        .frame(height: 5)
                }
                Text("\(masterPassword.count) 位")
                    .font(.system(size: 13))
                    .monospacedDigit()
                    .foregroundStyle(Indigo21.sub)
                    .padding(.leading, 4)
            }
            .padding(.horizontal, 4)

            Button {
                if let phrase = try? RustCryptoCore.generatePassphrase(wordCount: 4) {
                    masterPassword = phrase
                    repeatPassword = phrase
                    revealPass = true
                }
            } label: {
                HStack(spacing: 6) {
                    Image(systemName: "sparkles")
                    Text("使用建议词组")
                }
                .font(.system(size: 16, weight: .semibold))
                .foregroundStyle(Indigo21.brand)
            }
            .buttonStyle(.plain)
            .padding(.leading, 4)

            DesignCallout(
                icon: "exclamationmark.triangle",
                title: "请牢记主密码",
                message: "Keyfold 无法找回或重置主密码。请将它和应急卡分开保管。",
                tone: .pending
            )

            IndigoPrimaryButton("继续", isLoading: isWorking) {
                Task { await createIdentityNow() }
            }
            .padding(.top, 14)
        }
    }

    private var step3View: some View {
        VStack(alignment: .leading, spacing: 18) {
            VStack(alignment: .leading, spacing: 8) {
                Text("保存离线应急卡")
                    .font(.system(size: 28, weight: .bold))
                    .foregroundStyle(Indigo21.ink)
                Text("抄下全部 \(receipt?.emergencyKitGroups.count ?? 14) 组字符，放在安全的地方。")
                    .font(.system(size: 16))
                    .foregroundStyle(Indigo21.sub)
            }

            if let receipt {
                EmergencyKeyCardView(
                    profileName: receipt.profile.displayName,
                    groups: receipt.emergencyKitGroups,
                    highlightThirdGroup: true
                )

                Text("确认抄录无误")
                    .font(.system(size: 19, weight: .semibold))
                    .foregroundStyle(Indigo21.ink)

                GroupedCard {
                    VStack(alignment: .leading, spacing: 4) {
                        Text("输入高亮的第 3 组字符")
                            .font(.system(size: 13))
                            .foregroundStyle(Indigo21.sub)
                        TextField("4 位字符", text: $verifyG3Input)
                            .font(.system(size: 17, design: .monospaced))
                            .foregroundStyle(Indigo21.ink)
                            #if os(iOS)
                            .textInputAutocapitalization(.characters)
                            .autocorrectionDisabled()
                            #endif
                    }
                    .padding(.horizontal, 17)
                    .padding(.vertical, 14)
                }

                Text("应急卡、主密码和完整加密备份需要分开保管。")
                    .font(.system(size: 14))
                    .foregroundStyle(Indigo21.sub)
                    .padding(.horizontal, 4)

                IndigoPrimaryButton("完成创建") {
                    if verifyG3Input.trimmingCharacters(in: .whitespacesAndNewlines).uppercased() == g3Expected {
                        onCompleted()
                    } else {
                        showToast("请检查第 3 组字符")
                    }
                }
                .padding(.top, 8)
            }
        }
    }

    private func passwordFieldRow(
        title: String,
        placeholder: String,
        text: Binding<String>,
        revealed: Binding<Bool>
    ) -> some View {
        HStack(spacing: 10) {
            VStack(alignment: .leading, spacing: 4) {
                Text(title)
                    .font(.system(size: 13))
                    .foregroundStyle(Indigo21.sub)
                if revealed.wrappedValue {
                    TextField(placeholder, text: text)
                        .font(.system(size: 16, design: .monospaced))
                        .foregroundStyle(Indigo21.ink)
                        #if os(iOS)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                        #endif
                } else {
                    SecureField(placeholder, text: text)
                        .font(.system(size: 17))
                        .foregroundStyle(Indigo21.ink)
                }
            }
            Button {
                revealed.wrappedValue.toggle()
            } label: {
                Image(systemName: revealed.wrappedValue ? "eye.slash" : "eye")
                    .font(.system(size: 18))
                    .foregroundStyle(Indigo21.sub)
                    .frame(width: 36, height: 36)
            }
            .buttonStyle(.plain)
        }
        .padding(.horizontal, 17)
        .padding(.vertical, 13)
    }

    private func createIdentityNow() async {
        guard !masterPassword.isEmpty, masterPassword == repeatPassword else {
            showToast("请填写两次相同的主密码")
            return
        }
        isWorking = true
        do {
            let created = try await vault.createIdentity(
                displayName: displayName,
                glyph: selectedGlyph,
                masterPassword: masterPassword
            )
            self.receipt = created
            self.masterPassword = ""
            self.repeatPassword = ""
            self.step = 3
        } catch {
            showToast(error.localizedDescription)
        }
        isWorking = false
    }

    private func showToast(_ msg: String) {
        withAnimation { toastMessage = msg }
        Task {
            try? await Task.sleep(for: .seconds(2.5))
            withAnimation {
                if toastMessage == msg { toastMessage = nil }
            }
        }
    }
}

/// Modify Master Password screen (`flows.js` `screens['change-password']`).
public struct ChangeMasterPasswordView: View {
    @ObservedObject var vault: VaultController
    @Environment(\.dismiss) private var dismiss

    @State private var oldPassword: String = ""
    @State private var newPassword: String = ""
    @State private var repeatPassword: String = ""
    @State private var revealNew: Bool = false
    @State private var isWorking: Bool = false
    @State private var toastMessage: String?

    public init(vault: VaultController) {
        self.vault = vault
    }

    public var body: some View {
        ZStack(alignment: .bottom) {
            Indigo21.bg.ignoresSafeArea()

            ScrollView {
                VStack(alignment: .leading, spacing: 18) {
                    VStack(alignment: .leading, spacing: 8) {
                        Text("设置新主密码")
                            .font(.system(size: 28, weight: .bold))
                            .foregroundStyle(Indigo21.ink)
                        Text("仅重新包装本机保险库根密钥，无需重加密全部条目。")
                            .font(.system(size: 16))
                            .foregroundStyle(Indigo21.sub)
                    }

                    GroupedCard {
                        VStack(alignment: .leading, spacing: 4) {
                            Text("当前主密码").font(.system(size: 13)).foregroundStyle(Indigo21.sub)
                            SecureField("输入当前主密码", text: $oldPassword)
                                .font(.system(size: 17))
                        }
                        .padding(.horizontal, 17).padding(.vertical, 13)

                        InsetDivider()

                        HStack {
                            VStack(alignment: .leading, spacing: 4) {
                                Text("新主密码").font(.system(size: 13)).foregroundStyle(Indigo21.sub)
                                if revealNew {
                                    TextField("输入新主密码", text: $newPassword).font(.system(size: 16, design: .monospaced))
                                } else {
                                    SecureField("输入新主密码", text: $newPassword).font(.system(size: 17))
                                }
                            }
                            Button { revealNew.toggle() } label: {
                                Image(systemName: revealNew ? "eye.slash" : "eye")
                                    .foregroundStyle(Indigo21.sub)
                            }
                            .buttonStyle(.plain)
                        }
                        .padding(.horizontal, 17).padding(.vertical, 13)

                        InsetDivider()

                        VStack(alignment: .leading, spacing: 4) {
                            Text("确认新主密码").font(.system(size: 13)).foregroundStyle(Indigo21.sub)
                            SecureField("再输入一次", text: $repeatPassword).font(.system(size: 17))
                        }
                        .padding(.horizontal, 17).padding(.vertical, 13)
                    }

                    Button {
                        if let phrase = try? RustCryptoCore.generatePassphrase(wordCount: 4) {
                            newPassword = phrase
                            repeatPassword = phrase
                            revealNew = true
                        }
                    } label: {
                        HStack(spacing: 6) {
                            Image(systemName: "sparkles")
                            Text("使用建议词组")
                        }
                        .font(.system(size: 16, weight: .semibold))
                        .foregroundStyle(Indigo21.brand)
                    }
                    .buttonStyle(.plain)

                    DesignCallout(
                        icon: "exclamationmark.triangle",
                        title: "请牢记主密码",
                        message: "Keyfold 无法找回或重置主密码。请将它和应急卡分开保管。",
                        tone: .pending
                    )

                    IndigoPrimaryButton("确认修改", isLoading: isWorking) {
                        Task { await submit() }
                    }
                }
                .padding(Indigo21.gutter)
            }

            if let toastMessage {
                DesignToastBanner(toastMessage).padding(.bottom, 24)
            }
        }
        .navigationTitle("修改主密码")
        #if os(iOS)
        .navigationBarTitleDisplayMode(.inline)
        #endif
    }

    private func submit() async {
        guard !oldPassword.isEmpty else {
            showToast("请输入当前主密码")
            return
        }
        guard !newPassword.isEmpty, newPassword == repeatPassword else {
            showToast("请填写两次相同的新主密码")
            return
        }
        isWorking = true
        do {
            try await vault.changeMasterPassword(currentPassword: oldPassword, newPassword: newPassword)
            dismiss()
        } catch {
            showToast(error.localizedDescription)
        }
        isWorking = false
    }

    private func showToast(_ msg: String) {
        withAnimation { toastMessage = msg }
        Task {
            try? await Task.sleep(for: .seconds(2.5))
            withAnimation { if toastMessage == msg { toastMessage = nil } }
        }
    }
}

/// Offline Backup & Emergency Kit Recovery screen (`flows.js` `screens.recovery`).
public struct RecoveryView: View {
    private let vault: VaultController?
    @Environment(\.dismiss) private var dismiss
    @State private var displayName: String = "恢复的身份"
    @State private var emergencyKeyInput: String = ""
    @State private var masterPassword: String = ""
    @State private var hubURL: String = ""
    @State private var spaceID: String = ""
    @State private var hubToken: String = "keyfold-dev-token"
    @State private var isWorking: Bool = false
    @State private var statusText: String?

    public init(vault: VaultController? = nil) {
        self.vault = vault
    }

    public var body: some View {
        NavigationStack {
            ZStack(alignment: .bottom) {
                Indigo21.bg.ignoresSafeArea()
                ScrollView {
                    VStack(alignment: .leading, spacing: 18) {
                        VStack(alignment: .leading, spacing: 8) {
                            Text("找回应急材料")
                                .font(.system(size: 28, weight: .bold))
                                .foregroundStyle(Indigo21.ink)
                            Text("使用对应身份的加密备份（或自建同步中心）、离线应急卡和主密码，在这台设备上恢复。")
                                .font(.system(size: 16))
                                .foregroundStyle(Indigo21.sub)
                        }

                        GroupedCard {
                            VStack(alignment: .leading, spacing: 4) {
                                Text("恢复后的本机身份名称")
                                    .font(.system(size: 13))
                                    .foregroundStyle(Indigo21.sub)
                                TextField("例如 Jianbo · 个人", text: $displayName)
                                    .font(.system(size: 16))
                            }
                            .padding(.horizontal, 17).padding(.vertical, 13)

                            InsetDivider()

                            VStack(alignment: .leading, spacing: 4) {
                                Text("离线应急卡密钥（KF1-…）")
                                    .font(.system(size: 13))
                                    .foregroundStyle(Indigo21.sub)
                                TextField("粘贴或输入 14 组应急卡字符", text: $emergencyKeyInput)
                                    .font(.system(size: 15, design: .monospaced))
                                    #if os(iOS)
                                    .textInputAutocapitalization(.characters)
                                    .autocorrectionDisabled()
                                    #endif
                            }
                            .padding(.horizontal, 17).padding(.vertical, 13)

                            InsetDivider()

                            VStack(alignment: .leading, spacing: 4) {
                                Text("对应主密码")
                                    .font(.system(size: 13))
                                    .foregroundStyle(Indigo21.sub)
                                SecureField("输入备份对应的主密码", text: $masterPassword)
                                    .font(.system(size: 17))
                            }
                            .padding(.horizontal, 17).padding(.vertical, 13)
                        }

                        if vault != nil {
                            Text("可选：从自建中心 / 群晖拉取密文恢复")
                                .font(.system(size: 16, weight: .semibold))
                                .foregroundStyle(Indigo21.ink)

                            GroupedCard {
                                VStack(alignment: .leading, spacing: 4) {
                                    Text("同步中心地址").font(.system(size: 13)).foregroundStyle(Indigo21.sub)
                                    TextField("https://nas.home.arpa:8443 或 http://127.0.0.1:8443", text: $hubURL)
                                        .font(.system(size: 14.5, design: .monospaced))
                                        #if os(iOS)
                                        .textInputAutocapitalization(.never)
                                        .autocorrectionDisabled()
                                        #endif
                                }
                                .padding(.horizontal, 17).padding(.vertical, 12)
                                InsetDivider()
                                VStack(alignment: .leading, spacing: 4) {
                                    Text("匿名空间 ID（sp_...）").font(.system(size: 13)).foregroundStyle(Indigo21.sub)
                                    TextField("sp_0123456789abcdef...", text: $spaceID)
                                        .font(.system(size: 14.5, design: .monospaced))
                                        #if os(iOS)
                                        .textInputAutocapitalization(.never)
                                        .autocorrectionDisabled()
                                        #endif
                                }
                                .padding(.horizontal, 17).padding(.vertical, 12)
                                InsetDivider()
                                VStack(alignment: .leading, spacing: 4) {
                                    Text("中心接入令牌").font(.system(size: 13)).foregroundStyle(Indigo21.sub)
                                    SecureField("KEYFOLD_AUTH_TOKEN", text: $hubToken)
                                        .font(.system(size: 14.5, design: .monospaced))
                                }
                                .padding(.horizontal, 17).padding(.vertical, 12)
                            }
                        }

                        DesignCallout(
                            icon: "exclamationmark.triangle",
                            title: "请核对备份时间",
                            message: "备份或自建中心副本可能缺少后续更改。恢复后请与可信设备直连核验。",
                            tone: .pending
                        )

                        IndigoPrimaryButton(
                            hubURL.isEmpty ? "校验应急卡格式" : "校验并从中心恢复保险库",
                            systemImage: "checkmark.shield",
                            isLoading: isWorking
                        ) {
                            Task { await performRecovery() }
                        }
                    }
                    .padding(Indigo21.gutter)
                }

                if let statusText {
                    DesignToastBanner(statusText).padding(.bottom, 24)
                }
            }
            .navigationTitle("从备份恢复")
            #if os(iOS)
            .navigationBarTitleDisplayMode(.inline)
            #endif
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("关闭") { dismiss() }
                }
            }
        }
    }

    private func performRecovery() async {
        do {
            _ = try RustCryptoCore.parseSecretKey(emergencyKeyInput)
        } catch {
            statusText = "应急卡格式或 24 位校验码有误，请核对抄录字符"
            return
        }

        let cleanURL = hubURL.trimmingCharacters(in: .whitespacesAndNewlines)
        let cleanSpace = spaceID.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let vault, !cleanURL.isEmpty, !cleanSpace.isEmpty, let url = URL(string: cleanURL) else {
            statusText = "✓ 应急卡 24 位校验码验证通过！填写自建中心地址与空间 ID 可直接拉取密文恢复"
            return
        }

        isWorking = true
        defer { isWorking = false }
        do {
            let token = hubToken
            let client = SynologyHubClient(baseURL: url, spaceID: cleanSpace, deviceAuthTokenProvider: { token })
            let wrap = try await client.fetchRootWrap()
            _ = try await vault.recoverIdentity(
                displayName: displayName,
                emergencyKit: emergencyKeyInput,
                masterPassword: masterPassword,
                wrappedRootKeyEnvelope: wrap,
                synologyEndpoint: cleanURL,
                synologyToken: token
            )
            _ = try await vault.syncWithTransport(client, channel: .synologyHub)
            dismiss()
        } catch {
            statusText = "恢复失败：\(error.localizedDescription)"
        }
    }
}
