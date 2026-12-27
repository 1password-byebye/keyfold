import KeyfoldCore
import SwiftUI
import UniformTypeIdentifiers
#if os(macOS)
import AppKit
#endif

/// Cold-launch Welcome screen matching `docs/design/ios/flows.js` (`screens.welcome`).
public struct WelcomeView: View {
    @ObservedObject var vault: VaultController
    @ObservedObject private var i18n = KeyfoldLocalizationManager.shared
    let onCreateNew: () -> Void
    let onStartPairing: () -> Void
    let onStartRecovery: () -> Void
    let onGoUnlock: () -> Void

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

            GeometryReader { proxy in
                ScrollView {
                    VStack(spacing: 0) {
                        HStack {
                            Spacer()
                            KeyfoldLanguageMenuButton()
                        }
                        .padding(.top, 8)

                        KeyfoldHeroArt(iconSize: 104, height: 230)

                        Text("Keyfold")
                            .font(.system(size: 36, weight: .heavy))
                            .tracking(-1.1)
                            .foregroundStyle(Indigo21.ink)

                        Text(kfTr("app.tagline"))
                            .font(.system(size: 17))
                            .foregroundStyle(Indigo21.sub)
                            .padding(.top, 4)

                        VStack(alignment: .leading, spacing: 16) {
                            valueProp(icon: "person.crop.circle.badge.xmark", title: kfTr("ui.welcomeNoAccount"), detail: kfTr("ui.welcomeNoAccountSub"))
                            valueProp(icon: "lock.shield", title: kfTr("ui.welcomeE2E"), detail: kfTr("ui.welcomeE2ESub"))
                            valueProp(icon: "laptopcomputer.and.iphone", title: kfTr("ui.welcomeDirect"), detail: kfTr("ui.welcomeDirectSub"))
                        }
                        .frame(maxWidth: 400, alignment: .leading)
                        .padding(.top, 30)

                        Spacer(minLength: 28)

                        VStack(spacing: 12) {
                            IndigoPrimaryButton(kfTr(vault.profiles.isEmpty ? "auth.createFirst" : "auth.createNew"), action: onCreateNew)

                            Button(action: onStartPairing) {
                                Text(kfTr("auth.receivePairing"))
                                    .font(.system(size: 17, weight: .semibold))
                                    .foregroundStyle(Indigo21.brand)
                                    .frame(maxWidth: .infinity, minHeight: 54)
                                    .contentShape(Capsule())
                            }
                            .buttonStyle(.plain)
                            .keyfoldGlass(in: Capsule(), interactive: true)

                            HStack(spacing: 18) {
                                Button(kfTr("backup.restore"), action: onStartRecovery)
                                if !vault.profiles.isEmpty {
                                    Text("·").foregroundStyle(Indigo21.hint).accessibilityHidden(true)
                                    Button(kfTr("auth.unlockBtn"), action: onGoUnlock)
                                }
                            }
                            .font(.system(size: 15, weight: .semibold))
                            .foregroundStyle(Indigo21.brand)
                            .buttonStyle(.plain)
                            .frame(minHeight: 44)
                        }

                        SupportLinks()
                            .padding(.bottom, 4)
                    }
                    .padding(.horizontal, 28)
                    .frame(maxWidth: 520)
                    .frame(maxWidth: .infinity)
                    .frame(minHeight: proxy.size.height)
                }
                .scrollBounceBehavior(.basedOnSize)
            }
        }
    }

    private func valueProp(icon: String, title: String, detail: String) -> some View {
        HStack(alignment: .top, spacing: 14) {
            KeyfoldIconTile(icon, size: 40)
                .accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 2) {
                Text(title)
                    .font(.system(size: 16, weight: .semibold))
                    .foregroundStyle(Indigo21.ink)
                Text(detail)
                    .font(.system(size: 14))
                    .foregroundStyle(Indigo21.sub)
                    .fixedSize(horizontal: false, vertical: true)
            }
            Spacer(minLength: 0)
        }
        .accessibilityElement(children: .combine)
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
    @State private var saveEmergencyKitInVault: Bool = true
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

    private var strength: MasterPasswordStrength {
        MasterPasswordStrength(masterPassword, identityName: displayName)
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
                Text("恢复保险库时，需要主密码、应急卡和加密备份。")
                    .font(.system(size: 16))
                    .foregroundStyle(Indigo21.sub)
            }

            GroupedCard {
                passwordFieldRow(title: "主密码", placeholder: "输入高强度主密码", text: $masterPassword, revealed: $revealPass)
                InsetDivider()
                passwordFieldRow(title: "确认主密码", placeholder: "再输入一次", text: $repeatPassword, revealed: $revealRepeat)
            }

            NewMasterPasswordMeter(strength: strength) { phrase in
                masterPassword = phrase
                repeatPassword = phrase
                revealPass = true
            }
            .padding(.horizontal, 4)

            DesignCallout(
                icon: "exclamationmark.triangle",
                title: "请牢记主密码",
                message: "Keyfold 无法找回或重置主密码。请将它和应急卡分开保管。",
                tone: .pending
            )

            IndigoPrimaryButton(
                "继续", isLoading: isWorking, disabled: !strength.isAccepted || repeatPassword.isEmpty
            ) {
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
                let kitPayload = EmergencyKitDocumentPayload(
                    profileName: receipt.profile.displayName,
                    spaceID: receipt.profile.spaceIDString,
                    emergencyKitString: receipt.emergencyKitString,
                    groups: receipt.emergencyKitGroups,
                    createdAt: receipt.profile.createdAt
                )

                EmergencyKeyCardView(
                    profileName: receipt.profile.displayName,
                    groups: receipt.emergencyKitGroups,
                    highlightThirdGroup: true
                )

                EmergencyKitExportActionsBar(payload: kitPayload) { msg in
                    showToast(msg)
                }

                GroupedCard {
                    Toggle(isOn: $saveEmergencyKitInVault) {
                        VStack(alignment: .leading, spacing: 4) {
                            Text(kfTr("kit.storeInVaultToggle"))
                                .font(.system(size: 15, weight: .semibold))
                                .foregroundStyle(Indigo21.ink)
                            Text(kfTr("kit.storeInVaultSub"))
                                .font(.system(size: 12.5))
                                .foregroundStyle(Indigo21.sub)
                                .fixedSize(horizontal: false, vertical: true)
                        }
                    }
                    .tint(Indigo21.brand)
                    .padding(.horizontal, 16)
                    .padding(.vertical, 13)
                }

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
                        if saveEmergencyKitInVault {
                            _ = try? vault.saveEmergencyKitToDefaultVault()
                        }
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

/// Shows the core's verdict on a new master password, and offers a generated passphrase.
struct NewMasterPasswordMeter: View {
    let strength: MasterPasswordStrength
    let onSuggest: (String) -> Void

    private var message: String {
        if strength.level == 0 { return kfTr("masterPassword.hint") }
        if strength.missing > 0 { return kfTr("masterPassword.missing", ["count": "\(strength.missing)"]) }
        switch strength.level {
        case 4: return kfTr("masterPassword.strong")
        case 3: return kfTr("masterPassword.good")
        case 2: return kfTr("masterPassword.fair")
        default: return kfTr("masterPassword.guessable")
        }
    }

    private var tone: Color {
        if strength.isAccepted { return Indigo21.ok }
        return strength.level == 0 || strength.missing > 0 ? Indigo21.sub : Indigo21.pending
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack(spacing: 6) {
                ForEach(1...4, id: \.self) { n in
                    Capsule()
                        .fill(n > strength.level ? Indigo21.line : strength.isAccepted ? Indigo21.ok : Indigo21.pending)
                        .frame(height: 5)
                }
            }
            .accessibilityHidden(true)
            Text(message)
                .font(.system(size: 13))
                .foregroundStyle(tone)
                .fixedSize(horizontal: false, vertical: true)
            Button {
                if let phrase = try? RustCryptoCore.suggestMasterPassword() { onSuggest(phrase) }
            } label: {
                Label(kfTr("masterPassword.suggest"), systemImage: "dice")
                    .font(.system(size: 16, weight: .semibold))
                    .foregroundStyle(Indigo21.brand)
            }
            .buttonStyle(.plain)
            .padding(.top, 6)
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

    private var strength: MasterPasswordStrength {
        MasterPasswordStrength(newPassword, identityName: vault.activeProfile?.displayName ?? "")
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
                        Text("修改后用新主密码解锁。已保存的记录和应急卡不变。")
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
                                        #if os(iOS)
                                        .textInputAutocapitalization(.never)
                                        .autocorrectionDisabled()
                                        #endif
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

                    NewMasterPasswordMeter(strength: strength) { phrase in
                        newPassword = phrase
                        repeatPassword = phrase
                        revealNew = true
                    }
                    .padding(.horizontal, 4)

                    DesignCallout(
                        icon: "exclamationmark.triangle",
                        title: "请牢记主密码",
                        message: "Keyfold 无法找回或重置主密码。请将它和应急卡分开保管。",
                        tone: .pending
                    )

                    IndigoPrimaryButton(
                        "确认修改", isLoading: isWorking,
                        disabled: oldPassword.isEmpty || !strength.isAccepted || repeatPassword.isEmpty
                    ) {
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

/// Restores an identity from a backup file or, without one, from a sync hub.
public struct RecoveryView: View {
    private let vault: VaultController?
    private let onRestored: () -> Void
    @Environment(\.dismiss) private var dismiss
    @State private var displayName: String = "恢复的身份"
    @State private var emergencyKeyInput: String = ""
    @State private var masterPassword: String = ""
    @State private var hubURL: String = ""
    @State private var spaceID: String = ""
    @State private var hubToken: String = "keyfold-dev-token"
    @State private var isWorking: Bool = false
    @State private var statusText: String?
    @State private var backupFile: URL?
    @State private var usesHub = false
    #if os(iOS)
    @State private var showFilePicker = false
    #endif

    public init(vault: VaultController? = nil, onRestored: @escaping () -> Void = {}) {
        self.vault = vault
        self.onRestored = onRestored
    }

    public var body: some View {
        NavigationStack {
            ZStack(alignment: .bottom) {
                Indigo21.bg.ignoresSafeArea()
                ScrollView {
                    if usesHub {
                        hubForm
                    } else {
                        fileForm
                    }
                }

                if usesHub, let statusText {
                    DesignToastBanner(statusText).padding(.bottom, 24)
                }
            }
            .navigationTitle(kfTr(usesHub ? "auth.recoverOffline" : "backup.restore"))
            #if os(iOS)
            .navigationBarTitleDisplayMode(.inline)
            .interactiveDismissDisabled()
            // Files from other apps can carry any type. Keyfold checks the content instead.
            .fileImporter(isPresented: $showFilePicker, allowedContentTypes: [.data]) { result in
                switch result {
                case .success(let url): Task { await check(url) }
                case .failure: statusText = kfTr("backup.failed")
                }
            }
            #endif
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button(kfTr("app.close"), action: close)
                }
            }
        }
    }

    private var fileForm: some View {
        VStack(alignment: .leading, spacing: 18) {
            VStack(alignment: .leading, spacing: 8) {
                #if os(macOS)
                // A Mac sheet does not show its navigation title.
                Text(kfTr("backup.restore")).font(.system(size: 28, weight: .bold)).foregroundStyle(Indigo21.ink)
                #endif
                Text(kfTr("backup.restoreHint")).font(.system(size: 16)).foregroundStyle(Indigo21.sub)
            }
            GroupedCard {
                Button(action: chooseBackup) {
                    HStack(spacing: 10) {
                        Image(systemName: backupFile == nil ? "doc.badge.plus" : "checkmark.circle.fill")
                        Text(backupFile?.lastPathComponent ?? kfTr("backup.choose")).lineLimit(2).truncationMode(.middle)
                        Spacer(minLength: 0)
                    }
                    .font(.system(size: 16, weight: .semibold)).foregroundStyle(Indigo21.brand)
                    .padding(.horizontal, 17).padding(.vertical, 15).contentShape(Rectangle())
                }
                .buttonStyle(.plain)
                InsetDivider()
                field(kfTr("backup.kit")) {
                    // All 14 groups stay visible, so they can be compared with the card.
                    TextField(kfTr("backup.kit"), text: $emergencyKeyInput, prompt: Text(verbatim: "KF1-XXXX-XXXX-…"),
                              axis: .vertical)
                        .font(.system(size: 15, design: .monospaced))
                        .autocorrectionDisabled()
                        #if os(iOS)
                        .textInputAutocapitalization(.characters)
                        .keyboardType(.asciiCapable)
                        #endif
                }
                InsetDivider()
                field(kfTr("backup.password")) {
                    SecureField(kfTr("backup.password"), text: $masterPassword, prompt: Text(verbatim: ""))
                        .font(.system(size: 17))
                }
            }
            if let statusText {
                Text(statusText).font(.system(size: 14)).foregroundStyle(Indigo21.danger)
                    .fixedSize(horizontal: false, vertical: true)
            }
            IndigoPrimaryButton(
                kfTr("backup.restore"), systemImage: "checkmark.shield", isLoading: isWorking,
                disabled: backupFile == nil || emergencyKeyInput.isEmpty || masterPassword.isEmpty
            ) {
                Task { await restoreFile() }
            }
            Button(kfTr("backup.noFile")) { statusText = nil; usesHub = true }
                .buttonStyle(.plain).font(.system(size: 14, weight: .semibold)).foregroundStyle(Indigo21.brand)
                .frame(maxWidth: .infinity)
                .disabled(isWorking)
        }
        .padding(Indigo21.gutter)
    }

    /// When a filled password field disappears, iOS offers to save it with the text field above it.
    /// That would put the master password and the emergency kit together into Apple Passwords.
    private func close() {
        emergencyKeyInput = ""
        masterPassword = ""
        hubToken = ""
        dismiss()
    }

    private func field(_ title: String, @ViewBuilder input: () -> some View) -> some View {
        VStack(alignment: .leading, spacing: 4) {
            Text(title).font(.system(size: 13)).foregroundStyle(Indigo21.sub)
            input().labelsHidden()
        }
        .padding(.horizontal, 17).padding(.vertical, 13)
    }

    private func chooseBackup() {
        #if os(iOS)
        showFilePicker = true
        #else
        let panel = NSOpenPanel()
        panel.allowedContentTypes = [UTType(filenameExtension: "kfbackup") ?? .data]
        guard panel.runModal() == .OK, let url = panel.url else { return }
        Task { await check(url) }
        #endif
    }

    private func check(_ url: URL) async {
        do {
            try await VaultController.checkBackup(at: url)
            backupFile = url
            statusText = nil
        } catch {
            backupFile = nil
            statusText = error.localizedDescription
        }
    }

    private func restoreFile() async {
        guard let vault, let backupFile else { return }
        isWorking = true
        statusText = nil
        defer { isWorking = false }
        do {
            _ = try await vault.restoreBackup(
                from: backupFile, emergencyKit: emergencyKeyInput, masterPassword: masterPassword
            )
            onRestored()
            close()
        } catch {
            statusText = error.localizedDescription
        }
    }

    private var hubForm: some View {
        VStack(alignment: .leading, spacing: 18) {
            VStack(alignment: .leading, spacing: 8) {
                Text("恢复保险库")
                    .font(.system(size: 28, weight: .bold))
                    .foregroundStyle(Indigo21.ink)
                Text("请准备好应急卡和主密码。恢复记录还需要加密备份或同步中心。")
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
                    Text("应急卡上的字符（以 KF1- 开头）")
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
                Text("从同步中心恢复（可选）")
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
                        Text("同步空间 ID（以 sp_ 开头）").font(.system(size: 13)).foregroundStyle(Indigo21.sub)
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
                        Text("设备令牌（不要填主密码）").font(.system(size: 13)).foregroundStyle(Indigo21.sub)
                        SecureField("KEYFOLD_AUTH_TOKEN", text: $hubToken)
                            .font(.system(size: 14.5, design: .monospaced))
                    }
                    .padding(.horizontal, 17).padding(.vertical, 12)
                }
            }

            DesignCallout(
                icon: "exclamationmark.triangle",
                title: "请核对备份时间",
                message: "备份里可能没有最新的更改。恢复后，请和另一台已配对的设备核对记录。",
                tone: .pending
            )

            IndigoPrimaryButton(
                hubURL.isEmpty ? "检查应急卡" : "从同步中心恢复",
                systemImage: "checkmark.shield",
                isLoading: isWorking
            ) {
                Task { await performRecovery() }
            }
            Button(kfTr("backup.choose")) { statusText = nil; usesHub = false }
                .buttonStyle(.plain).font(.system(size: 14, weight: .semibold)).foregroundStyle(Indigo21.brand)
                .frame(maxWidth: .infinity)
                .disabled(isWorking)
        }
        .padding(Indigo21.gutter)
    }

    private func performRecovery() async {
        do {
            _ = try RustCryptoCore.parseSecretKey(emergencyKeyInput)
        } catch {
            statusText = "应急卡内容有误，请核对全部 14 组字符。"
            return
        }

        let cleanURL = hubURL.trimmingCharacters(in: .whitespacesAndNewlines)
        let cleanSpace = spaceID.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let vault, !cleanURL.isEmpty, !cleanSpace.isEmpty, let url = URL(string: cleanURL) else {
            statusText = "应急卡格式正确。要从同步中心恢复，请填写地址、空间 ID 和设备令牌。"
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
            let summary = try await vault.syncWithTransport(client, channel: .synologyHub)
            guard summary.missingParentHex == nil, !vault.vaults.isEmpty else {
                statusText = kfTr("sync.restoreIncomplete")
                return
            }
            onRestored()
            close()
        } catch {
            statusText = "恢复失败：\(error.localizedDescription)"
        }
    }
}
