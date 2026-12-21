import KeyfoldCore
import SwiftUI

extension View {
    func mobileDetail(_ title: String, vault: VaultController) -> some View {
        self
            .navigationTitle(title)
            #if os(iOS)
            .navigationBarTitleDisplayMode(.inline)
            .toolbar(.visible, for: .navigationBar)
            .toolbar(.hidden, for: .tabBar)
            #endif
            .toolbar {
                ToolbarItem(placement: .primaryAction) {
                    Button { vault.lockCurrentSession() } label: { Image(systemName: "lock") }
                        .accessibilityLabel(kfTr("app.lockNow"))
                }
            }
    }
}

struct SettingsBody<Content: View>: View {
    @ViewBuilder var content: () -> Content

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 21, content: content)
                .padding(.horizontal, Indigo21.gutter)
                .padding(.top, 8)
                .padding(.bottom, 28)
                .frame(maxWidth: 680)
                .frame(maxWidth: .infinity)
        }
        .background(Indigo21.bg.ignoresSafeArea())
    }
}

struct SettingsGroup<Content: View>: View {
    let title: String
    var value: String? = nil
    @ViewBuilder var content: () -> Content

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack {
                Text(title).font(.system(size: 13.5, weight: .semibold))
                Spacer()
                if let value { Text(value).font(.system(size: 13)) }
            }
            .foregroundStyle(Indigo21.sub)
            .padding(.horizontal, 6)
            .accessibilityAddTraits(.isHeader)
            GroupedCard(content: content)
        }
    }
}

struct SettingsRow: View {
    let icon: String
    let title: String
    var subtitle: String? = nil
    var value: String? = nil
    var valueColor: Color = Indigo21.sub
    var disclosure = true

    var body: some View {
        HStack(spacing: 12) {
            KeyfoldIconTile(icon)
            VStack(alignment: .leading, spacing: 3) {
                ViewThatFits(in: .horizontal) {
                    HStack(spacing: 8) {
                        name.fixedSize(horizontal: true, vertical: false)
                        Spacer(minLength: 0)
                        detail.fixedSize(horizontal: true, vertical: false)
                    }
                    VStack(alignment: .leading, spacing: 3) {
                        name
                        detail
                    }
                }
                if let subtitle {
                    Text(subtitle).font(.system(size: 13.5)).foregroundStyle(Indigo21.sub)
                }
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            .fixedSize(horizontal: false, vertical: true)
            if disclosure {
                Image(systemName: "chevron.right")
                    .font(.system(size: 12, weight: .bold))
                    .foregroundStyle(Indigo21.hint)
                    .accessibilityHidden(true)
            }
        }
        .multilineTextAlignment(.leading)
        .padding(.horizontal, 16)
        .padding(.vertical, 10)
        .frame(minHeight: subtitle == nil ? 58 : 74)
        .contentShape(Rectangle())
    }

    private var name: some View {
        Text(title).font(.system(size: 16.5, weight: .medium)).foregroundStyle(Indigo21.ink)
    }

    @ViewBuilder private var detail: some View {
        if let value { Text(value).font(.system(size: 14.5)).foregroundStyle(valueColor) }
    }
}

struct MobileSettingsLink<Destination: View>: View {
    let icon: String
    let title: String
    var subtitle: String? = nil
    var value: String? = nil
    var valueColor: Color = Indigo21.sub
    @ViewBuilder var destination: () -> Destination

    var body: some View {
        NavigationLink(destination: destination) {
            SettingsRow(icon: icon, title: title, subtitle: subtitle, value: value, valueColor: valueColor)
        }
        .buttonStyle(.plain)
    }
}

struct RecoveryCardLabel: View {
    var body: some View {
        HStack(spacing: 8) {
            VStack(alignment: .leading, spacing: 5) {
                Text(kfTr("settings.kit")).font(.system(size: 20, weight: .semibold))
                Text(kfTr("settings.kitHint")).font(.system(size: 13.5)).foregroundStyle(Indigo21.brandPale)
                HStack(spacing: 4) {
                    Text(kfTr("settings.verify"))
                    Image(systemName: "chevron.right").font(.caption2.bold())
                }
                .font(.system(size: 13, weight: .medium))
                .padding(.horizontal, 12).padding(.vertical, 6)
                .background(.white.opacity(0.16), in: Capsule())
                .padding(.top, 7)
            }
            .fixedSize(horizontal: false, vertical: true)
            Spacer(minLength: 0)
            ZStack {
                RoundedRectangle(cornerRadius: 9)
                    .fill(Indigo21.keyhole)
                    .rotationEffect(.degrees(-10)).offset(x: -6, y: -3)
                VStack(alignment: .leading, spacing: 10) {
                    KeyfoldCompactMark(size: 28, monochromeWhite: true)
                        .colorMultiply(Indigo21.brandBase)
                    HStack {
                        Capsule().frame(height: 3)
                        Capsule().frame(width: 16, height: 3)
                    }.foregroundStyle(Indigo21.brandRim)
                }
                .padding(10)
                .background(LinearGradient(colors: [.white, Indigo21.brandMid], startPoint: .topLeading, endPoint: .bottomTrailing),
                            in: RoundedRectangle(cornerRadius: 9))
                .rotationEffect(.degrees(10))
            }
            .frame(width: 94, height: 62)
            .accessibilityHidden(true)
        }
        .multilineTextAlignment(.leading)
        .foregroundStyle(.white)
        .padding(20)
        .frame(minHeight: 130)
        .background {
            Indigo21.heroGradient
            EtchedWavesView(opacity: 0.35).blendMode(.screen)
        }
        .clipShape(RoundedRectangle(cornerRadius: 22, style: .continuous))
    }
}

extension VaultController {
    var quickLabel: String {
        switch quickMode {
        case 1: return kfTr("settings.quickUnlock", ["method": biometricName])
        case 2: return kfTr("settings.quickUnlock", ["method": deviceCredentialName])
        default: return kfTr("quick.either")
        }
    }
}

private var deviceCredentialName: String {
    #if os(macOS)
    kfTr("quick.mac")
    #else
    kfTr("quick.ios")
    #endif
}

struct DeviceUnlockSettings: View {
    @ObservedObject var vault: VaultController
    @State private var errorMessage: String?

    private func save(_ mode: Int, _ hours: Int) {
        do {
            try vault.configureQuickUnlock(mode: mode, hours: hours)
            errorMessage = nil
        } catch {
            errorMessage = kfTr(error as? KeyfoldCryptoError == .authenticationFailed ? "quick.passwordFirst" : "quick.setupFailed")
        }
    }

    private func method(_ mask: Int, _ title: String, _ icon: String) -> some View {
        Toggle(isOn: Binding(
            get: { vault.quickMode & mask != 0 },
            set: { value in save(value ? vault.quickMode | mask : vault.quickMode & ~mask, vault.quickHours) }
        )) {
            SettingsRow(icon: icon, title: title, disclosure: false)
        }
        .toggleStyle(.switch)
        .tint(Indigo21.action)
        .padding(.trailing, 16)
        .disabled(vault.passwordVerifiedAt == 0)
    }

    var body: some View {
        SettingsGroup(title: kfTr("quick.title")) {
            #if os(macOS)
            method(1, "Touch ID", "touchid")
            #else
            method(1, biometricName, biometricName == "Touch ID" ? "touchid" : "faceid")
            #endif
            InsetDivider(leading: 62)
            method(2, deviceCredentialName, "lock")
            if vault.quickMode != 0 {
                InsetDivider(leading: 62)
                HStack {
                    SettingsRow(icon: "clock", title: kfTr("quick.period"), disclosure: false)
                    Picker(kfTr("quick.period"), selection: Binding(
                        get: { vault.quickHours },
                        set: { save(vault.quickMode, $0) }
                    )) {
                        ForEach(VaultController.quickPeriods, id: \.self) { h in
                            Text(kfTr("quick.h\(h)")).tag(h)
                        }
                    }
                    .labelsHidden().pickerStyle(.menu).fixedSize()
                    .disabled(vault.passwordVerifiedAt == 0)
                }.padding(.trailing, 16)
            }
            VStack(alignment: .leading, spacing: 8) {
                Text(kfTr(vault.passwordVerifiedAt == 0 ? "quick.passwordFirst" : "quick.hint"))
                    .foregroundStyle(Indigo21.sub)
                if vault.passwordVerifiedAt == 0 && vault.quickMode != 0 {
                    Button(kfTr("quick.off"), role: .destructive) { save(0, vault.quickHours) }
                }
                if let errorMessage {
                    Text(errorMessage).foregroundStyle(Indigo21.danger)
                }
            }
            .font(.footnote)
            .fixedSize(horizontal: false, vertical: true)
            .frame(maxWidth: .infinity, alignment: .leading)
            .padding(.horizontal, 16).padding(.bottom, 14)
        }
        .onAppear { vault.refreshBiometricQuickUnlockFlag() }
    }
}
