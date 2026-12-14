import KeyfoldCore
import SwiftUI

/// Compact globe menu pill for Welcome / Unlock / Toolbar screens across iOS & macOS.
public struct KeyfoldLanguageMenuButton: View {
    @ObservedObject private var i18n = KeyfoldLocalizationManager.shared

    public init() {}

    public var body: some View {
        Menu {
            ForEach(KeyfoldLocale.allCases) { loc in
                Button {
                    i18n.selectedLocale = loc
                } label: {
                    HStack {
                        Text(loc.nativeDisplayName)
                        if i18n.selectedLocale == loc {
                            Image(systemName: "checkmark")
                        }
                    }
                }
            }
        } label: {
            HStack(spacing: KFSpace.s6) {
                Image(systemName: "globe")
                    .font(.kf(.footnote, weight: .semibold))
                Text(i18n.selectedLocale.nativeDisplayName)
                    .font(.kf(.footnote, weight: .semibold))
                    .lineLimit(1)
                Image(systemName: "chevron.down")
                    .font(.kf(.micro))
            }
            .foregroundStyle(Indigo21.brand)
            .padding(.horizontal, KFSpace.s12)
            .frame(height: KFSize.controlSm)
            .background(Indigo21.card.opacity(0.96), in: Capsule())
            .overlay(Capsule().strokeBorder(Indigo21.line, lineWidth: KFSize.hairline))
        }
        #if os(macOS)
        .menuStyle(.borderlessButton)
        .fixedSize()
        #endif
    }
}

/// Full in-settings language selector row (Follow System / 简体中文 / 繁體中文 / English / 日本語 / Русский).
public struct KeyfoldLanguageSettingsRow: View {
    @ObservedObject private var i18n = KeyfoldLocalizationManager.shared

    public init() {}

    public var body: some View {
        HStack(spacing: KFSpace.s12) {
            KFSymbolTile(systemImage: "globe")
            VStack(alignment: .leading, spacing: KFSpace.s2) {
                Text(kfTr("lang.label"))
                    .font(.kf(.body, weight: .medium))
                    .foregroundStyle(Indigo21.ink)
                Text("简中 · 繁中 · EN · 日本語 · Русский")
                    .font(.kf(.footnote))
                    .foregroundStyle(Indigo21.sub)
            }
            Spacer()
            Picker("", selection: $i18n.selectedLocale) {
                ForEach(KeyfoldLocale.allCases) { loc in
                    Text(loc.nativeDisplayName).tag(loc)
                }
            }
            .labelsHidden()
            .pickerStyle(.menu)
            .tint(Indigo21.brand)
        }
        .padding(.leading, KFLayout.rowPaddingH)
        .padding(.trailing, KFSpace.s8)
        .padding(.vertical, KFLayout.rowPaddingV)
        .frame(minHeight: KFSize.listRowMin)
    }
}
