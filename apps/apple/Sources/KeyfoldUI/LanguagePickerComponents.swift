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
            HStack(spacing: 5) {
                Image(systemName: "globe")
                    .font(.system(size: 13, weight: .semibold))
                Text(i18n.selectedLocale.nativeDisplayName)
                    .font(.system(size: 13, weight: .semibold))
                    .lineLimit(1)
                Image(systemName: "chevron.down")
                    .font(.system(size: 10, weight: .bold))
            }
            .foregroundStyle(Indigo21.brand)
            .padding(.horizontal, 12)
            .frame(height: 34)
            .background(Indigo21.card.opacity(0.92), in: Capsule())
            .overlay(Capsule().stroke(Indigo21.line, lineWidth: 0.8))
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
        HStack(spacing: 12) {
            Image(systemName: "globe")
                .font(.system(size: 16, weight: .medium))
                .foregroundStyle(Indigo21.brand)
                .frame(width: 34, height: 34)
                .background(Indigo21.tint, in: RoundedRectangle(cornerRadius: 11, style: .continuous))
            VStack(alignment: .leading, spacing: 2) {
                Text(kfTr("lang.label"))
                    .font(.system(size: 16, weight: .medium))
                    .foregroundStyle(Indigo21.ink)
                Text("简中 · 繁中 · EN · 日本語 · Русский")
                    .font(.system(size: 12.5))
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
        .padding(.horizontal, 16)
        .frame(minHeight: 58)
    }
}
