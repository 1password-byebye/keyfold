import KeyfoldCore
import SwiftUI

/// Public help is also accessible before creating a local identity.
struct SupportLinks: View {
    @ObservedObject private var language = KeyfoldLocalizationManager.shared

    private var titles: (privacy: String, support: String) {
        switch language.effectiveLprojCode {
        case "zh-Hans": ("隐私政策", "技术支持")
        case "zh-Hant": ("隱私權政策", "技術支援")
        case "ja": ("プライバシーポリシー", "サポート")
        case "ru": ("Конфиденциальность", "Поддержка")
        default: ("Privacy Policy", "Support")
        }
    }

    var body: some View {
        let anchor = language.effectiveLprojCode.hasPrefix("zh") ? "#zh" : "#en"
        let site = "https://1password-byebye.github.io/keyfold/"
        if let privacy = URL(string: site + "privacy.html" + anchor),
           let support = URL(string: site + anchor) {
            HStack(spacing: KFSpace.s24) {
                Link(titles.privacy, destination: privacy)
                Link(titles.support, destination: support)
            }
            .font(.kf(.footnote, weight: .medium))
            .tint(Indigo21.brand)
            .frame(maxWidth: .infinity, minHeight: KFSize.controlMd)
        }
    }
}
