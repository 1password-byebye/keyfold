import Combine
import Foundation

/// Supported UI languages across all Keyfold clients (5 languages + Follow System).
public enum KeyfoldLocale: String, CaseIterable, Identifiable, Sendable, Equatable {
    case system = "system"
    case zhHans = "zh-Hans"
    case zhHant = "zh-Hant"
    case en = "en"
    case ja = "ja"
    case ru = "ru"

    public var id: String { rawValue }

    /// Native autonym for language picker display.
    public var nativeDisplayName: String {
        switch self {
        case .system: return kfTr("lang.system")
        case .zhHans: return "简体中文"
        case .zhHant: return "繁體中文"
        case .en: return "English"
        case .ja: return "日本語"
        case .ru: return "Русский"
        }
    }

    /// Corresponding `.lproj` folder code inside `KeyfoldCore`'s `Bundle.module`.
    public var lprojCode: String? {
        switch self {
        case .system: return nil
        case .zhHans: return "zh-Hans"
        case .zhHant: return "zh-Hant"
        case .en: return "en"
        case .ja: return "ja"
        case .ru: return "ru"
        }
    }

    public static func detectSystemLprojCode(preferredLanguages: [String] = Locale.preferredLanguages) -> String {
        for raw in preferredLanguages {
            let lower = raw.lowercased()
            if lower.hasPrefix("zh") {
                if lower.contains("hant") || lower.contains("tw") || lower.contains("hk") || lower.contains("mo") {
                    return "zh-Hant"
                }
                return "zh-Hans"
            }
            if lower.hasPrefix("ja") { return "ja" }
            if lower.hasPrefix("ru") { return "ru" }
            if lower.hasPrefix("en") { return "en" }
        }
        return "en"
    }
}

/// Thread-safe backing store so `kfTr(...)` can be called synchronously from any actor or model property.
final class KeyfoldLocaleBox: @unchecked Sendable {
    static let shared = KeyfoldLocaleBox()
    static let defaultsKey = "app.keyfold.localePreference"

    private let lock = NSLock()
    private var selected: KeyfoldLocale
    private var bundleCache: [String: Bundle] = [:]

    private init() {
        let saved = UserDefaults.standard.string(forKey: Self.defaultsKey)
        self.selected = saved.flatMap(KeyfoldLocale.init(rawValue:)) ?? .system
    }

    func currentPreference() -> KeyfoldLocale {
        lock.withLock { selected }
    }

    func setPreference(_ next: KeyfoldLocale) {
        lock.withLock { selected = next }
        UserDefaults.standard.set(next.rawValue, forKey: Self.defaultsKey)
    }

    func effectiveLprojCode(override: KeyfoldLocale? = nil) -> String {
        let pref = override ?? currentPreference()
        return pref.lprojCode ?? KeyfoldLocale.detectSystemLprojCode()
    }

    func bundle(forLproj code: String) -> Bundle? {
        lock.lock()
        if let cached = bundleCache[code] {
            lock.unlock()
            return cached
        }
        lock.unlock()

        let resolved: Bundle?
        if let path = Bundle.module.path(forResource: code, ofType: "lproj"),
           let b = Bundle(path: path) {
            resolved = b
        } else {
            resolved = nil
        }

        if let resolved {
            lock.lock()
            bundleCache[code] = resolved
            lock.unlock()
        }
        return resolved
    }
}

/// MainActor observable manager that drives instant SwiftUI re-renders when the user switches languages.
@MainActor
public final class KeyfoldLocalizationManager: ObservableObject {
    public static let shared = KeyfoldLocalizationManager()

    @Published public var selectedLocale: KeyfoldLocale {
        didSet {
            guard selectedLocale != oldValue else { return }
            KeyfoldLocaleBox.shared.setPreference(selectedLocale)
            revision &+= 1
        }
    }

    @Published public private(set) var revision: Int = 0

    private init() {
        self.selectedLocale = KeyfoldLocaleBox.shared.currentPreference()
    }

    public var effectiveLprojCode: String {
        selectedLocale.lprojCode ?? KeyfoldLocale.detectSystemLprojCode()
    }

    public var effectiveFoundationLocale: Locale {
        Locale(identifier: effectiveLprojCode)
    }
}

/// Translates a canonical Keyfold localization key (`locales/*.json`) using the bundled `.lproj/Localizable.strings`,
/// substituting named `{placeholder}` tokens safely across all 5 languages (zh-Hans, zh-Hant, en, ja, ru).
public func kfTr(
    _ key: String,
    _ params: [String: String] = [:],
    localeOverride: KeyfoldLocale? = nil
) -> String {
    let sentinel = "\u{0007}KF_MISSING\u{0007}"
    let primaryCode = KeyfoldLocaleBox.shared.effectiveLprojCode(override: localeOverride)

    var raw = KeyfoldLocaleBox.shared
        .bundle(forLproj: primaryCode)?
        .localizedString(forKey: key, value: sentinel, table: "Localizable")

    if raw == nil || raw == sentinel {
        raw = KeyfoldLocaleBox.shared
            .bundle(forLproj: "en")?
            .localizedString(forKey: key, value: sentinel, table: "Localizable")
    }
    if raw == nil || raw == sentinel {
        raw = KeyfoldLocaleBox.shared
            .bundle(forLproj: "zh-Hans")?
            .localizedString(forKey: key, value: sentinel, table: "Localizable")
    }

    var result = (raw == nil || raw == sentinel) ? key : raw!
    if !params.isEmpty {
        for (name, val) in params {
            result = result.replacingOccurrences(of: "{\(name)}", with: val)
        }
    }
    return result
}
