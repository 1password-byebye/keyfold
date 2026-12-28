import Foundation
import KeyfoldCore
import KeyfoldUI
import Sparkle

/// Updates the app with Sparkle, which checks the signatures of the feed and of the download, replaces
/// the app and opens it again. `MacUpdateSettings` shows the progress instead of Sparkle's own windows.
final class SparkleUpdates: MacUpdates, SPUUserDriver, SPUUpdaterDelegate {
    private static let savedOffer = "KeyfoldUpdateOffer"
    private let feed: String
    private var updater: SPUUpdater?
    /// The user asked for the offered version, so the next check goes on to download it.
    private var wanted = false
    private var expected: UInt64 = 0
    private var received: UInt64 = 0
    private var quitAndInstall: (() -> Void)?

    /// Debug and development builds keep the inactive base class.
    static func start() {
        guard !KeyfoldBuild.isDebug, let feed = KeyfoldBuild.updateFeed(version: shared.version) else { return }
        let updates = SparkleUpdates(feed: feed.absoluteString)
        do {
            try updates.updater?.start()
            shared = updates
        } catch {
            NSLog("Keyfold can’t update itself: %@", error.localizedDescription)
        }
    }

    private init(feed: String) {
        self.feed = feed
        super.init()
        let updater = SPUUpdater(hostBundle: .main, applicationBundle: .main, userDriver: self, delegate: self)
        // The defaults name the version, Sparkle and the languages of this Mac.
        updater.userAgentString = "Keyfold"
        updater.httpHeaders = ["Accept-Language": "*"]
        self.updater = updater
        automatic = UserDefaults.standard.object(forKey: "SUEnableAutomaticChecks") as? Bool
        checkedAt = updater.lastUpdateCheckDate
        if let saved = UserDefaults.standard.dictionary(forKey: Self.savedOffer)?[version] as? Data {
            offer = try? JSONDecoder().decode(Offer.self, from: saved)
        }
    }

    /// A known update is still offered after a restart, without another request. It is saved for the
    /// running version, so that it does not outlive the update.
    private func remember(_ found: Offer?) {
        offer = found
        let data = found.flatMap { try? JSONEncoder().encode($0) }
        UserDefaults.standard.set(data.map { [version: $0] }, forKey: Self.savedOffer)
    }

    // MARK: Actions of the settings

    override var supported: Bool { true }

    override func check() {
        errorKey = nil
        step = .checking
        // Does nothing during an automatic check. Its end then also answers this one.
        updater?.checkForUpdates()
    }

    /// Checks again, because the offer may be a day old.
    override func download() {
        wanted = true
        check()
        step = .downloading(0)
    }

    override func restart() { quitAndInstall?() }

    override func setAutomatic(_ on: Bool) {
        automatic = on
        updater?.automaticallyChecksForUpdates = on
    }

    // MARK: SPUUpdaterDelegate

    func feedURLString(for updater: SPUUpdater) -> String? { feed }

    /// `MacUpdateSettings` and the question after an unlock ask instead.
    func updaterShouldPromptForPermissionToCheck(forUpdates updater: SPUUpdater) -> Bool { false }

    /// The end of every check, download and installation, whoever started it.
    func updater(_ updater: SPUUpdater, didFinishUpdateCycleFor updateCheck: SPUUpdateCheck, error: (any Error)?) {
        let requested = step != .idle
        step = .idle
        wanted = false
        quitAndInstall = nil
        checkedAt = updater.lastUpdateCheckDate
        guard let error = error as NSError? else { return }
        if error.code == SUError.noUpdateError.rawValue {
            remember(nil)
        } else if requested {
            errorKey = Self.localeKey(for: error)
        }
    }

    /// Sparkle wraps the cause, such as a download with a wrong signature, in a general installation error.
    private static func localeKey(for error: NSError) -> String? {
        let causes = Array(sequence(first: error) { $0.userInfo[NSUnderlyingErrorKey] as? NSError })
        func caused(by domain: String, _ codes: Int...) -> Bool {
            causes.contains { $0.domain == domain && codes.contains($0.code) }
        }
        func caused(by codes: SUError...) -> Bool {
            causes.contains { cause in cause.domain == SUSparkleErrorDomain && codes.contains { Int($0.rawValue) == cause.code } }
        }
        if caused(by: NSPOSIXErrorDomain, Int(ENOSPC)) || caused(by: NSCocoaErrorDomain, NSFileWriteOutOfSpaceError) {
            return "update.errorStorage"
        }
        if caused(by: .unarchivingError, .signatureError, .validationError) { return "update.errorDamaged" }
        return switch SUError(rawValue: OSStatus(error.code)) {
        case .installationCanceledError: nil
        case .appcastParseError: "update.errorUntrusted"
        case .appcastError, .resumeAppcastError, .downloadError: "update.errorNetwork"
        case .runningFromDiskImageError, .runningTranslocated: "update.errorMoveApp"
        default: "update.errorReplace"
        }
    }

    // MARK: SPUUserDriver

    func show(_ request: SPUUpdatePermissionRequest, reply: @escaping (SUUpdatePermissionResponse) -> Void) {
        reply(SUUpdatePermissionResponse(automaticUpdateChecks: false, sendSystemProfile: false))
    }

    func showUserInitiatedUpdateCheck(cancellation: @escaping () -> Void) {}

    func showUpdateFound(with item: SUAppcastItem, state: SPUUserUpdateState, reply: @escaping (SPUUserUpdateChoice) -> Void) {
        errorKey = nil
        remember(Offer(version: item.displayVersionString, notes: item.fullReleaseNotesURL, size: item.contentLength))
        (expected, received) = (item.contentLength, 0)
        reply(wanted ? .install : .dismiss)
    }

    func showUpdateReleaseNotes(with downloadData: SPUDownloadData) {}
    func showUpdateReleaseNotesFailedToDownloadWithError(_ error: any Error) {}
    func showUpdateNotFoundWithError(_ error: any Error, acknowledgement: @escaping () -> Void) { acknowledgement() }
    func showUpdaterError(_ error: any Error, acknowledgement: @escaping () -> Void) { acknowledgement() }

    func showDownloadInitiated(cancellation: @escaping () -> Void) {}
    func showDownloadDidReceiveExpectedContentLength(_ expectedContentLength: UInt64) { expected = expectedContentLength }

    func showDownloadDidReceiveData(ofLength length: UInt64) {
        received += length
        step = .downloading(min(Double(received) / Double(max(expected, 1)), 1))
    }

    func showDownloadDidStartExtractingUpdate() { step = .downloading(1) }
    func showExtractionReceivedProgress(_ progress: Double) {}

    func showReady(toInstallAndRelaunch reply: @escaping (SPUUserUpdateChoice) -> Void) {
        step = .ready
        quitAndInstall = { reply(.install) }
    }

    /// An open sheet can keep the app from quitting. The button then tries again.
    func showInstallingUpdate(withApplicationTerminated terminated: Bool, retryTerminatingApplication: @escaping () -> Void) {
        quitAndInstall = retryTerminatingApplication
    }

    func showUpdateInstalledAndRelaunched(_ relaunched: Bool, acknowledgement: @escaping () -> Void) { acknowledgement() }
    func dismissUpdateInstallation() {}
}
