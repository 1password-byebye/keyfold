#if os(macOS)
import AppKit
import Combine
import KeyfoldCoreFFI

extension VaultController {
    static let autoLockPreference = "app.keyfold.auto-lock-minutes"

    /// The preference belongs to this Mac. It does not sync.
    public var autoLockMinutes: Int {
        Int(keyfold_auto_lock(Int32(clamping: UserDefaults.standard.integer(forKey: Self.autoLockPreference)), 0, 1))
    }

    /// Seconds left before the vault locks. An import keeps it open until the import finishes.
    var idleSecondsLeft: Int {
        let idle = isImportInProgress ? 0 : lastActive.duration(to: .now).components.seconds
        return Int(keyfold_auto_lock(Int32(autoLockMinutes), idle, 0))
    }

    /// Returns false for a locked vault, including one that this call found idle for too long.
    /// A late event cannot revive the session, even if the timer has not run yet.
    @discardableResult
    func stayUnlocked(active: Bool) -> Bool {
        guard isUnlocked else { return false }
        guard idleSecondsLeft > 0 else {
            lockCurrentSession()
            return false
        }
        if active || isImportInProgress { lastActive = .now }
        return true
    }
}

/// Locks the vault when neither the app, a paired browser nor an approved command is in use,
/// and shows verification when a paired browser asks for it. Works with every window closed.
@MainActor
public final class MacSessionLock: ObservableObject {
    public static let shared = MacSessionLock()
    public static let choices: [Int] = {
        var values: [Int] = []
        while case let value = keyfold_auto_lock(0, 0, Int32(10 + values.count)), value > 0 { values.append(Int(value)) }
        return values
    }()

    private weak var vault: VaultController?
    private var session: AnyCancellable?
    private var monitor: Any?
    private var timer: DispatchSourceTimer?

    private var showUnlockWindow: (() -> Void)?
    private var prompting = false
    private var cancelled: ContinuousClock.Instant?
    /// When a browser asked, and the app to return to once the vault is open.
    private var browser: (asked: ContinuousClock.Instant, app: NSRunningApplication?)?

    init() {}

    public func start(_ vault: VaultController, showUnlockWindow: @escaping () -> Void) {
        self.showUnlockWindow = showUnlockWindow
        guard self.vault !== vault else { return }
        observe(vault)
        monitor = monitor ?? NSEvent.addLocalMonitorForEvents(
            matching: [.keyDown, .leftMouseDown, .rightMouseDown, .otherMouseDown, .scrollWheel]
        ) { [weak self] event in
            guard let vault = self?.vault, vault.isUnlocked else { return event }
            // The click that finds an expired session must not act on the old screen.
            return vault.stayUnlocked(active: true) ? event : nil
        }
    }

    func observe(_ vault: VaultController) {
        self.vault = vault
        // The workspace window may be closed, so do not rely on it to end the granted access.
        // Locking again while locked still cancels a waiting approval.
        session = vault.$isUnlocked.sink { [weak self] unlocked in
            if unlocked {
                self?.returnToBrowser()
                Task { @MainActor in self?.schedule() }
            } else {
                MacBrowserBridge.shared.invalidate()
                MacCLIBridge.shared.invalidateAllOnLockOrSleep()
            }
        }
    }

    public var minutes: Int {
        get { vault?.autoLockMinutes ?? Int(keyfold_auto_lock(0, 0, 1)) }
        set {
            guard let vault, vault.stayUnlocked(active: true), Self.choices.contains(newValue) else { return }
            objectWillChange.send()
            UserDefaults.standard.set(newValue, forKey: VaultController.autoLockPreference)
            schedule()
        }
    }

    /// Activity only moves the deadline, so an early timer checks again and waits for the rest.
    private func schedule() {
        timer?.cancel()
        timer = nil
        guard let vault, vault.stayUnlocked(active: false) else { return }
        // A strict wall clock timer is not delayed by App Nap. The cap also covers clock changes.
        let next = DispatchSource.makeTimerSource(flags: .strict, queue: .main)
        next.schedule(wallDeadline: .now() + .seconds(min(vault.idleSecondsLeft, 30)))
        next.setEventHandler { [weak self] in MainActor.assumeIsolated { self?.schedule() } }
        next.resume()
        timer = next
    }

    // MARK: - Unlock requests

    /// The bridge has already checked the browser's pairing proof. Reply at once: the browser polls
    /// for the result, because the user may take longer than one request may last.
    /// Without a request (`usePassword == nil`) this only reports a visible prompt.
    func unlock(_ vault: VaultController, usePassword: Bool?) -> String? {
        // The Keyfold window may already be asking.
        let prompting = prompting || vault.isBusy
        guard let usePassword else { return prompting ? "prompting" : nil }
        let sinceCancel = cancelled.map { $0.duration(to: .now).components.seconds } ?? -1
        vault.refreshBiometricQuickUnlockFlag()
        let action = keyfold_unlock_action(prompting, vault.biometricQuickUnlockEnabled, usePassword, sinceCancel)
        if action == 0 { return "prompting" }
        let front = NSWorkspace.shared.frontmostApplication
        browser = (.now, front == .current ? browser?.app : front)
        guard action == 1 else {
            vault.cancelBiometricPrompt()
            showUnlockWindow?()
            return "window"
        }
        self.prompting = true
        Task { @MainActor in
            // macOS shows its own prompt, so the Keyfold window can stay where it is.
            let unlocked = await vault.unlockSelectedIdentityWithBiometry()
            self.prompting = false
            self.cancelled = unlocked ? nil : .now
        }
        return "prompting"
    }

    /// Only a fresh request may move the user to another app.
    private func returnToBrowser() {
        cancelled = nil
        defer { browser = nil }
        guard let browser, browser.asked.duration(to: .now) < .seconds(120),
              let app = browser.app, NSApp?.isActive == true else { return }
        NSApp.yieldActivation(to: app)
        app.activate(from: .current)
    }
}
#endif
