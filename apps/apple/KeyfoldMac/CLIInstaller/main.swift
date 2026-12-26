import Foundation
import KeyfoldCLIInstall
import Security

/// Runs outside the App Sandbox so macOS can ask for an administrator password.
/// Its only ability is linking the `kfold` inside this same app bundle.
final class InstallerService: NSObject, CLIInstallerService, NSXPCListenerDelegate {
    // Keyfold.app/Contents/XPCServices/<this service>.xpc
    private let source = CLIInstall.bundledBinary(
        inApp: Bundle.main.bundleURL.deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
    )

    func installedPath(reply: @escaping @Sendable (String?) -> Void) {
        let personal = FileManager.default.homeDirectoryForCurrentUser.path + "/.local/bin"
        reply(CLIInstall.installedPath(source: source, directories: [CLIInstall.systemDirectory, personal]))
    }

    func install(prompt: String, reply: @escaping @Sendable (Int) -> Void) {
        let source = source
        // NSAppleScript is limited to the main thread.
        DispatchQueue.main.async {
            reply(CLIInstall.install(source: source, prompt: prompt).rawValue)
        }
    }

    func listener(_ listener: NSXPCListener, shouldAcceptNewConnection connection: NSXPCConnection) -> Bool {
        if let requirement = Self.callerRequirement { connection.setCodeSigningRequirement(requirement) }
        connection.exportedInterface = NSXPCInterface(with: CLIInstallerService.self)
        connection.exportedObject = self
        connection.resume()
        return true
    }

    /// Stops another app from shipping this signed service to install its own binary under our name.
    /// Ad-hoc preview builds have no team to compare with.
    private static let callerRequirement: String? = {
        var code: SecCode?
        var staticCode: SecStaticCode?
        var info: CFDictionary?
        guard SecCodeCopySelf([], &code) == errSecSuccess, let code,
              SecCodeCopyStaticCode(code, [], &staticCode) == errSecSuccess, let staticCode,
              SecCodeCopySigningInformation(staticCode, SecCSFlags(rawValue: kSecCSSigningInformation), &info) == errSecSuccess,
              let team = (info as? [CFString: Any])?[kSecCodeInfoTeamIdentifier] as? String,
              let identifier = Bundle.main.bundleIdentifier?.dropLast(CLIInstall.serviceSuffix.count)
        else { return nil }
        return "anchor apple generic and identifier \"\(identifier)\" and certificate leaf[subject.OU] = \"\(team)\""
    }()
}

let service = InstallerService()
let listener = NSXPCListener.service()
listener.delegate = service
listener.resume()
