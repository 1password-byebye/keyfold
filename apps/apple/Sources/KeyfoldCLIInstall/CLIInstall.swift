#if os(macOS)
import Foundation

/// Raw values cross the XPC boundary. 2 and 3 are also the exit codes of `CLIInstall.shellScript`.
public enum CLIInstallResult: Int, Sendable {
    case installed = 0
    case failed = 1
    case sourceMissing = 2
    /// Another program owns the name. It is never replaced.
    case conflict = 3
    case cancelled = 4
    /// Running from the DMG or a translocated copy, where the link would soon break.
    case appNotInstalled = 5
}

/// The caller cannot choose what is linked or where. `prompt` is only the localized dialog text.
@objc public protocol CLIInstallerService {
    func installedPath(reply: @escaping @Sendable (String?) -> Void)
    func install(prompt: String, reply: @escaping @Sendable (Int) -> Void)
}

/// Links the bundled `kfold` into a directory on the PATH. Kept apart from KeyfoldCore so the
/// unsandboxed installer service never contains vault code.
public enum CLIInstall {
    /// In step with `KeyfoldBuild.cliName`, checked by BuildIsolationTests.
    #if DEBUG
    public static let name = "kfold-debug"
    #else
    public static let name = "kfold"
    #endif

    /// On the default PATH of every Mac, unlike `~/.local/bin`.
    public static let systemDirectory = "/usr/local/bin"
    public static let serviceSuffix = ".cli-installer"
    static let bundledSuffix = "/Contents/Resources/bin/kfold"

    public static func bundledBinary(inApp app: URL) -> URL {
        app.appendingPathComponent("Contents/Resources/bin/kfold")
    }

    /// True when nothing is there, or it is a link into a Keyfold app, including a deleted one.
    public static func canReplace(_ path: String) -> Bool {
        let files = FileManager.default
        if let target = try? files.destinationOfSymbolicLink(atPath: path) {
            return target.hasSuffix(bundledSuffix)
        }
        return (try? files.attributesOfItem(atPath: path)) == nil
    }

    /// First directory whose link runs exactly this copy of `kfold`.
    public static func installedPath(source: URL, directories: [String], name: String = name) -> String? {
        directories.map { "\($0)/\(name)" }.first {
            (try? FileManager.default.destinationOfSymbolicLink(atPath: $0)) == source.path
        }
    }

    /// Asks for an administrator only when the directory is not already writable.
    @MainActor public static func install(
        source: URL, directory: String = systemDirectory, name: String = name, prompt: String
    ) -> CLIInstallResult {
        guard FileManager.default.isExecutableFile(atPath: source.path) else { return .sourceMissing }
        let readOnly = try? source.resourceValues(forKeys: [.volumeIsReadOnlyKey]).volumeIsReadOnly
        guard readOnly != true, !source.path.contains("/AppTranslocation/") else { return .appNotInstalled }
        guard canReplace("\(directory)/\(name)") else { return .conflict }
        let asAdmin = !FileManager.default.isWritableFile(atPath: directory)
        return link(source: source.path, directory: directory, name: name, prompt: prompt, asAdmin: asAdmin)
    }

    /// Repeats the ownership check, because the file may change while the password dialog is open.
    static let shellScript = """
    umask 022
    link="$2/$3"
    [ -x "$1" ] || exit 2
    if [ -L "$link" ]; then
      case "$(/usr/bin/readlink "$link")" in *\(bundledSuffix)) ;; *) exit 3 ;; esac
    elif [ -e "$link" ]; then
      exit 3
    fi
    /bin/mkdir -p "$2" && /bin/ln -sfh "$1" "$link" || exit 1
    """

    private static let appleScript = """
    on linkCLI(theScript, theSource, theFolder, theName, thePrompt, asAdmin)
      set theCommand to "/bin/sh -c " & quoted form of theScript & " keyfold " & quoted form of theSource & " " & quoted form of theFolder & " " & quoted form of theName
      if asAdmin then
        do shell script theCommand with prompt thePrompt with administrator privileges
      else
        do shell script theCommand
      end if
    end linkCLI
    """

    /// Values travel as Apple event parameters, so a path can never become script source.
    @MainActor static func link(
        source: String, directory: String, name: String, prompt: String, asAdmin: Bool
    ) -> CLIInstallResult {
        guard let script = NSAppleScript(source: appleScript) else { return .failed }
        let arguments = NSAppleEventDescriptor.list()
        for value in [shellScript, source, directory, name, prompt] {
            arguments.insert(NSAppleEventDescriptor(string: value), at: 0)
        }
        arguments.insert(NSAppleEventDescriptor(boolean: asAdmin), at: 0)
        let event = NSAppleEventDescriptor(
            eventClass: fourCC("ascr"), eventID: fourCC("psbr"), targetDescriptor: nil,
            returnID: -1, transactionID: 0
        )
        event.setDescriptor(NSAppleEventDescriptor(string: "linkcli"), forKeyword: fourCC("snam"))
        event.setDescriptor(arguments, forKeyword: fourCC("----"))
        var error: NSDictionary?
        script.executeAppleEvent(event, error: &error)
        guard let error else { return .installed }
        switch error[NSAppleScript.errorNumber] as? Int {
        case -128: return .cancelled
        case 2: return .sourceMissing
        case 3: return .conflict
        default: return .failed
        }
    }

    private static func fourCC(_ code: StaticString) -> UInt32 {
        code.withUTF8Buffer { $0.reduce(0) { $0 << 8 | UInt32($1) } }
    }
}
#endif
