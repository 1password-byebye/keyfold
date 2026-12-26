#if os(macOS)
import Foundation
import Testing
@testable import KeyfoldCLIInstall
@testable import KeyfoldCore

private struct Sandbox {
    let root: URL
    let source: URL
    let bin: String

    init() throws {
        // Quotes, spaces and non-ASCII text must survive AppleScript and the shell.
        root = FileManager.default.temporaryDirectory
            .appendingPathComponent("kfold \"安装\" $(x)'s \(UUID().uuidString)", isDirectory: true)
        source = CLIInstall.bundledBinary(inApp: root.appendingPathComponent("Keyfold.app"))
        bin = root.appendingPathComponent("bin").path
        let files = FileManager.default
        try files.createDirectory(at: source.deletingLastPathComponent(), withIntermediateDirectories: true)
        try files.createDirectory(atPath: bin, withIntermediateDirectories: true)
        try Data("#!/bin/sh\n".utf8).write(to: source)
        try files.setAttributes([.posixPermissions: 0o755], ofItemAtPath: source.path)
    }

    func remove() { try? FileManager.default.removeItem(at: root) }
}

@Test func cliInstallNameMatchesBuild() {
    #expect(CLIInstall.name == KeyfoldBuild.cliName)
}

@MainActor @Test func cliInstallLinksAndReportsThisCopy() throws {
    let box = try Sandbox()
    defer { box.remove() }
    #expect(CLIInstall.installedPath(source: box.source, directories: [box.bin]) == nil)
    // Installing twice must stay a link to the binary, not a link inside it.
    for _ in 0..<2 {
        #expect(CLIInstall.install(source: box.source, directory: box.bin, prompt: "") == .installed)
        #expect(CLIInstall.installedPath(source: box.source, directories: [box.bin]) == "\(box.bin)/kfold-debug")
    }
}

/// The Swift check runs before the password dialog and the shell check after it. They must agree.
@MainActor @Test(arguments: [
    ("missing", true), ("oldKeyfold", true), ("otherLink", false), ("file", false), ("folder", false),
]) func cliInstallOnlyReplacesKeyfoldLinks(existing: String, allowed: Bool) throws {
    let box = try Sandbox()
    defer { box.remove() }
    let files = FileManager.default
    let link = "\(box.bin)/kfold"
    switch existing {
    case "oldKeyfold":
        try files.createSymbolicLink(atPath: link, withDestinationPath: "/gone/Keyfold.app/Contents/Resources/bin/kfold")
    case "otherLink": try files.createSymbolicLink(atPath: link, withDestinationPath: "/usr/bin/true")
    case "file": try Data("other".utf8).write(to: URL(fileURLWithPath: link))
    case "folder": try files.createDirectory(atPath: link, withIntermediateDirectories: false)
    default: break
    }
    #expect(CLIInstall.canReplace(link) == allowed)
    let result = CLIInstall.link(source: box.source.path, directory: box.bin, name: "kfold", prompt: "", asAdmin: false)
    #expect(result == (allowed ? .installed : .conflict))
    #expect((try? files.destinationOfSymbolicLink(atPath: link) == box.source.path) ?? false == allowed)
    if existing == "file" { #expect(files.contents(atPath: link) == Data("other".utf8)) }
}

@MainActor @Test func cliInstallRejectsMissingBinaryAndTranslocatedApp() throws {
    let box = try Sandbox()
    defer { box.remove() }
    let missing = box.root.appendingPathComponent("none")
    #expect(CLIInstall.install(source: missing, directory: box.bin, prompt: "") == .sourceMissing)
    #expect(CLIInstall.link(source: missing.path, directory: box.bin, name: "kfold", prompt: "", asAdmin: false) == .sourceMissing)

    let moved = box.root.appendingPathComponent("AppTranslocation/Keyfold.app")
    let binary = CLIInstall.bundledBinary(inApp: moved)
    try FileManager.default.createDirectory(at: binary.deletingLastPathComponent(), withIntermediateDirectories: true)
    try FileManager.default.copyItem(at: box.source, to: binary)
    #expect(CLIInstall.install(source: binary, directory: box.bin, prompt: "") == .appNotInstalled)
}
#endif
