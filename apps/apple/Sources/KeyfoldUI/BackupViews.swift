import KeyfoldCore
import SwiftUI
import UniformTypeIdentifiers

extension EnvironmentValues {
    @Entry var exportBackup: (@MainActor () -> Void)? = nil
}

extension View {
    /// Belongs on the app's outermost view. The system's save screen stays open when Keyfold
    /// locks, and the views inside the vault are gone by the time the file is saved.
    func exportsBackups(of vault: VaultController) -> some View { modifier(BackupExporter(vault: vault)) }
}

private struct BackupExporter: ViewModifier {
    let vault: VaultController
    @State private var backup: PreparedBackup?
    @State private var isExporting = false
    @State private var message: String?

    func body(content: Content) -> some View {
        content
            .environment(\.exportBackup, export)
            .fileExporter(
                isPresented: $isExporting, document: backup.map { BackupDocument(file: $0.file) },
                contentType: BackupDocument.type, defaultFilename: backup?.fileName
            ) { finish($0) }
            .overlay(alignment: .bottom) {
                if let message { DesignToastBanner(message).padding(.horizontal, 16).padding(.bottom, 24) }
            }
            .task(id: message) {
                guard message != nil, (try? await Task.sleep(for: .seconds(8))) != nil else { return }
                message = nil
            }
    }

    private func export() {
        message = nil
        do {
            backup = try vault.prepareBackup(session: vault.unlockSessionID)
            isExporting = true
        } catch {
            message = error.localizedDescription
        }
    }

    private func finish(_ result: Result<URL, any Error>) {
        guard let backup else { return }
        self.backup = nil
        Task {
            do {
                let url = try result.get()
                try await vault.confirmBackup(backup, savedAt: url)
                message = kfTr("backup.saved", ["name": url.lastPathComponent])
            } catch {
                message = kfTr("backup.failed")
            }
        }
    }
}

private struct BackupDocument: FileDocument {
    static let type = UTType(filenameExtension: "kfbackup") ?? .data
    static var readableContentTypes: [UTType] { [type] }
    let file: Data

    init(file: Data) { self.file = file }

    init(configuration: ReadConfiguration) throws {
        file = configuration.file.regularFileContents ?? Data()
    }

    func fileWrapper(configuration: WriteConfiguration) throws -> FileWrapper {
        FileWrapper(regularFileWithContents: file)
    }
}

struct BackupSettings: View {
    @ObservedObject var vault: VaultController
    @Environment(\.exportBackup) private var exportBackup

    var body: some View {
        SettingsGroup(title: kfTr("backup.title")) {
            Button { exportBackup?() } label: {
                SettingsRow(icon: "square.and.arrow.up", title: kfTr("backup.export"), subtitle: kfTr("backup.exportHint"))
            }
            .buttonStyle(.plain)
            if let status = vault.backupStatus {
                InsetDivider(leading: 62)
                Text(status.text)
                    .font(.system(size: 13.5))
                    .foregroundStyle(status.remind ? Indigo21.pending : Indigo21.sub)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(.leading, 62).padding(.trailing, 16).padding(.vertical, 12)
            }
        }
    }
}
