import Foundation
import KeyfoldCore
import SwiftUI
import UniformTypeIdentifiers

#if os(iOS)
import UIKit
#elseif os(macOS)
import AppKit
#endif

/// SwiftUI `FileDocument` wrapper for exporting the rendered Emergency Kit PDF via `.fileExporter`.
public struct EmergencyKitPDFDocument: FileDocument {
    public static var readableContentTypes: [UTType] { [.pdf] }

    public let data: Data

    public init(data: Data) {
        self.data = data
    }

    public init(configuration: ReadConfiguration) throws {
        self.data = configuration.file.regularFileContents ?? Data()
    }

    public func fileWrapper(configuration: WriteConfiguration) throws -> FileWrapper {
        FileWrapper(regularFileWithContents: data)
    }
}

/// Copies a secret to the OS clipboard with local-only + concealed flags and 45-second auto-clear.
public enum EmergencyKitClipboard {
    @MainActor
    public static func copySensitive(_ value: String, ttlSeconds: Int = 45) {
        #if os(iOS)
        UIPasteboard.general.setItems(
            [[UIPasteboard.typeAutomatic: value]],
            options: [
                .localOnly: true,
                .expirationDate: Date().addingTimeInterval(TimeInterval(ttlSeconds))
            ]
        )
        #elseif os(macOS)
        let pb = NSPasteboard.general
        pb.clearContents()
        let item = NSPasteboardItem()
        item.setString(value, forType: .string)
        // Mark concealed & transient so clipboard history managers & Handoff skip this secret.
        item.setData(Data(), forType: NSPasteboard.PasteboardType("org.nspasteboard.ConcealedType"))
        item.setData(Data(), forType: NSPasteboard.PasteboardType("org.nspasteboard.TransientType"))
        pb.writeObjects([item])
        let expected = pb.changeCount
        DispatchQueue.main.asyncAfter(deadline: .now() + .seconds(ttlSeconds)) {
            if NSPasteboard.general.changeCount == expected {
                NSPasteboard.general.clearContents()
            }
        }
        #endif
    }
}

/// Shared action bar for exporting the Emergency Kit as a printable PDF or copying securely (45s TTL).
public struct EmergencyKitExportActionsBar: View {
    public let payload: EmergencyKitDocumentPayload
    public let onFeedback: (String) -> Void

    @State private var pdfDocument: EmergencyKitPDFDocument?
    @State private var isExportingPDF: Bool = false
    @State private var didSavePDF: Bool = false

    public init(payload: EmergencyKitDocumentPayload, onFeedback: @escaping (String) -> Void) {
        self.payload = payload
        self.onFeedback = onFeedback
    }

    public var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack(spacing: 10) {
                Button {
                    do {
                        let data = try EmergencyKitExporter.renderPDF(payload: payload)
                        pdfDocument = EmergencyKitPDFDocument(data: data)
                        isExportingPDF = true
                    } catch {
                        onFeedback(error.localizedDescription)
                    }
                } label: {
                    HStack(spacing: 6) {
                        Image(systemName: "arrow.down.doc")
                            .font(.system(size: 14, weight: .semibold))
                        Text(kfTr("kit.savePdf"))
                            .font(.system(size: 14, weight: .semibold))
                            .lineLimit(1)
                    }
                    .foregroundStyle(Indigo21.brand)
                    .frame(maxWidth: .infinity)
                    .frame(height: 44)
                    .background(Indigo21.tint, in: RoundedRectangle(cornerRadius: 12, style: .continuous))
                }
                .buttonStyle(.plain)

                Button {
                    EmergencyKitClipboard.copySensitive(payload.emergencyKitString, ttlSeconds: 45)
                    onFeedback(kfTr("app.copiedEphemeral", ["label": kfTr("kit.fieldSecretKey"), "seconds": "45"]))
                } label: {
                    HStack(spacing: 6) {
                        Image(systemName: "doc.on.doc")
                            .font(.system(size: 14, weight: .semibold))
                        Text(kfTr("kit.copySecret"))
                            .font(.system(size: 14, weight: .semibold))
                            .lineLimit(1)
                    }
                    .foregroundStyle(Indigo21.ink)
                    .frame(maxWidth: .infinity)
                    .frame(height: 44)
                    .background(Indigo21.card, in: RoundedRectangle(cornerRadius: 12, style: .continuous))
                    .overlay(
                        RoundedRectangle(cornerRadius: 12, style: .continuous)
                            .stroke(Indigo21.line, lineWidth: 1)
                    )
                }
                .buttonStyle(.plain)
            }

            if didSavePDF {
                DesignCallout(
                    icon: "exclamationmark.triangle.fill",
                    title: kfTr("kit.pdfSavedToast"),
                    message: kfTr("kit.pdfSavedWarn"),
                    tone: .pending
                )
            }
        }
        .fileExporter(
            isPresented: $isExportingPDF,
            document: pdfDocument,
            contentType: .pdf,
            defaultFilename: EmergencyKitExporter.suggestedFilename(for: payload.profileName)
        ) { result in
            switch result {
            case .success:
                didSavePDF = true
                onFeedback(kfTr("kit.pdfSavedToast"))
            case .failure(let error):
                onFeedback(error.localizedDescription)
            }
        }
    }
}
