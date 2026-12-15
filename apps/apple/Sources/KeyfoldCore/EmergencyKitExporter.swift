import CoreGraphics
import CoreText
import Foundation

/// Immutable in-memory snapshot of an identity's offline Emergency Kit.
/// Never includes the user's Master Password.
public struct EmergencyKitDocumentPayload: Sendable, Equatable {
    public let profileName: String
    public let spaceID: String
    public let emergencyKitString: String
    public let groups: [String]
    public let createdAt: Date

    public init(
        profileName: String,
        spaceID: String,
        emergencyKitString: String,
        groups: [String],
        createdAt: Date = Date()
    ) {
        self.profileName = profileName
        self.spaceID = spaceID
        self.emergencyKitString = emergencyKitString
        self.groups = groups
        self.createdAt = createdAt
    }
}

public enum EmergencyKitExportError: LocalizedError, Sendable {
    case pdfGenerationFailed

    public var errorDescription: String? {
        switch self {
        case .pdfGenerationFailed:
            return "Unable to render Emergency Kit PDF"
        }
    }
}

/// Renders a printable A4 Indigo-21 offline Emergency Kit PDF strictly in memory
/// (never touches Keyfold's encrypted vault directory and NEVER embeds the Master Password).
public enum EmergencyKitExporter {
    public static func suggestedFilename(for profileName: String) -> String {
        let allowed = CharacterSet.alphanumerics.union(CharacterSet(charactersIn: "-_"))
        let cleaned = profileName
            .trimmingCharacters(in: .whitespacesAndNewlines)
            .unicodeScalars
            .map { allowed.contains($0) ? Character($0) : "-" }
        let stem = String(cleaned)
            .replacingOccurrences(of: "--", with: "-")
            .trimmingCharacters(in: CharacterSet(charactersIn: "-"))
        let suffix = stem.isEmpty ? "Identity" : String(stem.prefix(32))
        return "Keyfold-Emergency-Kit-\(suffix).pdf"
    }

    public static func renderPDF(payload: EmergencyKitDocumentPayload) throws -> Data {
        let pageWidth: CGFloat = 595.28  // A4 portrait width (pt)
        let pageHeight: CGFloat = 841.89 // A4 portrait height (pt)
        var mediaBox = CGRect(x: 0, y: 0, width: pageWidth, height: pageHeight)

        let pdfData = NSMutableData()
        guard let consumer = CGDataConsumer(data: pdfData as CFMutableData),
              let ctx = CGContext(consumer: consumer, mediaBox: &mediaBox, nil) else {
            throw EmergencyKitExportError.pdfGenerationFailed
        }

        ctx.beginPDFPage(nil)

        // Colors (Indigo 21 palette)
        let indigo = CGColor(red: 0.243, green: 0.318, blue: 0.463, alpha: 1.0)     // #3E5176
        let indigoDark = CGColor(red: 0.133, green: 0.173, blue: 0.239, alpha: 1.0) // #222C3D
        let subColor = CGColor(red: 0.357, green: 0.373, blue: 0.373, alpha: 1.0)   // #5B5F5F
        let bgLight = CGColor(red: 0.957, green: 0.961, blue: 0.973, alpha: 1.0)    // #F4F5F8
        let border = CGColor(red: 0.859, green: 0.882, blue: 0.925, alpha: 1.0)     // #DBE1EC
        let warnBg = CGColor(red: 1.0, green: 0.941, blue: 0.851, alpha: 1.0)       // #FFF0D9
        let warnInk = CGColor(red: 0.643, green: 0.349, blue: 0.031, alpha: 1.0)    // #A45908
        let white = CGColor(red: 1, green: 1, blue: 1, alpha: 1)

        let margin: CGFloat = 42
        let contentWidth = pageWidth - margin * 2

        // Helper: convert top-down y to CoreGraphics bottom-up rect
        func topRect(x: CGFloat, y: CGFloat, w: CGFloat, h: CGFloat) -> CGRect {
            CGRect(x: x, y: pageHeight - y - h, width: w, height: h)
        }

        func fillRounded(_ rect: CGRect, radius: CGFloat, fill: CGColor, stroke: CGColor? = nil, lineWidth: CGFloat = 1) {
            let path = CGPath(roundedRect: rect, cornerWidth: radius, cornerHeight: radius, transform: nil)
            ctx.saveGState()
            ctx.addPath(path)
            ctx.setFillColor(fill)
            ctx.fillPath()
            if let stroke {
                ctx.addPath(path)
                ctx.setStrokeColor(stroke)
                ctx.setLineWidth(lineWidth)
                ctx.strokePath()
            }
            ctx.restoreGState()
        }

        func drawText(
            _ string: String,
            in rect: CGRect,
            fontName: String,
            size: CGFloat,
            color: CGColor,
            lineSpacing: CGFloat = 3
        ) {
            let font = CTFontCreateWithName(fontName as CFString, size, nil)
            var spacing = lineSpacing
            let paraStyle: CTParagraphStyle = withUnsafeBytes(of: &spacing) { buf in
                var setting = CTParagraphStyleSetting(
                    spec: .lineSpacingAdjustment,
                    valueSize: MemoryLayout<CGFloat>.size,
                    value: buf.baseAddress!
                )
                return CTParagraphStyleCreate(&setting, 1)
            }
            let attrs: [CFString: Any] = [
                kCTFontAttributeName: font,
                kCTForegroundColorAttributeName: color,
                kCTParagraphStyleAttributeName: paraStyle
            ]
            let attrStr = CFAttributedStringCreate(nil, string as CFString, attrs as CFDictionary)!
            let framesetter = CTFramesetterCreateWithAttributedString(attrStr)
            let path = CGPath(rect: rect, transform: nil)
            let frame = CTFramesetterCreateFrame(framesetter, CFRange(location: 0, length: 0), path, nil)
            ctx.saveGState()
            ctx.textMatrix = .identity
            CTFrameDraw(frame, ctx)
            ctx.restoreGState()
        }

        let sansBold = "PingFangSC-Semibold"
        let sansRegular = "PingFangSC-Regular"
        let monoBold = "Menlo-Bold"
        let monoRegular = "Menlo-Regular"

        // 1. Header Banner
        let headerRect = topRect(x: margin, y: 36, w: contentWidth, h: 96)
        fillRounded(headerRect, radius: 14, fill: indigo)

        let dateFmt = DateFormatter()
        dateFmt.dateFormat = "yyyy-MM-dd HH:mm"
        let dateStr = dateFmt.string(from: payload.createdAt)

        drawText("Keyfold", in: topRect(x: margin + 22, y: 52, w: 300, h: 32), fontName: sansBold, size: 24, color: white)
        drawText(
            kfTr("kit.pdfCreatedAt", ["date": dateStr]),
            in: topRect(x: margin + contentWidth - 190, y: 60, w: 170, h: 20),
            fontName: sansRegular,
            size: 10,
            color: CGColor(red: 0.859, green: 0.882, blue: 0.925, alpha: 1.0)
        )
        drawText(
            kfTr("kit.pdfSubtitle"),
            in: topRect(x: margin + 22, y: 90, w: contentWidth - 44, h: 32),
            fontName: sansRegular,
            size: 11.5,
            color: CGColor(red: 0.92, green: 0.94, blue: 0.98, alpha: 1.0)
        )

        // 2. Identity & Space Metadata Box
        let metaRect = topRect(x: margin, y: 148, w: contentWidth, h: 72)
        fillRounded(metaRect, radius: 12, fill: bgLight, stroke: border, lineWidth: 1)

        drawText(kfTr("kit.fieldIdentity"), in: topRect(x: margin + 18, y: 160, w: 200, h: 16), fontName: sansRegular, size: 10, color: subColor)
        drawText(payload.profileName, in: topRect(x: margin + 18, y: 178, w: 210, h: 28), fontName: sansBold, size: 15, color: indigoDark)

        drawText(kfTr("kit.fieldSpaceId"), in: topRect(x: margin + 240, y: 160, w: 240, h: 16), fontName: sansRegular, size: 10, color: subColor)
        drawText(payload.spaceID, in: topRect(x: margin + 240, y: 180, w: contentWidth - 258, h: 24), fontName: monoBold, size: 11, color: indigoDark)

        // 3. 14-Group Emergency Key Grid (2 columns × 7 rows)
        drawText(kfTr("kit.fieldSecretKey"), in: topRect(x: margin, y: 238, w: contentWidth, h: 22), fontName: sansBold, size: 13.5, color: indigoDark)

        let gridTop: CGFloat = 266
        let colGap: CGFloat = 14
        let rowGap: CGFloat = 9
        let cellWidth = (contentWidth - colGap) / 2
        let cellHeight: CGFloat = 34

        for (index, group) in payload.groups.prefix(14).enumerated() {
            let col = index % 2
            let row = index / 2
            let x = margin + CGFloat(col) * (cellWidth + colGap)
            let y = gridTop + CGFloat(row) * (cellHeight + rowGap)
            let cellRect = topRect(x: x, y: y, w: cellWidth, h: cellHeight)
            fillRounded(cellRect, radius: 8, fill: bgLight, stroke: border, lineWidth: 1)

            let numLabel = String(format: "#%02d", index + 1)
            drawText(numLabel, in: topRect(x: x + 14, y: y + 9, w: 36, h: 18), fontName: monoRegular, size: 11, color: subColor)
            drawText(group, in: topRect(x: x + 64, y: y + 7, w: cellWidth - 78, h: 22), fontName: monoBold, size: 15, color: indigoDark)
        }

        // 4. Full One-Line Key String Box
        let fullKeyY: CGFloat = gridTop + 7 * (cellHeight + rowGap) + 10
        let fullKeyRect = topRect(x: margin, y: fullKeyY, w: contentWidth, h: 48)
        fillRounded(fullKeyRect, radius: 10, fill: white, stroke: indigo, lineWidth: 1.2)
        drawText(
            payload.emergencyKitString,
            in: topRect(x: margin + 14, y: fullKeyY + 11, w: contentWidth - 28, h: 30),
            fontName: monoBold,
            size: 10.5,
            color: indigoDark
        )

        // 5. Handwritten Master Password Blank Box (NEVER populated!)
        let pwY = fullKeyY + 66
        drawText(
            kfTr("kit.pdfMasterPwBlank"),
            in: topRect(x: margin, y: pwY, w: contentWidth, h: 30),
            fontName: sansBold,
            size: 11,
            color: indigoDark
        )
        let blankRect = topRect(x: margin, y: pwY + 32, w: contentWidth, h: 52)
        ctx.saveGState()
        let dashPath = CGPath(roundedRect: blankRect, cornerWidth: 10, cornerHeight: 10, transform: nil)
        ctx.addPath(dashPath)
        ctx.setFillColor(bgLight)
        ctx.fillPath()
        ctx.addPath(dashPath)
        ctx.setStrokeColor(indigo)
        ctx.setLineWidth(1.2)
        ctx.setLineDash(phase: 0, lengths: [6, 4])
        ctx.strokePath()
        ctx.restoreGState()

        // 6. Security Warning & Offline Recovery Instructions Footer
        let warnY = pwY + 102
        let warnRect = topRect(x: margin, y: warnY, w: contentWidth, h: 102)
        fillRounded(warnRect, radius: 12, fill: warnBg, stroke: warnInk, lineWidth: 1)
        drawText(
            kfTr("kit.pdfRecoveryHint") + "\n\n" + kfTr("kit.pdfSavedWarn"),
            in: topRect(x: margin + 16, y: warnY + 12, w: contentWidth - 32, h: 82),
            fontName: sansRegular,
            size: 10.5,
            color: warnInk,
            lineSpacing: 3
        )

        ctx.endPDFPage()
        ctx.closePDF()

        let out = pdfData as Data
        guard out.starts(with: Data("%PDF-".utf8)) else {
            throw EmergencyKitExportError.pdfGenerationFailed
        }
        return out
    }
}
