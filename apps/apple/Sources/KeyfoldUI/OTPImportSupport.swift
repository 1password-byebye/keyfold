import CoreGraphics
import Foundation
import KeyfoldCore
import SwiftUI
import UniformTypeIdentifiers
import Vision

#if os(iOS)
@preconcurrency import AVFoundation
import PhotosUI
@preconcurrency import ReplayKit
import UIKit
#elseif os(macOS)
import AppKit
#endif

/// Result of importing a one-time password (TOTP) from camera, clipboard (text/image), or screen window.
public struct OTPImportOutcome: Sendable, Equatable {
    public let config: ParsedOTPConfig
    public let sourceDescription: String
}

/// Platform-native clipboard reader supporting BOTH text (`otpauth://` / Base32) AND images (QR code screenshots).
@MainActor
public enum OTPClipboardImporter {
    public static func importFromClipboard() -> Result<OTPImportOutcome, OTPImportError> {
        #if os(iOS)
        let pb = UIPasteboard.general
        // 1. Check text / URL first if it already contains a valid OTP secret or otpauth:// URI
        if let str = pb.string, let parsed = OTPAuthParser.parse(str) {
            return .success(OTPImportOutcome(config: parsed, sourceDescription: kfTr("otp.srcClipboardText")))
        }
        if let urlStr = pb.url?.absoluteString, let parsed = OTPAuthParser.parse(urlStr) {
            return .success(OTPImportOutcome(config: parsed, sourceDescription: kfTr("otp.srcClipboardLink")))
        }
        // 2. Check image data on clipboard (copied QR image or iOS screenshot copied via markup preview)
        if pb.hasImages, let uiImg = pb.image {
            if let cg = uiImg.cgImage, let parsed = AppleQRImageDecoder.decodeOTP(from: cg) {
                return .success(OTPImportOutcome(config: parsed, sourceDescription: kfTr("otp.srcClipboardImage")))
            }
            if let png = uiImg.pngData(), let parsed = AppleQRImageDecoder.decodeOTP(fromImageData: png) {
                return .success(OTPImportOutcome(config: parsed, sourceDescription: kfTr("otp.srcClipboardImage")))
            }
            return .failure(.noQRFoundInImage)
        }
        if let str = pb.string, !str.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            return .failure(.invalidOTPText)
        }
        return .failure(.clipboardEmpty)
        #elseif os(macOS)
        let pb = NSPasteboard.general
        // 1. Check text first if valid OTP
        if let str = pb.string(forType: .string), let parsed = OTPAuthParser.parse(str) {
            return .success(OTPImportOutcome(config: parsed, sourceDescription: kfTr("otp.srcClipboardText")))
        }
        // 2. Check clipboard image (Cmd+Ctrl+Shift+4 screenshot, Copy Image, PNG/TIFF)
        if let img = NSImage(pasteboard: pb) {
            var rect = CGRect(origin: .zero, size: img.size)
            if let cg = img.cgImage(forProposedRect: &rect, context: nil, hints: nil),
               let parsed = AppleQRImageDecoder.decodeOTP(from: cg) {
                return .success(OTPImportOutcome(config: parsed, sourceDescription: kfTr("otp.srcClipboardImage")))
            }
            if let tiff = img.tiffRepresentation,
               let parsed = AppleQRImageDecoder.decodeOTP(fromImageData: tiff) {
                return .success(OTPImportOutcome(config: parsed, sourceDescription: kfTr("otp.srcClipboardImage")))
            }
            return .failure(.noQRFoundInImage)
        }
        if let str = pb.string(forType: .string), !str.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            return .failure(.invalidOTPText)
        }
        return .failure(.clipboardEmpty)
        #else
        return .failure(.clipboardEmpty)
        #endif
    }

    #if os(macOS)
    /// Interactive macOS screen / window QR capture via `/usr/sbin/screencapture -i -x -c`,
    /// reading the selected window or region straight from memory/clipboard without saving files.
    public static func captureScreenWindowQR() async -> Result<OTPImportOutcome, OTPImportError> {
        let ok: Bool = await withCheckedContinuation { continuation in
            DispatchQueue.global(qos: .userInitiated).async {
                let proc = Process()
                proc.executableURL = URL(fileURLWithPath: "/usr/sbin/screencapture")
                proc.arguments = ["-i", "-x", "-c"]
                do {
                    try proc.run()
                    proc.waitUntilExit()
                    continuation.resume(returning: proc.terminationStatus == 0)
                } catch {
                    continuation.resume(returning: false)
                }
            }
        }
        guard ok else { return .failure(.cancelled) }
        let res = importFromClipboard()
        if case let .success(outcome) = res {
            return .success(OTPImportOutcome(config: outcome.config, sourceDescription: kfTr("otp.srcScreenWindow")))
        }
        return res
    }
    #endif
}

public enum OTPImportError: Error, LocalizedError, Sendable {
    case clipboardEmpty
    case invalidOTPText
    case noQRFoundInImage
    case cameraUnavailable
    case screenCaptureUnavailable(String)
    case cancelled

    public var errorDescription: String? {
        switch self {
        case .clipboardEmpty:
            return kfTr("otp.errClipboardEmpty")
        case .invalidOTPText:
            return kfTr("otp.errClipboardInvalid")
        case .noQRFoundInImage:
            return kfTr("otp.errNoQrInImage")
        case .cameraUnavailable:
            return kfTr("otp.errCameraUnavailable")
        case let .screenCaptureUnavailable(msg):
            return msg
        case .cancelled:
            return kfTr("otp.errCancelled")
        }
    }
}

// MARK: - iOS Camera Real-Time QR Code Scanner (AVFoundation)

#if os(iOS)
struct IOSCameraQRScannerSheet: View {
    let onDetected: (OTPImportOutcome) -> Void
    @Environment(\.dismiss) private var dismiss

    @State private var torchOn: Bool = false
    @State private var statusText: String = kfTr("otp.cameraPrompt")
    @State private var permissionDenied: Bool = false
    @State private var cameraUnavailable: Bool = false

    var body: some View {
        ZStack {
            Color.black.ignoresSafeArea()

            if permissionDenied || cameraUnavailable {
                VStack(spacing: 16) {
                    Image(systemName: "camera.viewfinder")
                        .font(.system(size: 46, weight: .light))
                        .foregroundStyle(.white.opacity(0.85))
                    Text(permissionDenied ? kfTr("otp.cameraPermTitle") : kfTr("otp.errCameraUnavailable"))
                        .font(.system(size: 17, weight: .semibold))
                        .foregroundStyle(.white)
                    Text(kfTr("otp.cameraPermDesc"))
                        .font(.system(size: 14))
                        .foregroundStyle(.white.opacity(0.72))
                        .multilineTextAlignment(.center)
                        .padding(.horizontal, 28)
                    Button(kfTr("app.back")) { dismiss() }
                        .font(.system(size: 16, weight: .semibold))
                        .foregroundStyle(.white)
                        .padding(.horizontal, 28)
                        .frame(height: 46)
                        .background(Indigo21.action, in: Capsule())
                }
            } else {
                AVCameraQRPreview(
                    torchOn: $torchOn,
                    onUnavailable: { cameraUnavailable = true },
                    onScannedString: { payload in
                        if let parsed = OTPAuthParser.parse(payload) {
                            let gen = UINotificationFeedbackGenerator()
                            gen.notificationOccurred(.success)
                            onDetected(OTPImportOutcome(config: parsed, sourceDescription: kfTr("otp.srcCamera")))
                            dismiss()
                        } else {
                            statusText = kfTr("otp.cameraNotTotp")
                        }
                    }
                )
                .ignoresSafeArea()

                // Indigo 21 scanning overlay
                VStack {
                    HStack {
                        Button { dismiss() } label: {
                            Image(systemName: "xmark")
                                .font(.system(size: 16, weight: .bold))
                                .foregroundStyle(.white)
                                .frame(width: 40, height: 40)
                                .background(.ultraThinMaterial, in: Circle())
                        }
                        Spacer()
                        Button { torchOn.toggle() } label: {
                            Image(systemName: torchOn ? "flashlight.on.fill" : "flashlight.off.fill")
                                .font(.system(size: 16, weight: .semibold))
                                .foregroundStyle(torchOn ? .yellow : .white)
                                .frame(width: 40, height: 40)
                                .background(.ultraThinMaterial, in: Circle())
                        }
                    }
                    .padding(.horizontal, 20)
                    .padding(.top, 16)

                    Spacer()

                    RoundedRectangle(cornerRadius: 24, style: .continuous)
                        .strokeBorder(Color.white.opacity(0.92), lineWidth: 2.5)
                        .frame(width: 248, height: 248)
                        .shadow(color: Indigo21.brand.opacity(0.45), radius: 18)

                    Spacer()

                    Text(statusText)
                        .font(.system(size: 14.5, weight: .medium))
                        .foregroundStyle(.white)
                        .padding(.horizontal, 18)
                        .padding(.vertical, 12)
                        .background(.ultraThinMaterial, in: Capsule())
                        .padding(.bottom, 34)
                }
            }
        }
        .task {
            let auth = AVCaptureDevice.authorizationStatus(for: .video)
            if auth == .notDetermined {
                let granted = await AVCaptureDevice.requestAccess(for: .video)
                if !granted { permissionDenied = true }
            } else if auth == .denied || auth == .restricted {
                permissionDenied = true
            }
        }
    }
}

private struct AVCameraQRPreview: UIViewControllerRepresentable {
    @Binding var torchOn: Bool
    let onUnavailable: () -> Void
    let onScannedString: (String) -> Void

    func makeUIViewController(context: Context) -> CameraQRViewController {
        let vc = CameraQRViewController()
        vc.onUnavailable = onUnavailable
        vc.onScannedString = onScannedString
        return vc
    }

    func updateUIViewController(_ uiViewController: CameraQRViewController, context: Context) {
        uiViewController.setTorch(enabled: torchOn)
    }
}

private final class CameraQRViewController: UIViewController, AVCaptureMetadataOutputObjectsDelegate {
    var onUnavailable: (() -> Void)?
    var onScannedString: ((String) -> Void)?

    private let session = AVCaptureSession()
    private var previewLayer: AVCaptureVideoPreviewLayer?
    private var videoDevice: AVCaptureDevice?
    private var lastHandledAt: Date = .distantPast
    private var isConfigured = false

    override func viewDidLoad() {
        super.viewDidLoad()
        view.backgroundColor = .black
        configureSession()
    }

    override func viewDidLayoutSubviews() {
        super.viewDidLayoutSubviews()
        previewLayer?.frame = view.bounds
    }

    override func viewWillDisappear(_ animated: Bool) {
        super.viewWillDisappear(animated)
        let capSession = session
        DispatchQueue.global(qos: .userInitiated).async {
            if capSession.isRunning { capSession.stopRunning() }
        }
    }

    func setTorch(enabled: Bool) {
        guard let dev = videoDevice, dev.hasTorch else { return }
        do {
            try dev.lockForConfiguration()
            dev.torchMode = enabled ? .on : .off
            dev.unlockForConfiguration()
        } catch {}
    }

    private func configureSession() {
        guard !isConfigured else { return }
        guard let device = AVCaptureDevice.default(.builtInWideAngleCamera, for: .video, position: .back)
                ?? AVCaptureDevice.default(for: .video),
              let input = try? AVCaptureDeviceInput(device: device),
              session.canAddInput(input)
        else {
            DispatchQueue.main.async { [weak self] in self?.onUnavailable?() }
            return
        }
        videoDevice = device
        session.addInput(input)

        let output = AVCaptureMetadataOutput()
        guard session.canAddOutput(output) else {
            DispatchQueue.main.async { [weak self] in self?.onUnavailable?() }
            return
        }
        session.addOutput(output)
        output.setMetadataObjectsDelegate(self, queue: .main)
        if output.availableMetadataObjectTypes.contains(.qr) {
            output.metadataObjectTypes = [.qr]
        }

        let layer = AVCaptureVideoPreviewLayer(session: session)
        layer.videoGravity = .resizeAspectFill
        layer.frame = view.bounds
        view.layer.addSublayer(layer)
        previewLayer = layer
        isConfigured = true

        let capSession = session
        DispatchQueue.global(qos: .userInitiated).async {
            capSession.startRunning()
        }
    }

    nonisolated func metadataOutput(
        _ output: AVCaptureMetadataOutput,
        didOutput metadataObjects: [AVMetadataObject],
        from connection: AVCaptureConnection
    ) {
        guard let obj = metadataObjects.first as? AVMetadataMachineReadableCodeObject,
              obj.type == .qr,
              let value = obj.stringValue,
              !value.isEmpty
        else { return }
        Task { @MainActor [weak self] in
            guard let self else { return }
            let now = Date()
            guard now.timeIntervalSince(self.lastHandledAt) > 1.2 else { return }
            self.lastHandledAt = now
            self.onScannedString?(value)
        }
    }
}

// MARK: - iOS Mobile Screen / Window QR Code Reader
// Supports 3 native privacy-preserving paths on iOS 18:
// 1. Live ReplayKit screen frame capture (`RPScreenRecorder` -> Vision `VNDetectBarcodesRequest`)
// 2. Auto-detect on return (`scenePhase == .active` / screenshot notification -> Clipboard QR)
// 3. Native Screenshots Picker (`PhotosPicker(matching: .screenshots)`) + Split-View Drag & Drop

struct IOSScreenWindowQRScannerSheet: View {
    let onDetected: (OTPImportOutcome) -> Void
    @Environment(\.dismiss) private var dismiss
    @Environment(\.scenePhase) private var scenePhase

    @State private var selectedScreenshot: PhotosPickerItem?
    @State private var autoDetectOnReturn: Bool = false
    @State private var isCapturingReplayKit: Bool = false
    @State private var isDropTargeted: Bool = false
    @State private var feedbackMessage: String?
    @State private var isError: Bool = false

    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(alignment: .leading, spacing: 16) {
                    // Header explanation
                    VStack(alignment: .leading, spacing: 6) {
                        HStack(spacing: 10) {
                            Image(systemName: "rectangle.inset.filled.and.person.filled")
                                .font(.system(size: 20, weight: .semibold))
                                .foregroundStyle(.white)
                                .frame(width: 40, height: 40)
                                .background(Indigo21.action, in: RoundedRectangle(cornerRadius: 12, style: .continuous))
                            VStack(alignment: .leading, spacing: 2) {
                                Text(kfTr("otp.screenSheetTitle"))
                                    .font(.system(size: 19, weight: .bold))
                                    .foregroundStyle(Indigo21.ink)
                                Text(kfTr("otp.screenSheetSub"))
                                    .font(.system(size: 13))
                                    .foregroundStyle(Indigo21.sub)
                            }
                        }
                    }

                    // Mode 1: Native Screenshots Picker (fastest for QR on another app on same phone)
                    GroupedCard {
                        PhotosPicker(
                            selection: $selectedScreenshot,
                            matching: .screenshots
                        ) {
                            HStack(spacing: 12) {
                                Image(systemName: "photo.on.rectangle.angled")
                                    .font(.system(size: 18, weight: .semibold))
                                    .foregroundStyle(Indigo21.brand)
                                    .frame(width: 36, height: 36)
                                    .background(Indigo21.tint, in: RoundedRectangle(cornerRadius: 10, style: .continuous))
                                VStack(alignment: .leading, spacing: 2) {
                                    Text(kfTr("otp.iosPickScreenshot"))
                                        .font(.system(size: 16, weight: .semibold))
                                        .foregroundStyle(Indigo21.ink)
                                    Text(kfTr("otp.iosPickScreenshotSub"))
                                        .font(.system(size: 13))
                                        .foregroundStyle(Indigo21.sub)
                                }
                                Spacer()
                                Image(systemName: "chevron.right")
                                    .font(.system(size: 12, weight: .bold))
                                    .foregroundStyle(Indigo21.hint)
                            }
                            .padding(.horizontal, 16)
                            .padding(.vertical, 14)
                            .contentShape(Rectangle())
                        }
                        .buttonStyle(.plain)

                        InsetDivider(leading: 64)

                        // Mode 2: Auto-detect clipboard screenshot when returning from another app
                        Button {
                            autoDetectOnReturn = true
                            isError = false
                            feedbackMessage = kfTr("otp.iosAutoReturnHint")
                        } label: {
                            HStack(spacing: 12) {
                                Image(systemName: autoDetectOnReturn ? "checkmark.circle.fill" : "arrow.triangle.2.circlepath")
                                    .font(.system(size: 18, weight: .semibold))
                                    .foregroundStyle(autoDetectOnReturn ? Indigo21.ok : Indigo21.brand)
                                    .frame(width: 36, height: 36)
                                    .background(Indigo21.tint, in: RoundedRectangle(cornerRadius: 10, style: .continuous))
                                VStack(alignment: .leading, spacing: 2) {
                                    Text(autoDetectOnReturn ? kfTr("otp.iosAutoReturnActive") : kfTr("otp.iosAutoReturn"))
                                        .font(.system(size: 15.5, weight: .semibold))
                                        .foregroundStyle(Indigo21.ink)
                                    Text(kfTr("otp.iosAutoReturnSub"))
                                        .font(.system(size: 13))
                                        .foregroundStyle(Indigo21.sub)
                                }
                                Spacer()
                            }
                            .padding(.horizontal, 16)
                            .padding(.vertical, 14)
                            .contentShape(Rectangle())
                        }
                        .buttonStyle(.plain)

                        InsetDivider(leading: 64)

                        // Mode 3: ReplayKit live window frame capture (iPad Split View / current window)
                        Button {
                            captureCurrentWindowViaReplayKit()
                        } label: {
                            HStack(spacing: 12) {
                                Image(systemName: "viewfinder.rectangular")
                                    .font(.system(size: 18, weight: .semibold))
                                    .foregroundStyle(Indigo21.brand)
                                    .frame(width: 36, height: 36)
                                    .background(Indigo21.tint, in: RoundedRectangle(cornerRadius: 10, style: .continuous))
                                VStack(alignment: .leading, spacing: 2) {
                                    Text(isCapturingReplayKit ? kfTr("otp.iosReplayKitActive") : kfTr("otp.iosReplayKit"))
                                        .font(.system(size: 15.5, weight: .semibold))
                                        .foregroundStyle(Indigo21.ink)
                                    Text(kfTr("otp.iosReplayKitSub"))
                                        .font(.system(size: 13))
                                        .foregroundStyle(Indigo21.sub)
                                }
                                Spacer()
                            }
                            .padding(.horizontal, 16)
                            .padding(.vertical, 14)
                            .contentShape(Rectangle())
                        }
                        .disabled(isCapturingReplayKit)
                        .buttonStyle(.plain)
                    }

                    // Split-View / Drag & Drop zone (great for iPad Split Screen & iPhone drag-and-drop!)
                    VStack(spacing: 8) {
                        Image(systemName: "square.and.arrow.down.on.square")
                            .font(.system(size: 24, weight: .medium))
                            .foregroundStyle(isDropTargeted ? Indigo21.brand : Indigo21.sub)
                        Text(kfTr("otp.iosDropTitle"))
                            .font(.system(size: 14.5, weight: .semibold))
                            .foregroundStyle(Indigo21.ink)
                        Text(kfTr("otp.iosDropSub"))
                            .font(.system(size: 12.5))
                            .foregroundStyle(Indigo21.sub)
                            .multilineTextAlignment(.center)
                    }
                    .frame(maxWidth: .infinity)
                    .padding(.vertical, 22)
                    .padding(.horizontal, 16)
                    .background(
                        RoundedRectangle(cornerRadius: 18, style: .continuous)
                            .fill(isDropTargeted ? Indigo21.tint : Indigo21.card)
                    )
                    .overlay(
                        RoundedRectangle(cornerRadius: 18, style: .continuous)
                            .strokeBorder(
                                isDropTargeted ? Indigo21.brand : Indigo21.line,
                                style: StrokeStyle(lineWidth: 1.4, dash: [6, 4])
                            )
                    )
                    .onDrop(of: [.image, .url, .plainText], isTargeted: $isDropTargeted) { providers in
                        handleDroppedProviders(providers)
                    }

                    if let feedbackMessage {
                        Text(feedbackMessage)
                            .font(.system(size: 13.5, weight: .medium))
                            .foregroundStyle(isError ? Indigo21.danger : Indigo21.brand)
                            .padding(14)
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .background(Indigo21.card, in: RoundedRectangle(cornerRadius: 14, style: .continuous))
                    }
                }
                .padding(.horizontal, Indigo21.gutter)
                .padding(.vertical, 18)
            }
            .background(Indigo21.bg.ignoresSafeArea())
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button(kfTr("app.close")) { dismiss() }
                }
            }
        }
        .onChange(of: selectedScreenshot) { _, newItem in
            guard let newItem else { return }
            Task {
                if let data = try? await newItem.loadTransferable(type: Data.self),
                   let parsed = AppleQRImageDecoder.decodeOTP(fromImageData: data) {
                    deliverSuccess(OTPImportOutcome(config: parsed, sourceDescription: kfTr("otp.srcScreenScreenshot")))
                } else {
                    isError = true
                    feedbackMessage = kfTr("otp.errNoQrInImage")
                }
            }
        }
        .onChange(of: scenePhase) { _, newPhase in
            guard newPhase == .active, autoDetectOnReturn else { return }
            switch OTPClipboardImporter.importFromClipboard() {
            case let .success(outcome):
                autoDetectOnReturn = false
                deliverSuccess(OTPImportOutcome(config: outcome.config, sourceDescription: kfTr("otp.srcScreenReturn")))
            case .failure:
                break
            }
        }
        .onReceive(NotificationCenter.default.publisher(for: UIApplication.userDidTakeScreenshotNotification)) { _ in
            guard case let .success(outcome) = OTPClipboardImporter.importFromClipboard() else { return }
            deliverSuccess(OTPImportOutcome(config: outcome.config, sourceDescription: kfTr("otp.srcScreenScreenshot")))
        }
    }

    private func deliverSuccess(_ outcome: OTPImportOutcome) {
        let gen = UINotificationFeedbackGenerator()
        gen.notificationOccurred(.success)
        onDetected(outcome)
        dismiss()
    }

    private func captureCurrentWindowViaReplayKit() {
        let recorder = RPScreenRecorder.shared()
        guard recorder.isAvailable else {
            isError = true
            feedbackMessage = "当前设备或模拟器不支持 ReplayKit 屏幕捕获，请使用上方「选取屏幕窗口截图」。"
            return
        }
        recorder.isMicrophoneEnabled = false
        isCapturingReplayKit = true
        isError = false
        feedbackMessage = "正在通过系统安全屏幕捕获识别二维码（最多 6 秒）…"

        final class CaptureBox: @unchecked Sendable {
            private var finished = false
            private let lock = NSLock()
            func isFinished() -> Bool {
                lock.withLock { finished }
            }
            func claimFinish() -> Bool {
                lock.withLock {
                    if finished { return false }
                    finished = true
                    return true
                }
            }
        }
        let box = CaptureBox()

        recorder.startCapture { sampleBuffer, bufferType, error in
            guard error == nil, bufferType == .video else { return }
            if box.isFinished() { return }

            guard let pixelBuffer = CMSampleBufferGetImageBuffer(sampleBuffer) else { return }
            let request = VNDetectBarcodesRequest()
            request.symbologies = [.qr]
            let handler = VNImageRequestHandler(cvPixelBuffer: pixelBuffer, options: [:])
            if (try? handler.perform([request])) != nil,
               let obs = request.results {
                for item in obs {
                    if let payload = item.payloadStringValue,
                       let parsed = OTPAuthParser.parse(payload) {
                        guard box.claimFinish() else { return }
                        Task { @MainActor in
                            recorder.stopCapture { _ in }
                            isCapturingReplayKit = false
                            deliverSuccess(OTPImportOutcome(config: parsed, sourceDescription: kfTr("otp.srcScreenWindow")))
                        }
                        return
                    }
                }
            }
        } completionHandler: { err in
            if let err {
                Task { @MainActor in
                    isCapturingReplayKit = false
                    isError = true
                    feedbackMessage = "\(kfTr("otp.errNoQrInImage")) (\(err.localizedDescription))"
                }
            }
        }

        // Auto-stop after 6 seconds so ReplayKit never lingers
        Task {
            try? await Task.sleep(for: .seconds(6))
            if box.claimFinish() {
                recorder.stopCapture { _ in }
                isCapturingReplayKit = false
                isError = true
                feedbackMessage = kfTr("otp.errNoQrInImage")
            }
        }
    }

    private func handleDroppedProviders(_ providers: [NSItemProvider]) -> Bool {
        for provider in providers {
            if provider.hasItemConformingToTypeIdentifier(UTType.image.identifier) {
                provider.loadDataRepresentation(forTypeIdentifier: UTType.image.identifier) { data, _ in
                    guard let data, let parsed = AppleQRImageDecoder.decodeOTP(fromImageData: data) else {
                        Task { @MainActor in
                            isError = true
                            feedbackMessage = kfTr("otp.errNoQrInImage")
                        }
                        return
                    }
                    Task { @MainActor in
                        deliverSuccess(OTPImportOutcome(config: parsed, sourceDescription: kfTr("otp.srcDrop")))
                    }
                }
                return true
            }
            if provider.hasItemConformingToTypeIdentifier(UTType.plainText.identifier) {
                provider.loadDataRepresentation(forTypeIdentifier: UTType.plainText.identifier) { data, _ in
                    guard let data, let str = String(data: data, encoding: .utf8),
                          let parsed = OTPAuthParser.parse(str) else { return }
                    Task { @MainActor in
                        deliverSuccess(OTPImportOutcome(config: parsed, sourceDescription: kfTr("otp.srcDrop")))
                    }
                }
                return true
            }
        }
        return false
    }
}
#endif
