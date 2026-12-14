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

    /// Viewfinder frame size (camera artwork, not a layout token).
    private let viewfinderSize: CGFloat = 248

    // The camera chrome sits on a live (always dark) video feed, so it uses white
    // foregrounds and system material instead of the light/dark Indigo 21 surfaces.
    var body: some View {
        ZStack {
            Color.black.ignoresSafeArea()

            if permissionDenied || cameraUnavailable {
                VStack(spacing: KFSpace.s8) {
                    Image(systemName: "camera.viewfinder")
                        .font(.system(size: KFSize.logoMd, weight: .regular))
                        .foregroundStyle(.white.opacity(0.85))
                        .padding(.bottom, KFSpace.s8)
                    Text(permissionDenied ? kfTr("otp.cameraPermTitle") : kfTr("otp.errCameraUnavailable"))
                        .kfText(.section)
                        .foregroundStyle(.white)
                        .multilineTextAlignment(.center)
                    Text(kfTr("otp.cameraPermDesc"))
                        .kfText(.callout)
                        .foregroundStyle(.white.opacity(0.72))
                        .multilineTextAlignment(.center)
                        .padding(.horizontal, KFSpace.s24)
                    IndigoPrimaryButton(kfTr("app.back"), size: .medium, fullWidth: false) { dismiss() }
                        .padding(.top, KFSpace.s16)
                }
                .padding(.horizontal, KFLayout.gutter)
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
                                .font(.system(size: KFSize.iconMd, weight: .semibold))
                                .foregroundStyle(.white)
                                .frame(width: KFSize.iconButton, height: KFSize.iconButton)
                                .background(.ultraThinMaterial, in: Circle())
                        }
                        .buttonStyle(KFPressStyle())
                        Spacer()
                        Button { torchOn.toggle() } label: {
                            Image(systemName: torchOn ? "flashlight.on.fill" : "flashlight.off.fill")
                                .font(.system(size: KFSize.iconMd, weight: .semibold))
                                .foregroundStyle(torchOn ? Indigo21.gold : .white)
                                .frame(width: KFSize.iconButton, height: KFSize.iconButton)
                                .background(.ultraThinMaterial, in: Circle())
                        }
                        .buttonStyle(KFPressStyle())
                    }
                    .padding(.horizontal, KFLayout.gutter)
                    .padding(.top, KFSpace.s16)

                    Spacer()

                    RoundedRectangle(cornerRadius: KFRadius.xl, style: .continuous)
                        .strokeBorder(Color.white.opacity(0.92), lineWidth: 2.5)
                        .frame(width: viewfinderSize, height: viewfinderSize)
                        .shadow(color: Indigo21.brand.opacity(0.45), radius: 18)

                    Spacer()

                    Text(statusText)
                        .font(.kf(.callout, weight: .medium))
                        .foregroundStyle(.white)
                        .multilineTextAlignment(.center)
                        .padding(.horizontal, KFSpace.s16)
                        .padding(.vertical, KFSpace.s12)
                        .background(.ultraThinMaterial, in: Capsule())
                        .padding(.horizontal, KFLayout.gutter)
                        .padding(.bottom, KFSpace.s32)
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
        // Built here on the main actor: PhotosPicker's label closure is nonisolated.
        let screenshotPickerRow = KFRow(
            kfTr("otp.iosPickScreenshot"),
            subtitle: kfTr("otp.iosPickScreenshotSub"),
            showsChevron: true,
            leading: { KFIconTile("photo.on.rectangle.angled", size: KFSize.logoMd) }
        )
        NavigationStack {
            ScrollView {
                VStack(alignment: .leading, spacing: KFLayout.stackGap) {
                    // Header explanation
                    HStack(spacing: KFSpace.s12) {
                        Image(systemName: "rectangle.inset.filled.and.person.filled")
                            .font(.system(size: KFSize.iconMd, weight: .semibold))
                            .foregroundStyle(Indigo21.onAction)
                            .frame(width: KFSize.logoMd, height: KFSize.logoMd)
                            .background(Indigo21.action, in: RoundedRectangle(cornerRadius: KFRadius.sm, style: .continuous))
                        VStack(alignment: .leading, spacing: KFSpace.s2) {
                            Text(kfTr("otp.screenSheetTitle"))
                                .kfText(.section)
                                .foregroundStyle(Indigo21.ink)
                            Text(kfTr("otp.screenSheetSub"))
                                .kfText(.callout)
                                .foregroundStyle(Indigo21.sub)
                                .fixedSize(horizontal: false, vertical: true)
                        }
                    }
                    .padding(.bottom, KFSpace.s8)

                    // Mode 1: Native Screenshots Picker (fastest for QR on another app on same phone)
                    GroupedCard {
                        PhotosPicker(
                            selection: $selectedScreenshot,
                            matching: .screenshots
                        ) {
                            screenshotPickerRow
                        }
                        .buttonStyle(.plain)

                        InsetDivider(leadingIcon: KFSize.logoMd)

                        // Mode 2: Auto-detect clipboard screenshot when returning from another app
                        Button {
                            autoDetectOnReturn = true
                            isError = false
                            feedbackMessage = kfTr("otp.iosAutoReturnHint")
                        } label: {
                            KFRow(
                                autoDetectOnReturn ? kfTr("otp.iosAutoReturnActive") : kfTr("otp.iosAutoReturn"),
                                subtitle: kfTr("otp.iosAutoReturnSub"),
                                leading: {
                                    KFIconTile(
                                        autoDetectOnReturn ? "checkmark.circle.fill" : "arrow.triangle.2.circlepath",
                                        tone: autoDetectOnReturn ? .ok : .brand,
                                        size: KFSize.logoMd
                                    )
                                }
                            )
                        }
                        .buttonStyle(.plain)

                        InsetDivider(leadingIcon: KFSize.logoMd)

                        // Mode 3: ReplayKit live window frame capture (iPad Split View / current window)
                        Button {
                            captureCurrentWindowViaReplayKit()
                        } label: {
                            KFRow(
                                isCapturingReplayKit ? kfTr("otp.iosReplayKitActive") : kfTr("otp.iosReplayKit"),
                                subtitle: kfTr("otp.iosReplayKitSub"),
                                leading: { KFIconTile("viewfinder.rectangular", size: KFSize.logoMd) }
                            )
                        }
                        .disabled(isCapturingReplayKit)
                        .buttonStyle(.plain)
                    }

                    // Split-View / Drag & Drop zone (great for iPad Split Screen & iPhone drag-and-drop!)
                    VStack(spacing: KFSpace.s8) {
                        Image(systemName: "square.and.arrow.down.on.square")
                            .font(.system(size: KFSize.iconLg, weight: .medium))
                            .foregroundStyle(isDropTargeted ? Indigo21.brand : Indigo21.sub)
                        Text(kfTr("otp.iosDropTitle"))
                            .font(.kf(.headline))
                            .foregroundStyle(Indigo21.ink)
                            .multilineTextAlignment(.center)
                        Text(kfTr("otp.iosDropSub"))
                            .kfText(.footnote)
                            .foregroundStyle(Indigo21.sub)
                            .multilineTextAlignment(.center)
                    }
                    .frame(maxWidth: .infinity)
                    .padding(.vertical, KFSpace.s24)
                    .padding(.horizontal, KFSpace.s16)
                    .background(
                        RoundedRectangle(cornerRadius: KFRadius.lg, style: .continuous)
                            .fill(isDropTargeted ? Indigo21.tint : Indigo21.card)
                    )
                    .overlay(
                        RoundedRectangle(cornerRadius: KFRadius.lg, style: .continuous)
                            .strokeBorder(
                                isDropTargeted ? Indigo21.brand : Indigo21.lineStrong,
                                style: StrokeStyle(lineWidth: 1.5, dash: [6, 4])
                            )
                    )
                    .onDrop(of: [.image, .url, .plainText], isTargeted: $isDropTargeted) { providers in
                        handleDroppedProviders(providers)
                    }

                    if let feedbackMessage {
                        DesignCallout(
                            icon: isError ? "exclamationmark.triangle" : "info.circle",
                            title: feedbackMessage,
                            tone: isError ? .danger : .brand
                        )
                    }
                }
                .padding(.horizontal, KFLayout.gutter)
                .padding(.vertical, KFSpace.s16)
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
