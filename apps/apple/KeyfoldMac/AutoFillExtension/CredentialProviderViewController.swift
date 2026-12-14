import AppKit
import AuthenticationServices
import KeyfoldCore
import KeyfoldUI
import SwiftUI

/// macOS AutoFill Credential Provider Extension (`app.keyfold.autofill`).
/// Runs sandboxed inside macOS System AutoFill (Safari & native apps) and unlocks
/// shared App Group `.kfobj` ciphertext via Touch ID / system password or Master Password.
@MainActor
final class CredentialProviderViewController: ASCredentialProviderViewController {
    private let vault = VaultController()
    private var hostingController: NSHostingController<AutoFillProviderView>?

    override func loadView() {
        self.view = NSView(frame: NSRect(x: 0, y: 0, width: 420, height: 500))
    }

    override func prepareCredentialList(for serviceIdentifiers: [ASCredentialServiceIdentifier]) {
        let domains = AutoFillIdentitySync.normalizeDomains(from: serviceIdentifiers)
        presentAutoFillUI(mode: .credentialList(domains: domains))
    }

    override func provideCredentialWithoutUserInteraction(for credentialRequest: any ASCredentialRequest) {
        // Security invariant: NEVER release secrets without interactive authentication.
        extensionContext.cancelRequest(withError: NSError(
            domain: ASExtensionErrorDomain,
            code: ASExtensionError.userInteractionRequired.rawValue
        ))
    }

    override func prepareInterfaceToProvideCredential(for credentialRequest: any ASCredentialRequest) {
        let identity = credentialRequest.credentialIdentity
        let ref = AutoFillRecordRef.parse(identity.recordIdentifier)
        let domains = AutoFillIdentitySync.normalizeDomains(from: [identity.serviceIdentifier])

        switch credentialRequest.type {
        case .oneTimeCode:
            presentAutoFillUI(mode: .provideOneTimeCode(recordRef: ref, domains: domains))
        default:
            presentAutoFillUI(mode: .providePassword(recordRef: ref, domains: domains))
        }
    }

    private func presentAutoFillUI(mode: AutoFillRequestMode) {
        hostingController?.view.removeFromSuperview()
        hostingController?.removeFromParent()

        let rootView = AutoFillProviderView(
            vault: vault,
            mode: mode,
            onCancel: { [weak self] in
                self?.extensionContext.cancelRequest(withError: NSError(
                    domain: ASExtensionErrorDomain,
                    code: ASExtensionError.userCanceled.rawValue
                ))
            },
            onSelectPassword: { [weak self] user, password in
                let cred = ASPasswordCredential(user: user, password: password)
                self?.extensionContext.completeRequest(withSelectedCredential: cred, completionHandler: nil)
            },
            onSelectOneTimeCode: { [weak self] code in
                let cred = ASOneTimeCodeCredential(code: code)
                self?.extensionContext.completeOneTimeCodeRequest(using: cred, completionHandler: nil)
            },
            onSelectTextToInsert: { _ in }
        )

        let host = NSHostingController(rootView: rootView)
        addChild(host)
        host.view.translatesAutoresizingMaskIntoConstraints = false
        view.addSubview(host.view)
        NSLayoutConstraint.activate([
            host.view.leadingAnchor.constraint(equalTo: view.leadingAnchor),
            host.view.trailingAnchor.constraint(equalTo: view.trailingAnchor),
            host.view.topAnchor.constraint(equalTo: view.topAnchor),
            host.view.bottomAnchor.constraint(equalTo: view.bottomAnchor),
        ])
        self.hostingController = host
        self.preferredContentSize = NSSize(width: 420, height: 500)
    }
}
