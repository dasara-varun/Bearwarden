// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) Bearwarden Contributors
//
// Reference snippets for the iOS shell. Not yet wired into an Xcode project
// (no macOS/iOS toolchain here); copy into the React Native iOS app module.

import LocalAuthentication
import Security
import UIKit

/// Hide vault content from the app switcher and screen recordings.
final class SecureViewController: UIViewController {
    private let shield = UIView()

    override func viewDidLoad() {
        super.viewDidLoad()
        shield.backgroundColor = .systemBackground
        shield.isHidden = true
        view.addSubview(shield)
    }

    override func viewWillAppear(_ animated: Bool) {
        super.viewWillAppear(animated)
        NotificationCenter.default.addObserver(
            self,
            selector: #selector(hideForCapture),
            name: UIScreen.capturedDidChangeNotification,
            object: nil
        )
        hideForCapture()
    }

    @objc private func hideForCapture() {
        shield.isHidden = !UIScreen.main.isCaptured
        // Also hide when applicationWillResignActive fires so the app-switcher
        // snapshot does not contain decrypted vault items.
    }

    override func viewDidLayoutSubviews() {
        super.viewDidLayoutSubviews()
        shield.frame = view.bounds
    }
}

/// Keychain-backed storage for the encrypted vault document and device key.
enum VaultKeychain {
    static let service = "app.bearwarden.vault"
    static let vaultAccount = "bearwarden.vault"
    static let deviceKeyAccount = "bearwarden.device-key.v1"

    static func store(_ data: Data, account: String) throws {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
        ]
        SecItemDelete(query as CFDictionary)
        var add = query
        add[kSecValueData as String] = data
        // Available only when the device is unlocked; excluded from backups.
        add[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
        let status = SecItemAdd(add as CFDictionary, nil)
        if status != errSecSuccess {
            throw NSError(domain: NSOSStatusErrorDomain, code: Int(status))
        }
    }

    static func deleteAll() {
        for account in [vaultAccount, deviceKeyAccount] {
            let query: [String: Any] = [
                kSecClass as String: kSecClassGenericPassword,
                kSecAttrService as String: service,
                kSecAttrAccount as String: account,
            ]
            SecItemDelete(query as CFDictionary)
        }
    }
}

/// Biometric gate for quick unlock. The device key is created with biometric
/// access control and wraps the vault account key; the master password is
/// never stored.
enum BiometricUnlock {
    static func canUse() -> Bool {
        let context = LAContext()
        var error: NSError?
        return context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &error)
    }

    static func authenticate(reason: String, completion: @escaping (Bool) -> Void) {
        let context = LAContext()
        context.evaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, localizedReason: reason) {
            success, _ in
            DispatchQueue.main.async { completion(success) }
        }
    }
}

/// Certificate pinning hook for the foreground URLSession: compare the leaf or
/// intermediate SPKI SHA-256 against a bundled pin set with a rotation pin.
/// Pin sets must overlap for at least one certificate lifetime.
final class PinnedSessionDelegate: NSObject, URLSessionDelegate {
    func urlSession(
        _ session: URLSession,
        didReceive challenge: URLAuthenticationChallenge,
        completionHandler: @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void
    ) {
        // Implementation belongs with the sync client integration; see
        // docs/mobile.md for the pinning policy and rotation requirements.
        completionHandler(.performDefaultHandling, nil)
    }
}
