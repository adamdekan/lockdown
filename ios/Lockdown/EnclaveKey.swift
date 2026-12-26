import CryptoKit
import Foundation
import LocalAuthentication
import LockdownKit

/// The key of this phone. The Secure Enclave made it and never gives it out. It signs only after Face ID
/// or Touch ID, not after the passcode, and stops working when someone adds a face or finger.
struct EnclaveKey: Signer {
    enum Failure: LocalizedError {
        case unavailable, notConfirmed, gone, keychain(OSStatus)

        var errorDescription: String? {
            switch self {
            case .unavailable: "This phone needs Face ID or Touch ID, switched on in Settings."
            case .notConfirmed: "Not confirmed. Nothing was signed."
            case .gone: "The key of this phone doesn't work any more, for example because Face ID was set up again. Remove the phone here and add it again at your computer."
            case .keychain(let s): "The keychain refused (\(s))."
            }
        }
    }

    private let sealed: Data // only this phone's Secure Enclave can use it
    let publicKey: Data

    static func make() throws -> EnclaveKey {
        guard SecureEnclave.isAvailable, LAContext().canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: nil),
              let access = access()
        else { throw Failure.unavailable }
        let k = try SecureEnclave.P256.Signing.PrivateKey(accessControl: access)
        return EnclaveKey(sealed: k.dataRepresentation, publicKey: k.publicKey.derRepresentation)
    }

    private static func access() -> SecAccessControl? {
        SecAccessControlCreateWithFlags(nil, kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly, [.privateKeyUsage, .biometryCurrentSet], nil)
    }

    func sign(_ message: Data, reason: String) async throws -> Data {
        let context = LAContext()
        context.localizedFallbackTitle = ""
        guard context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: nil), let access = Self.access() else { throw Failure.unavailable }
        do {
            guard try await context.evaluateAccessControl(access, operation: .useKeySign, localizedReason: reason) else { throw Failure.notConfirmed }
        } catch { throw Failure.notConfirmed }
        context.interactionNotAllowed = true // the face was just checked, so a second question means trouble
        defer { context.invalidate() }
        do {
            return try SecureEnclave.P256.Signing.PrivateKey(dataRepresentation: sealed, authenticationContext: context).signature(for: message).derRepresentation
        } catch { throw Failure.gone }
    }

    // MARK: Keychain

    private static var item: [String: Any] { [kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: "phone-key"] }
    private struct Stored: Codable { let sealed, publicKey: Data }

    static func load() -> EnclaveKey? {
        var out: CFTypeRef?
        let q = item.merging([kSecReturnData as String: true]) { $1 }
        guard SecItemCopyMatching(q as CFDictionary, &out) == errSecSuccess, let d = out as? Data,
              let s = try? JSONDecoder().decode(Stored.self, from: d) else { return nil }
        return EnclaveKey(sealed: s.sealed, publicKey: s.publicKey)
    }

    func save() throws {
        Self.delete()
        let d = try JSONEncoder().encode(Stored(sealed: sealed, publicKey: publicKey))
        let q = Self.item.merging([kSecValueData as String: d, kSecAttrAccessible as String: kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly]) { $1 }
        let s = SecItemAdd(q as CFDictionary, nil)
        guard s == errSecSuccess else { throw Failure.keychain(s) }
    }

    static func delete() { SecItemDelete(item as CFDictionary) }
}
