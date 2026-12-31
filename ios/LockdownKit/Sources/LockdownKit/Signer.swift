import Foundation
#if canImport(CryptoKit)
import CryptoKit
#else
import Crypto
#endif

/// A P-256 key that asks its owner before each signature.
public protocol Signer: Sendable {
    /// SubjectPublicKeyInfo, DER.
    var publicKey: Data { get }
    /// ECDSA over SHA-256 of the message, DER. `reason` is shown to the person.
    func sign(_ message: Data, reason: String) async throws -> Data
}

/// The answer of a security key in the form of WebAuthn, which every node checks.
public struct Touch: Codable, Sendable {
    public let auth, client, sig: Data

    public static func make(_ challenge: Data, host: String, signer: any Signer, reason: String) async throws -> Touch {
        // Written by hand, so that the bytes are known. A host has no character that JSON would escape.
        let client = Data(#"{"type":"webauthn.get","challenge":"\#(challenge.base64URL)","origin":"https://\#(host)","crossOrigin":false}"#.utf8)
        let name = host.split(separator: ":")[0]
        var auth = Data(SHA256.hash(data: Data(name.utf8)))
        auth.append(contentsOf: [0x05, 0, 0, 0, 0]) // person present and checked, no counter
        let sig = try await signer.sign(auth + Data(SHA256.hash(data: client)), reason: reason)
        return Touch(auth: auth, client: client, sig: sig)
    }
}

/// The code that the phone and the computer show, to compare.
public func keyCode(_ publicKey: Data) -> String {
    let hex = Array(SHA256.hash(data: publicKey).prefix(10).map { String(format: "%02x", $0) }.joined())
    return stride(from: 0, to: hex.count, by: 4).map { String(hex[$0..<$0 + 4]) }.joined(separator: " ")
}

public extension Data {
    var base64URL: String {
        base64EncodedString().replacingOccurrences(of: "+", with: "-").replacingOccurrences(of: "/", with: "_").replacingOccurrences(of: "=", with: "")
    }

    init?(base64URL s: String) {
        let b = s.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
        self.init(base64Encoded: b + String(repeating: "=", count: (4 - b.count % 4) % 4))
    }
}
