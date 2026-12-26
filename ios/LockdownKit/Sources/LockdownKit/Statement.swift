import Foundation
#if canImport(CryptoKit)
import CryptoKit
#else
import Crypto
#endif

/// What the gateway has prepared for signing.
public struct Offer: Decodable, Sendable {
    public let challenge, key, net, kind, payload: String

    public init(challenge: String, key: String, net: String, kind: String, payload: String) {
        (self.challenge, self.key, self.net, self.kind, self.payload) = (challenge, key, net, kind, payload)
    }
}

/// What the person has tapped on. Only a statement that says exactly this gets signed.
public enum Decision: Equatable, Sendable {
    case approve(request: String, window: TimeInterval)
    case deny(request: String)
    case stop(agent: String)
}

public enum Refusal: LocalizedError, Equatable {
    case notWhatWasTapped, otherNetwork, badAnswer

    public var errorDescription: String? {
        switch self {
        case .notWhatWasTapped: "The gateway prepared something else than you chose. Nothing was signed. Tell your admin."
        case .otherNetwork: "This gateway now speaks for another network. Nothing was signed. Tell your admin."
        case .badAnswer: "The gateway gave an answer that this app doesn't understand."
        }
    }
}

public enum Statement {
    /// The hash that a signature covers: network, kind and content, each with its length.
    public static func challenge(net: String, kind: String, payload: Data) -> Data {
        let type = "lockdown/v1/\(net)/\(kind)"
        var b = Data("DSSEv1 \(type.utf8.count) \(type) \(payload.count) ".utf8)
        b.append(payload)
        return Data(SHA256.hash(data: b))
    }

    private struct Approval: Decodable {
        let id, request, request_hash, key, created, not_after: String
        let approve: Bool
    }

    private struct Revocation: Decodable {
        let id, kind, key, target, reason, at: String
    }

    /// Checks that an offer says what the person has chosen and returns the hash to sign.
    ///
    /// The statement is written again from its parts and must match byte for byte. So nothing can hide
    /// in it that this app reads differently than the nodes do, such as a field that is there twice.
    public static func check(_ o: Offer, is decision: Decision, key: String, net: String, now: Date = .now) throws -> Data {
        guard o.net == net else { throw Refusal.otherNetwork }
        guard o.key == key else { throw Refusal.notWhatWasTapped }
        let payload = Data(o.payload.utf8)
        let again: String
        switch decision {
        case .approve(let request, _), .deny(let request):
            var approve = false
            if case .approve = decision { approve = true }
            guard o.kind == "approval", let a = try? JSONDecoder().decode(Approval.self, from: payload),
                  a.request == request, a.approve == approve, a.key == key else { throw Refusal.notWhatWasTapped }
            if case .approve(_, let window) = decision {
                // A lead of five minutes covers clocks that differ.
                guard let end = date(a.not_after), end <= now.addingTimeInterval(window + 300) else { throw Refusal.notWhatWasTapped }
            }
            guard [a.id, a.request_hash, a.created, a.not_after].allSatisfy(plain) else { throw Refusal.notWhatWasTapped }
            again = #"{"id":"\#(a.id)","request":"\#(request)","request_hash":"\#(a.request_hash)","approve":\#(approve),"key":"\#(key)","created":"\#(a.created)","not_after":"\#(a.not_after)"}"#
        case .stop(let agent):
            guard o.kind == "revoke", let r = try? JSONDecoder().decode(Revocation.self, from: payload),
                  r.kind == "agent", r.target == agent, r.key == key, plain(agent), [r.id, r.at].allSatisfy(plain),
                  r.reason.allSatisfy({ $0.isASCII && ($0.isLetter || $0 == " ") }) else { throw Refusal.notWhatWasTapped }
            again = #"{"id":"\#(r.id)","kind":"agent","key":"\#(key)","target":"\#(agent)","reason":"\#(r.reason)","at":"\#(r.at)"}"#
        }
        guard Data(again.utf8) == payload else { throw Refusal.notWhatWasTapped }
        let hash = challenge(net: net, kind: o.kind, payload: payload)
        guard o.challenge == hash.base64URL else { throw Refusal.notWhatWasTapped }
        return hash
    }

    /// Characters of ids, hashes and times. None of them means anything in JSON.
    private static func plain(_ s: String) -> Bool {
        !s.isEmpty && s.utf8.allSatisfy { (48...58).contains($0) || (65...90).contains($0) || (97...122).contains($0) || [43, 45, 46, 47, 61, 95].contains($0) }
    }

    /// Reads the times of the gateway, which may carry up to nine digits after the second.
    public static func date(_ s: String) -> Date? {
        let whole = s.replacing(/\.\d+/, with: "")
        return try? Date(whole, strategy: .iso8601)
    }
}

/// The challenge of a sign-in, with the parts it was made of.
public struct SignIn: Decodable, Sendable {
    public let challenge, net, nonce: String

    public init(challenge: String, net: String, nonce: String) {
        (self.challenge, self.net, self.nonce) = (challenge, net, nonce)
    }

    /// A gateway could pass off a statement as a sign-in. Made again from its parts, it can't be one.
    public func check(net pinned: String?) throws -> Data {
        guard pinned == nil || pinned == net else { throw Refusal.otherNetwork }
        guard !net.isEmpty, !net.contains("/"), let n = Data(base64URL: nonce), n.count == 32 else { throw Refusal.badAnswer }
        let hash = Statement.challenge(net: net, kind: "phone-login", payload: n)
        guard hash.base64URL == challenge else { throw Refusal.notWhatWasTapped }
        return hash
    }
}
