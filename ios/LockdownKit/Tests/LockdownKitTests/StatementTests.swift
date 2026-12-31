import Foundation
import Testing
@testable import LockdownKit
#if canImport(CryptoKit)
import CryptoKit
#else
import Crypto
#endif

private let now = Date(timeIntervalSince1970: 1_800_000_000) // 2027-01-15T08:00:00Z
private let approval = #"{"id":"a1","request":"r1","request_hash":"q-_9","approve":true,"key":"k1","created":"2027-01-15T08:00:00.123456789Z","not_after":"2027-01-15T09:00:00.123456789Z"}"#
private let stop = #"{"id":"v1","kind":"agent","key":"k1","target":"bot","reason":"stopped from the phone","at":"2027-01-15T08:00:00Z"}"#

private func offer(_ payload: String, kind: String = "approval", net: String = "n1", key: String = "k1") -> Offer {
    Offer(challenge: Statement.challenge(net: net, kind: kind, payload: Data(payload.utf8)).base64URL, key: key, net: net, kind: kind, payload: payload)
}

private func check(_ o: Offer, _ d: Decision) throws { _ = try Statement.check(o, is: d, key: "k1", net: "n1", now: now) }

/// The hash is the one of the Go program, taken from internal/trust.
@Test func challengeMatchesTheNodes() {
    #expect(Statement.challenge(net: "n1", kind: "approval", payload: Data(#"{"a":1}"#.utf8)).base64URL == "DsLioq__Ck2ELfhIIqVftU1Bk87rFIulb-M7S-HwU58")
}

@Test func whatWasTappedIsSigned() throws {
    try check(offer(approval), .approve(request: "r1", window: 3600))
    try check(offer(approval.replacingOccurrences(of: "true", with: "false")), .deny(request: "r1"))
    try check(offer(stop, kind: "revoke"), .stop(agent: "bot"))
}

@Test func anythingElseIsRefused() {
    let yes = Decision.approve(request: "r1", window: 3600)
    let cases: [(String, Offer, Decision)] = [
        ("another request", offer(approval), .approve(request: "r2", window: 3600)),
        ("approval for a refusal", offer(approval), .deny(request: "r1")),
        ("lasts longer than shown", offer(approval), .approve(request: "r1", window: 600)),
        ("a stop for an approval", offer(stop, kind: "revoke"), yes),
        ("another agent", offer(stop, kind: "revoke"), .stop(agent: "other")),
        ("a person, not an agent", offer(stop.replacingOccurrences(of: #""agent""#, with: #""user""#), kind: "revoke"), .stop(agent: "bot")),
        ("another network", offer(approval, net: "n2"), yes),
        ("another key", offer(approval, key: "k2"), yes),
        ("another key inside", offer(approval.replacingOccurrences(of: "k1", with: "k2")), yes),
        ("a second field with other case", offer(approval.dropLast() + #","Request":"r9"}"#), yes),
        ("the same field twice", offer(approval.dropLast() + #","request":"r1"}"#), yes),
        ("one more field", offer(approval.dropLast() + #","comment":"x"}"#), yes),
        ("white space", offer(approval + " "), yes),
        ("a field smuggled into a value", offer(approval.replacingOccurrences(of: "q-_9", with: #"x\",\"y"#)), yes),
        ("not JSON", offer("x"), yes),
        ("another hash", Offer(challenge: offer(stop).challenge, key: "k1", net: "n1", kind: "approval", payload: approval), yes)
    ]
    for (name, o, d) in cases {
        #expect(throws: Refusal.self, "\(name)") { try check(o, d) }
    }
}

@Test func signInCannotBeAStatement() throws {
    let nonce = Data(repeating: 7, count: 32)
    let good = SignIn(challenge: Statement.challenge(net: "n1", kind: "phone-login", payload: nonce).base64URL, net: "n1", nonce: nonce.base64URL)
    _ = try good.check(net: nil)
    _ = try good.check(net: "n1")
    #expect(throws: Refusal.otherNetwork) { try good.check(net: "n2") }
    #expect(throws: Refusal.notWhatWasTapped) { try SignIn(challenge: offer(approval).challenge, net: "n1", nonce: nonce.base64URL).check(net: "n1") }
    #expect(throws: Refusal.badAnswer) { try SignIn(challenge: good.challenge, net: "n1", nonce: "AA").check(net: "n1") }
}

private struct Key: Signer {
    let key = P256.Signing.PrivateKey()
    var publicKey: Data { key.publicKey.derRepresentation }
    func sign(_ message: Data, reason: String) async throws -> Data { try key.signature(for: message).derRepresentation }
}

@Test func touchHasTheFormOfWebAuthn() async throws {
    let k = Key(), hash = Data(repeating: 1, count: 32)
    let t = try await Touch.make(hash, host: "approve.example.com:8443", signer: k, reason: "")
    let client = try #require(try JSONSerialization.jsonObject(with: t.client) as? [String: Any])
    #expect(client["origin"] as? String == "https://approve.example.com:8443")
    #expect(client["challenge"] as? String == hash.base64URL)
    #expect(t.auth.prefix(32) == Data(SHA256.hash(data: Data("approve.example.com".utf8))))
    #expect(t.auth.count == 37 && t.auth[32] == 5)
    let sig = try P256.Signing.ECDSASignature(derRepresentation: t.sig)
    #expect(k.key.publicKey.isValidSignature(sig, for: t.auth + Data(SHA256.hash(data: t.client))))
}

@Test func onlyLinksOfTheComputerAreTaken() {
    let t = String(repeating: "a", count: 22)
    #expect(Invitation("https://approve.example.com/#add=\(t)") == Invitation(" https://approve.example.com/#add=\(t)\n"))
    #expect(Invitation("https://approve.example.com:8443/#add=\(t)")?.host == "approve.example.com:8443")
    for bad in ["http://approve.example.com/#add=\(t)", "https://a@b.example/#add=\(t)", "https://approve.example.com/#add=short", "https://approve.example.com/x#add=\(t)", "https://A\"b/#add=\(t)", ""] {
        #expect(Invitation(bad) == nil, "\(bad)")
    }
}

@Test func words() {
    #expect(actionName("http:write") == "Write" && actionName("db:read") == "Database: read" && actionName("new:one") == "new:one")
    #expect(span(3600) == "1 hour" && span(1800) == "30 minutes" && span(5400) == "90 minutes")
    #expect(Statement.date("2027-01-15T08:00:00.5Z") == now && Statement.date("2027-01-15T09:00:00+01:00") == now && Statement.date("x") == nil)
}

@Test func keyCodeIsTheOneOfTheComputer() {
    #expect(keyCode(Data([0])) == "6e34 0b9c ffb3 7a98 9ca5")
}
