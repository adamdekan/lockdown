import Foundation
#if canImport(FoundationNetworking)
import FoundationNetworking
#endif

public struct AccessRequest: Decodable, Identifiable, Hashable, Sendable {
    public enum State: String, Decodable, Sendable { case waiting, approved, denied, over }

    public let id, who, user, resource, type, action, created, summary, reason: String
    public let agent, mine, exact, readable: Bool
    public let window, have, need: Int
    public let state: State

    public var waits: Bool { state == .waiting && !mine }
    public var title: String { "\(actionName(action)) on \(resource)" }
}

public struct Agent: Decodable, Identifiable, Hashable, Sendable {
    public let name: String
    public let purpose, until: String?
    public var id: String { name }
}

public struct Overview: Decodable, Sendable {
    public let user, phone, net, gateway, now: String
    public let requests: [AccessRequest]
    public let agents: [Agent]
    public let apns: Bool
}

public struct GatewayError: LocalizedError, Sendable {
    public let status: Int
    public let message: String
    public var errorDescription: String? { message }

    public init(status: Int, message: String) { (self.status, self.message) = (status, message) }
}

/// The link in the code that the computer shows.
public struct Invitation: Equatable, Sendable {
    public let host, ticket: String

    public init?(_ text: String) {
        guard let m = text.trimmingCharacters(in: .whitespacesAndNewlines).wholeMatch(of: /https:\/\/([a-z0-9][a-z0-9.-]*[a-z0-9](?::[0-9]{1,5})?)\/#add=([A-Za-z0-9_-]{22,64})/) else { return nil }
        (host, ticket) = (String(m.1), String(m.2))
    }
}

/// What the app remembers about its gateway. None of it is secret.
public struct Enrolment: Codable, Equatable, Sendable {
    public let host, id: String
    /// Known after the first sign-in, and never changes after that.
    public var net: String?

    public init(host: String, id: String, net: String? = nil) { (self.host, self.id, self.net) = (host, id, net) }
}

/// Talks to the page of one gateway.
public actor Gateway {
    public private(set) var enrolment: Enrolment
    private let signer: any Signer
    private let session: URLSession
    private var cookie: String?

    public init(_ e: Enrolment, signer: any Signer, session: URLSession? = nil) {
        enrolment = e
        self.signer = signer
        self.session = session ?? {
            let c = URLSessionConfiguration.ephemeral // cookies and answers stay in memory
            c.timeoutIntervalForRequest = 20
            c.httpShouldSetCookies = false // the actor keeps the only one itself
            c.httpCookieStorage = nil
            return URLSession(configuration: c)
        }()
    }

    private struct Problem: Decodable { let error: String }
    private struct Done: Decodable { let ok: Bool }

    private func call<T: Decodable>(_ path: String, _ body: (any Encodable)? = nil, as: T.Type = T.self) async throws -> T {
        guard let url = URL(string: "https://\(enrolment.host)/api/\(path)") else { throw Refusal.badAnswer }
        var q = URLRequest(url: url)
        if let body {
            q.httpMethod = "POST"
            q.httpBody = try JSONEncoder().encode(body)
            q.setValue("application/json", forHTTPHeaderField: "Content-Type")
            q.setValue("https://\(enrolment.host)", forHTTPHeaderField: "Origin")
        }
        if let cookie { q.setValue(cookie, forHTTPHeaderField: "Cookie") }
        let (data, answer) = try await session.data(for: q)
        if let c = (answer as? HTTPURLResponse)?.value(forHTTPHeaderField: "Set-Cookie")?.prefixMatch(of: /__Host-lockdown=[A-Za-z0-9]*/) {
            cookie = c.0.hasSuffix("=") ? nil : String(c.0)
        }
        let status = (answer as? HTTPURLResponse)?.statusCode ?? 0
        guard status == 200 else {
            throw GatewayError(status: status, message: (try? JSONDecoder().decode(Problem.self, from: data))?.error ?? "The gateway gave no answer")
        }
        guard let v = try? JSONDecoder().decode(T.self, from: data) else { throw Refusal.badAnswer }
        return v
    }

    /// Hands over the public key. It means nothing until the owner has signed it at the computer.
    public func join(_ ticket: String) async throws {
        let _: Done = try await call("join", ["join": ticket, "id": enrolment.id, "key": signer.publicKey.base64URL])
    }

    private struct Login: Encodable { let id, challenge, nonce: String; let touch: Touch }

    /// Signs in and returns the network this gateway belongs to.
    @discardableResult
    public func signIn() async throws -> String {
        let s: SignIn = try await call("login/start", [String: String]())
        let hash = try s.check(net: enrolment.net)
        let t = try await Touch.make(hash, host: enrolment.host, signer: signer, reason: "Sign in to see what waits for you")
        let _: Done = try await call("login", Login(id: enrolment.id, challenge: s.challenge, nonce: s.nonce, touch: t))
        enrolment.net = s.net
        return s.net
    }

    public func overview() async throws -> Overview { try await call("state") }

    public func signOut() async { let _: Done? = try? await call("logout", [String: String]()) }

    public func notify(token: Data) async throws {
        let _: Done = try await call("push", ["endpoint": "apns:" + token.map { String(format: "%02x", $0) }.joined()])
    }

    private struct Ask: Encodable { let id: String; let approve: Bool }
    private struct Signed: Encodable { let challenge: String; let touch: Touch }

    /// Has the gateway prepare a statement, checks it, asks the person and delivers it.
    public func decide(_ d: Decision, reason: String) async throws {
        guard let net = enrolment.net else { throw GatewayError(status: 401, message: "sign in again") }
        let o: Offer = switch d {
        case .approve(let r, _): try await call("decide", Ask(id: r, approve: true))
        case .deny(let r): try await call("decide", Ask(id: r, approve: false))
        case .stop(let a): try await call("stop", ["agent": a])
        }
        let hash = try Statement.check(o, is: d, key: enrolment.id, net: net)
        let t = try await Touch.make(hash, host: enrolment.host, signer: signer, reason: reason)
        let _: Done = try await call("sign", Signed(challenge: o.challenge, touch: t))
    }
}
