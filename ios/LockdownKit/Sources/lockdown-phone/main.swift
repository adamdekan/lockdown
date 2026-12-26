// The app without its screen, to test the same code against a real gateway on
// Linux. Its key is a file without protection: never use it for real approvals.
import Crypto
import Foundation
import LockdownKit

struct FileKey: Signer {
    let key: P256.Signing.PrivateKey
    var publicKey: Data { key.publicKey.derRepresentation }
    func sign(_ message: Data, reason: String) async throws -> Data { try key.signature(for: message).derRepresentation }
}

struct Saved: Codable { var enrolment: Enrolment; let key: Data }

func fail(_ text: String) -> Never {
    FileHandle.standardError.write(Data((text + "\n").utf8))
    exit(1)
}

let args = CommandLine.arguments
guard args.count > 2 else { fail("usage: lockdown-phone FILE join LINK | list | approve ID | deny ID | stop AGENT") }
let file = URL(fileURLWithPath: args[1])
do {
    if args[2] == "join", args.count == 4 {
        guard let i = Invitation(args[3]) else { fail("not a link of Lockdown") }
        let key = P256.Signing.PrivateKey()
        let e = Enrolment(host: i.host, id: Data((0..<20).map { _ in UInt8.random(in: 0...255) }).base64URL)
        try await Gateway(e, signer: FileKey(key: key)).join(i.ticket)
        try JSONEncoder().encode(Saved(enrolment: e, key: key.rawRepresentation)).write(to: file)
        print(keyCode(key.publicKey.derRepresentation))
        exit(0)
    }
    var saved = try JSONDecoder().decode(Saved.self, from: Data(contentsOf: file))
    let gateway = Gateway(saved.enrolment, signer: FileKey(key: try P256.Signing.PrivateKey(rawRepresentation: saved.key)))
    try await gateway.signIn()
    saved.enrolment = await gateway.enrolment
    try JSONEncoder().encode(saved).write(to: file)
    let all = try await gateway.overview()
    switch (args[2], args.count > 3 ? args[3] : "") {
    case ("list", _):
        for r in all.requests { print(r.id, r.state.rawValue, r.who, r.title, r.summary.replacingOccurrences(of: "\n", with: " "), separator: "\t") }
        for a in all.agents { print("agent", a.name, a.purpose ?? "", separator: "\t") }
    case ("approve", let id):
        guard let r = all.requests.first(where: { $0.id == id }) else { fail("no such request") }
        try await gateway.decide(.approve(request: id, window: TimeInterval(r.window)), reason: "")
    case ("deny", let id): try await gateway.decide(.deny(request: id), reason: "")
    case ("stop", let name): try await gateway.decide(.stop(agent: name), reason: "")
    default: fail("unknown command")
    }
} catch { fail(error.localizedDescription) }
