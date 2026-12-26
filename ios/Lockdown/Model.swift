import LockdownKit
import SwiftUI
import UserNotifications

/// Everything the screens show, and everything they can do.
@MainActor @Observable
final class Model {
    static let shared = Model()

    enum Stage {
        case new, compare(String), signedOut, signedIn(Overview)
    }

    private(set) var stage = Stage.new
    private(set) var busy = false
    var problem: String?
    private(set) var notifications = false

    @ObservationIgnored private var gateway: Gateway?
    @ObservationIgnored private static let place = "enrolment"

    private init() {
        if let d = UserDefaults.standard.data(forKey: Self.place), let e = try? JSONDecoder().decode(Enrolment.self, from: d), let k = EnclaveKey.load() {
            gateway = Gateway(e, signer: k)
            stage = .signedOut
        }
    }

    var host: String? {
        UserDefaults.standard.data(forKey: Self.place).flatMap { try? JSONDecoder().decode(Enrolment.self, from: $0) }?.host
    }

    /// Runs one action at a time and shows what went wrong. Returns whether it worked.
    @discardableResult
    private func run(_ action: () async throws -> Void) async -> Bool {
        guard !busy else { return false }
        busy = true
        problem = nil
        defer { busy = false }
        do {
            try await action()
            return true
        } catch let e as GatewayError where e.status == 401 {
            stage = .signedOut
        } catch {
            problem = error.localizedDescription
        }
        return false
    }

    private func keep(_ e: Enrolment) throws {
        UserDefaults.standard.set(try JSONEncoder().encode(e), forKey: Self.place)
    }

    func join(_ text: String) async {
        await run {
            guard let i = Invitation(text) else { throw GatewayError(status: 0, message: "This is not a code of Lockdown.") }
            let key = try EnclaveKey.make()
            let e = Enrolment(host: i.host, id: Data((0..<20).map { _ in UInt8.random(in: 0...255) }).base64URL)
            let g = Gateway(e, signer: key)
            try await g.join(i.ticket)
            try key.save()
            try keep(e)
            gateway = g
            stage = .compare(keyCode(key.publicKey))
        }
    }

    func compared() { stage = .signedOut }

    func signIn() async {
        guard let gateway else { return }
        await run {
            try await gateway.signIn()
            try keep(await gateway.enrolment)
            stage = .signedIn(try await gateway.overview())
            notifications = await UNUserNotificationCenter.current().notificationSettings().authorizationStatus == .authorized
            if notifications { UIApplication.shared.registerForRemoteNotifications() }
        }
    }

    func signOut() async {
        await gateway?.signOut()
        stage = .signedOut
    }

    /// Forgets the key. An admin should take the phone out of the policy as well.
    func remove() async {
        await gateway?.signOut()
        UIApplication.shared.unregisterForRemoteNotifications()
        EnclaveKey.delete()
        UserDefaults.standard.removeObject(forKey: Self.place)
        gateway = nil
        problem = nil
        stage = .new
    }

    /// Keeps the list fresh while the app is open.
    func follow() async {
        while !Task.isCancelled {
            await refresh()
            try? await Task.sleep(for: .seconds(3))
        }
    }

    func refresh() async {
        guard case .signedIn = stage, let gateway, !busy else { return }
        do {
            let all = try await gateway.overview()
            if case .signedIn = stage { stage = .signedIn(all) }
        } catch let e as GatewayError where e.status == 401 {
            stage = .signedOut
        } catch is CancellationError {
        } catch let e as URLError where e.code == .cancelled {
        } catch {
            problem = error.localizedDescription
        }
    }

    @discardableResult
    func decide(_ d: Decision, reason: String) async -> Bool {
        guard let gateway else { return false }
        let done = await run { try await gateway.decide(d, reason: reason) }
        if done { await refresh() }
        return done
    }

    func askForNotifications() async {
        await run {
            guard try await UNUserNotificationCenter.current().requestAuthorization(options: [.alert, .sound]) else {
                throw GatewayError(status: 0, message: "Notifications are switched off for Lockdown in Settings.")
            }
            notifications = true
            UIApplication.shared.registerForRemoteNotifications()
        }
    }

    func register(_ token: Data) async {
        do { try await gateway?.notify(token: token) } catch { problem = error.localizedDescription }
    }
}
