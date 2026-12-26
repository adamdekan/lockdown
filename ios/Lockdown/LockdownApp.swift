import SwiftUI
import UserNotifications

@main
struct LockdownApp: App {
    @UIApplicationDelegateAdaptor(Delegate.self) private var delegate
    @State private var model = Model.shared
    @Environment(\.scenePhase) private var phase

    var body: some Scene {
        WindowGroup {
            Root()
                .environment(model)
                // The app switcher shows no request.
                .overlay { if phase == .background { Color(.systemBackground).ignoresSafeArea().overlay { Mark(size: 72) } } }
                .task(id: phase) { if phase == .active { await model.follow() } }
        }
    }
}

final class Delegate: NSObject, UIApplicationDelegate, UNUserNotificationCenterDelegate {
    func application(_ application: UIApplication, didFinishLaunchingWithOptions options: [UIApplication.LaunchOptionsKey: Any]? = nil) -> Bool {
        UNUserNotificationCenter.current().delegate = self
        return true
    }

    func application(_ application: UIApplication, didRegisterForRemoteNotificationsWithDeviceToken token: Data) {
        Task { await Model.shared.register(token) }
    }

    func application(_ application: UIApplication, didFailToRegisterForRemoteNotificationsWithError error: any Error) {
        Model.shared.problem = "Notifications can't be used: \(error.localizedDescription)"
    }

    // An open app shows the request anyway.
    nonisolated func userNotificationCenter(_ center: UNUserNotificationCenter, willPresent notification: UNNotification) async -> UNNotificationPresentationOptions { [] }
}

struct Root: View {
    @Environment(Model.self) private var model

    var body: some View {
        switch model.stage {
        case .new: JoinScreen()
        case .compare(let code): CompareScreen(code: code)
        case .signedOut: SignInScreen()
        case .signedIn(let all): Home(all: all)
        }
    }
}

struct Mark: View {
    var size: CGFloat = 56

    var body: some View {
        Canvas { c, s in
            let u = s.width / 32
            c.fill(Path(roundedRect: CGRect(origin: .zero, size: s), cornerRadius: 8 * u, style: .continuous), with: .color(.accentColor))
            var l = Path()
            l.move(to: CGPoint(x: 10 * u, y: 7.5 * u))
            l.addLine(to: CGPoint(x: 10 * u, y: 24.5 * u))
            l.addLine(to: CGPoint(x: 23 * u, y: 24.5 * u))
            c.stroke(l, with: .color(.white), lineWidth: 4 * u)
            c.fill(Path(CGRect(x: 17 * u, y: 7.5 * u, width: 6 * u, height: 9.5 * u)), with: .color(.white))
        }
        .frame(width: size, height: size)
        .accessibilityHidden(true)
    }
}
