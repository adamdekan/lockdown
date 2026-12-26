import SwiftUI
import VisionKit

/// A page with one thing to do.
private struct Page<Content: View, Actions: View>: View {
    let title: String
    let text: String
    @ViewBuilder let content: Content
    @ViewBuilder let actions: Actions
    @Environment(Model.self) private var model

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 20) {
                Mark()
                VStack(alignment: .leading, spacing: 8) {
                    Text(title).font(.title.bold()).accessibilityAddTraits(.isHeader)
                    Text(text).foregroundStyle(.secondary)
                }
                content
                if let p = model.problem { Text(p).foregroundStyle(.red) }
            }
            .padding(24)
            .padding(.top, 48)
            .frame(maxWidth: 480, alignment: .leading)
            .frame(maxWidth: .infinity)
        }
        .scrollBounceBehavior(.basedOnSize)
        .safeAreaInset(edge: .bottom) {
            VStack(spacing: 12) { actions }.controlSize(.large).padding(24).frame(maxWidth: 480)
        }
        .background(Color(.systemGroupedBackground))
    }
}

struct Wide: View {
    let title: String
    let icon: String

    var body: some View { Label(title, systemImage: icon).fontWeight(.semibold).frame(maxWidth: .infinity) }
}

struct JoinScreen: View {
    @Environment(Model.self) private var model
    @State private var scanning = false

    var body: some View {
        Page(title: "Approve with this phone", text: "At your computer, open Settings in the Lockdown console, choose Add phone and scan the code.") {} actions: {
            if DataScannerViewController.isSupported {
                Button { scanning = true } label: { Wide(title: "Scan code", icon: "qrcode.viewfinder") }.buttonStyle(.borderedProminent)
            }
            PasteButton(payloadType: String.self) { s in
                guard let text = s.first else { return }
                Task { @MainActor in await model.join(text) }
            }
        }
        .disabled(model.busy)
        .fullScreenCover(isPresented: $scanning) {
            NavigationStack {
                Scanner { text in
                    scanning = false
                    Task { await model.join(text) }
                }
                .ignoresSafeArea()
                .navigationTitle("Scan the code")
                .navigationBarTitleDisplayMode(.inline)
                .toolbar { ToolbarItem(placement: .cancellationAction) { Button("Cancel") { scanning = false } } }
            }
        }
    }
}

private struct Scanner: UIViewControllerRepresentable {
    let found: (String) -> Void

    func makeUIViewController(context: Context) -> DataScannerViewController {
        let c = DataScannerViewController(recognizedDataTypes: [.barcode(symbologies: [.qr])], isHighlightingEnabled: true)
        c.delegate = context.coordinator
        return c
    }

    func updateUIViewController(_ c: DataScannerViewController, context: Context) { try? c.startScanning() }

    static func dismantleUIViewController(_ c: DataScannerViewController, coordinator: Coordinator) { c.stopScanning() }

    func makeCoordinator() -> Coordinator { Coordinator(found) }

    @MainActor final class Coordinator: NSObject, DataScannerViewControllerDelegate {
        private var found: ((String) -> Void)?

        init(_ found: @escaping (String) -> Void) { self.found = found }

        func dataScanner(_ scanner: DataScannerViewController, didAdd items: [RecognizedItem], allItems: [RecognizedItem]) {
            for case .barcode(let b) in items {
                guard let text = b.payloadStringValue, let f = found else { continue }
                found = nil // once
                f(text)
            }
        }
    }
}

struct CompareScreen: View {
    @Environment(Model.self) private var model
    let code: String

    var body: some View {
        Page(title: "Compare this code", text: "Your computer must show the same one. If it doesn't, stop there: someone else has used your code.") {
            Text(code)
                .font(.system(.title, design: .monospaced).weight(.medium))
                .minimumScaleFactor(0.6).lineLimit(1)
                .frame(maxWidth: .infinity).padding(.vertical, 24)
                .background(Color(.secondarySystemGroupedBackground), in: .rect(cornerRadius: 16))
                .accessibilityIdentifier("code")
            Text("Then sign it at your computer. This phone can approve as soon as an admin has accepted it.").foregroundStyle(.secondary)
        } actions: {
            Button { model.compared() } label: { Wide(title: "Done", icon: "checkmark") }.buttonStyle(.borderedProminent)
        }
    }
}

struct SignInScreen: View {
    @Environment(Model.self) private var model
    @State private var removing = false

    var body: some View {
        Page(title: "Lockdown", text: model.host ?? "") {} actions: {
            Button { Task { await model.signIn() } } label: { Wide(title: "Sign in", icon: "faceid") }.buttonStyle(.borderedProminent)
            Button("Remove from this phone", role: .destructive) { removing = true }
        }
        .disabled(model.busy)
        .confirmationDialog("Remove the key from this phone?", isPresented: $removing, titleVisibility: .visible) {
            Button("Remove", role: .destructive) { Task { await model.remove() } }
        } message: { Text("To use the phone again, you add it at your computer. Tell an admin, so that the old key leaves the policy.") }
    }
}
