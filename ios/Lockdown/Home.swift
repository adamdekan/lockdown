import LockdownKit
import SwiftUI

struct Home: View {
    let all: Overview
    private var waiting: [AccessRequest] { all.requests.filter(\.waits) }

    var body: some View {
        TabView {
            Tab("Requests", systemImage: "tray") { RequestsScreen(all: all, waiting: waiting) }.badge(waiting.count)
            Tab("AI agents", systemImage: "sparkles.rectangle.stack") { AgentsScreen(all: all) }
        }
    }
}

private struct Account: ToolbarContent {
    @Environment(Model.self) private var model
    let all: Overview

    var body: some ToolbarContent {
        ToolbarItem(placement: .topBarTrailing) {
            Menu("Account", systemImage: "person.crop.circle") {
                Section("\(all.user), \(all.net)") {
                    Button("Sign out", systemImage: "rectangle.portrait.and.arrow.right") { Task { await model.signOut() } }
                }
            }
        }
    }
}

private struct RequestsScreen: View {
    @Environment(Model.self) private var model
    let all: Overview
    let waiting: [AccessRequest]
    @State private var open: AccessRequest?

    var body: some View {
        NavigationStack {
            List {
                if let p = model.problem, open == nil { Text(p).foregroundStyle(.red) }
                if all.apns && !model.notifications {
                    Section {
                        Button("Turn on notifications", systemImage: "bell") { Task { await model.askForNotifications() } }
                    } footer: { Text("The message says only that something waits, never what.") }
                }
                if !waiting.isEmpty {
                    Section("Waiting") { rows(waiting) }
                }
                let rest = all.requests.filter { !$0.waits }.prefix(30)
                if !rest.isEmpty {
                    Section("Last 24 hours") { rows(Array(rest)) }
                }
            }
            .overlay {
                if all.requests.isEmpty { ContentUnavailableView("Nothing waits", systemImage: "checkmark.shield", description: Text("Requests that you can decide show up here.")) }
            }
            .navigationTitle("Requests")
            .toolbar { Account(all: all) }
            .refreshable { await model.refresh() }
            .sheet(item: $open) { DecisionSheet(request: $0) }
        }
    }

    private func rows(_ l: [AccessRequest]) -> some View {
        ForEach(l) { r in
            Button { model.problem = nil; open = r } label: { RequestRow(r: r) }.foregroundStyle(.primary)
        }
    }
}

private struct RequestRow: View {
    let r: AccessRequest

    private var word: (String, Color) {
        switch r.state {
        case .waiting: (r.need > 1 ? "\(r.have) of \(r.need)" : "Waiting", .orange)
        case .approved: ("Approved", .green)
        case .denied: ("Denied", .red)
        case .over: (r.exact ? "Used or expired" : "Expired", .secondary)
        }
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 4) {
            HStack(alignment: .firstTextBaseline) {
                Text(r.title).font(.headline)
                Spacer()
                if let d = Statement.date(r.created) { Text(d, format: .relative(presentation: .numeric, unitsStyle: .narrow)).font(.caption).foregroundStyle(.secondary) }
            }
            Label(r.who, systemImage: r.agent ? "sparkles" : "person").font(.subheadline).foregroundStyle(.secondary).lineLimit(1)
            if !r.reason.isEmpty { Text(r.reason).font(.subheadline).lineLimit(2) }
            if r.exact && !r.summary.isEmpty { Text(r.summary).font(.caption.monospaced()).foregroundStyle(.secondary).lineLimit(2) }
            if !r.waits { Text(word.0).font(.caption.weight(.medium)).foregroundStyle(word.1) }
        }
        .padding(.vertical, 4)
        .accessibilityElement(children: .combine)
    }
}

private struct DecisionSheet: View {
    @Environment(Model.self) private var model
    @Environment(\.dismiss) private var dismiss
    let request: AccessRequest

    var body: some View {
        NavigationStack {
            List {
                Section {
                    LabeledContent("Asked by", value: request.who)
                    if request.agent { LabeledContent("Answers to", value: request.user) }
                    LabeledContent("Allows", value: request.exact ? "Exactly this call, once" : "As often as needed for \(span(request.window))")
                    if !request.reason.isEmpty {
                        VStack(alignment: .leading, spacing: 4) { Text("Reason").foregroundStyle(.secondary); Text(request.reason) }
                    }
                }
                if request.exact && !request.summary.isEmpty {
                    Section("The exact call") { Text(request.summary).font(.footnote.monospaced()).textSelection(.enabled) }
                }
                if !request.readable { Text("This gateway can't read the details, so this one can only be approved at your computer.").foregroundStyle(.orange) }
                if let p = model.problem { Text(p).foregroundStyle(.red) }
            }
            .navigationTitle(request.title)
            .navigationBarTitleDisplayMode(.inline)
            .toolbar { ToolbarItem(placement: .cancellationAction) { Button("Close") { dismiss() } } }
            .safeAreaInset(edge: .bottom) {
                if request.waits {
                    HStack(spacing: 12) {
                        Button { answer(.deny(request: request.id), "Deny: \(request.title)") } label: { Wide(title: "Deny", icon: "xmark") }.buttonStyle(.bordered)
                        Button { answer(.approve(request: request.id, window: TimeInterval(request.window)), "Approve: \(request.title)") } label: { Wide(title: "Approve", icon: "faceid") }
                            .buttonStyle(.borderedProminent).disabled(!request.readable)
                    }
                    .controlSize(.large).disabled(model.busy).padding().background(.bar)
                }
            }
        }
        .interactiveDismissDisabled(model.busy)
        .presentationDetents([.medium, .large])
    }

    private func answer(_ d: Decision, _ reason: String) {
        Task { if await model.decide(d, reason: reason) { dismiss() } }
    }
}

private struct AgentsScreen: View {
    @Environment(Model.self) private var model
    let all: Overview
    @State private var stopping: Agent?

    var body: some View {
        NavigationStack {
            List {
                if let p = model.problem { Text(p).foregroundStyle(.red) }
                ForEach(all.agents) { a in
                    HStack {
                        VStack(alignment: .leading, spacing: 4) {
                            Text(a.name).font(.headline)
                            Text(task(a)).font(.subheadline).foregroundStyle(.secondary)
                        }
                        Spacer()
                        Button("Stop", role: .destructive) { model.problem = nil; stopping = a }.buttonStyle(.bordered).tint(.red).disabled(model.busy)
                    }
                }
            }
            .overlay { if all.agents.isEmpty { ContentUnavailableView("You have no agents", systemImage: "sparkles") } }
            .navigationTitle("AI agents")
            .toolbar { Account(all: all) }
            .refreshable { await model.refresh() }
            .confirmationDialog("Stop \(stopping?.name ?? "")?", isPresented: Binding { stopping != nil } set: { if !$0 { stopping = nil } }, titleVisibility: .visible, presenting: stopping) { a in
                Button("Stop agent", role: .destructive) { Task { await model.decide(.stop(agent: a.name), reason: "Stop \(a.name) for good") } }
            } message: { _ in Text("It loses all access at once and for good. To use it again, it needs a new invitation.") }
        }
    }

    private func task(_ a: Agent) -> String {
        guard let p = a.purpose, let u = a.until.flatMap(Statement.date) else { return "No task, so it can do nothing" }
        return "\(p), until \(u.formatted(date: .omitted, time: .shortened))"
    }
}
