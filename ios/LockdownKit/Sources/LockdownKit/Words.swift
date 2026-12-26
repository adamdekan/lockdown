import Foundation

private let actions = [
    "ssh:shell": "Shell", "ssh:exec": "Run commands", "ssh:sftp": "File transfer", "http:read": "Read", "http:write": "Write",
    "mcp:list": "List tools", "mcp:call": "Call tools", "mcp:read": "Read resources", "tcp:connect": "Open connection", "session:end": "End sessions",
    "k8s:read": "Look at objects", "k8s:write": "Change objects", "k8s:exec": "Shell in a pod", "k8s:connect": "Forward a port", "k8s:secrets": "Kubernetes secrets",
    "k8s:discovery": "List kinds", "desktop:view": "Watch the desktop", "desktop:control": "Use the desktop", "desktop:clipboard": "Clipboard",
    "desktop:files": "Drives and files", "reveal": "Reveal secret", "rotate": "Rotate secret", "connect": "Reach directly"
]

public func actionName(_ a: String) -> String {
    actions[a] ?? (a.hasPrefix("db:") ? "Database: " + a.dropFirst(3) : a)
}

/// How long an approval lasts, in the largest unit that fits.
public func span(_ seconds: Int) -> String {
    let m = Int((Double(seconds) / 60).rounded())
    let (n, unit) = m >= 60 && m % 60 == 0 ? (m / 60, "hour") : (m, "minute")
    return "\(n) \(unit)\(n == 1 ? "" : "s")"
}
