// swift-tools-version: 6.0
import PackageDescription

// The part of the app that decides what gets signed. It has no screen, so it is
// tested on Linux as well, against a real gateway. Apple's systems bring
// CryptoKit, Linux needs the same functions from a package.
#if os(Linux)
let packages: [Package.Dependency] = [.package(url: "https://github.com/apple/swift-crypto.git", "3.0.0"..<"5.0.0")]
let crypto: [Target.Dependency] = [.product(name: "Crypto", package: "swift-crypto")]
let tools: [Target] = [.executableTarget(name: "lockdown-phone", dependencies: ["LockdownKit"] + crypto)]
#else
let packages: [Package.Dependency] = []
let crypto: [Target.Dependency] = []
let tools: [Target] = []
#endif

let package = Package(
    name: "LockdownKit",
    platforms: [.iOS(.v18), .macOS(.v15)],
    products: [.library(name: "LockdownKit", targets: ["LockdownKit"])],
    dependencies: packages,
    targets: [
        .target(name: "LockdownKit", dependencies: crypto),
        .testTarget(name: "LockdownKitTests", dependencies: ["LockdownKit"] + crypto)
    ] + tools
)
