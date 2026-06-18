// swift-tools-version: 5.9
// Build: cd macos/AWSMFALogin && swift build -c release
// Run:   swift run AWSMFALogin
// .app:  ./scripts/make-app-bundle.sh → dist/AWS-MFA-Login.app
// .pkg:  ./scripts/make-installer-pkg.sh → dist/AWS-MFA-Login.pkg

import PackageDescription

let package = Package(
    name: "AWSMFALogin",
    platforms: [.macOS(.v14)],
    products: [
        .executable(name: "AWSMFALogin", targets: ["AWSMFALogin"]),
    ],
    dependencies: [
        .package(url: "https://github.com/soto-project/soto.git", from: "6.7.0"),
    ],
    targets: [
        .executableTarget(
            name: "AWSMFALogin",
            dependencies: [
                .product(name: "SotoSTS", package: "soto"),
                .product(name: "SotoIAM", package: "soto"),
            ],
            path: "Sources/AWSMFALogin"
        ),
    ]
)
