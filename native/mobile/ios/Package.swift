// swift-tools-version: 5.9
import PackageDescription

let package = Package(
    name: "SealedMobile",
    platforms: [
        .iOS(.v16),
        .macOS(.v13),
    ],
    products: [
        .library(name: "SealedMobile", targets: ["SealedMobile"]),
        .executable(name: "SealedApp", targets: ["SealedApp"]),
        .executable(name: "SealedMobileSmoke", targets: ["SealedMobileSmoke"]),
    ],
    targets: [
        .systemLibrary(
            name: "CSealedMobile",
            path: "CSealedMobile"
        ),
        .target(
            name: "SealedMobile",
            dependencies: ["CSealedMobile"],
            path: "SealedMobile",
            resources: [.process("PrivacyInfo.xcprivacy")]
        ),
        .executableTarget(
            name: "SealedApp",
            dependencies: ["SealedMobile"],
            path: "SealedApp"
        ),
        .executableTarget(
            name: "SealedMobileSmoke",
            dependencies: ["SealedMobile"],
            path: "SealedMobileSmoke"
        ),
    ]
)
