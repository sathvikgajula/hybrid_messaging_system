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
    ],
    targets: [
        .systemLibrary(
            name: "CSealedMobile",
            path: "CSealedMobile"
        ),
        .target(
            name: "SealedMobile",
            dependencies: ["CSealedMobile"],
            path: "SealedMobile"
        ),
    ]
)
