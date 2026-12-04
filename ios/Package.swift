// swift-tools-version: 5.9
import PackageDescription

let package = Package(
    name: "RizeNetNetwork",
    platforms: [.iOS(.v13)],
    products: [
        .library(name: "RizeNetNetwork", targets: ["RizeNetNetwork"])
    ],
    targets: [
        .binaryTarget(
            name: "networkFFI",
            path: "RizeNetNetwork.xcframework"
        ),
        .target(
            name: "RizeNetNetwork",
            dependencies: ["networkFFI"],
            path: "Sources/RizeNetNetwork"
        ),
    ]
)
