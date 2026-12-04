// swift-tools-version: 5.9
import PackageDescription

let package = Package(
    name: "Smoke",
    platforms: [.iOS(.v13)],
    dependencies: [
        // имя обязательно: identity локального пакета иначе берётся из имени папки ("ios")
        .package(name: "RizeNetNetwork", path: "..")
    ],
    targets: [
        .target(
            name: "Smoke",
            dependencies: [.product(name: "RizeNetNetwork", package: "RizeNetNetwork")],
            path: "Sources/Smoke"
        )
    ]
)
