// swift-tools-version: 5.10
import PackageDescription

let package = Package(
    name: "ODSKit",
    platforms: [
        .iOS(.v15),
        .macOS(.v14),
    ],
    products: [
        .library(
            name: "ODSKitCore",
            targets: ["ODSKitCore"]
        ),
    ],
    dependencies: [
        .package(url: "https://github.com/bedranfleck/attest-kit.git", from: "0.1.0"),
    ],
    targets: [
        .target(
            name: "ODSKitCCore",
            path: "Sources/ODSKitCCore",
            publicHeadersPath: "include",
            cxxSettings: [
                .headerSearchPath("include"),
                .unsafeFlags(["-std=c++20"]),
            ],
            linkerSettings: [
                .linkedFramework("Security", .when(platforms: [.iOS, .macOS])),
            ]
        ),
        .target(
            name: "ODSKitCore",
            dependencies: [
                "ODSKitCCore",
                .product(name: "AttestKitCore", package: "attest-kit", condition: .when(platforms: [.iOS, .macOS])),
            ],
            path: "Sources/ODSKitCore",
            resources: [
                .copy("Resources/PrivacyInfo.xcprivacy"),
            ]
        ),
        .testTarget(
            name: "ODSKitTests",
            dependencies: ["ODSKitCore"],
            path: "Tests/ODSKitTests"
        ),
    ],
    cxxLanguageStandard: .cxx20
)
