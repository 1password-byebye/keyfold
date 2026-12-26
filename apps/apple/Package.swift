// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "KeyfoldApple",
    defaultLocalization: "zh-Hans",
    platforms: [.iOS(.v18), .macOS(.v15)],
    products: [
        .library(name: "KeyfoldTransport", targets: ["KeyfoldTransport"]),
        .library(name: "KeyfoldCore", targets: ["KeyfoldCore"]),
        .library(name: "KeyfoldUI", targets: ["KeyfoldUI"]),
        .library(name: "KeyfoldCLIInstall", targets: ["KeyfoldCLIInstall"]),
    ],
    targets: [
        .binaryTarget(
            name: "KeyfoldCoreFFI",
            path: "Frameworks/KeyfoldCoreFFI.xcframework"
        ),
        .target(
            name: "KeyfoldTransport"
        ),
        .target(
            name: "KeyfoldCLIInstall"
        ),
        .target(
            name: "KeyfoldCore",
            dependencies: [
                "KeyfoldCoreFFI",
                "KeyfoldTransport",
            ],
            resources: [
                .process("Resources"),
            ]
        ),
        .target(
            name: "KeyfoldUI",
            dependencies: [
                "KeyfoldCLIInstall",
                "KeyfoldCore",
                "KeyfoldTransport",
            ],
            resources: [
                .process("Resources"),
            ]
        ),
        .testTarget(
            name: "KeyfoldTransportTests",
            dependencies: ["KeyfoldTransport"]
        ),
        .testTarget(
            name: "KeyfoldCoreTests",
            dependencies: ["KeyfoldCLIInstall", "KeyfoldCore", "KeyfoldTransport"]
        ),
    ]
)
