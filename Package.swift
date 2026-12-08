// swift-tools-version: 6.2
// legibility:description: The signing seam: algorithm, key and format version are data, so changing one is a change in one place.
//
// 6.2, not the local toolchain's default: a tools-version above a consumer's compiler is a
// resolution failure on the machine that matters.

import PackageDescription

let package = Package(
    name: "SwiftSigning",
    // The same floor as the packages that will sign through this one. The vocabulary target is
    // Foundation-only and would build lower; the floor is set by the consumers, not by the code.
    platforms: [
        .macOS(.v14),
        .iOS(.v17),
        .visionOS(.v1),
    ],
    products: [
        .library(
            name: "SwiftSigning",
            targets: ["SwiftSigning"]
        ),
    ],
    dependencies: [
        .package(url: "https://github.com/swiftlang/swift-docc-plugin", from: "1.4.3"),
    ],
    targets: [
        // The vocabulary and the seam. Foundation only, so that a package which merely names an
        // algorithm or carries a `SignedValue` does not link a cryptography library.
        .target(
            name: "SwiftSigning",
            swiftSettings: [
                .enableUpcomingFeature("ApproachableConcurrency"),
            ]
        ),
        .testTarget(
            name: "SwiftSigningTests",
            dependencies: ["SwiftSigning"],
            swiftSettings: [
                .enableUpcomingFeature("ApproachableConcurrency"),
            ]
        ),
    ]
)
