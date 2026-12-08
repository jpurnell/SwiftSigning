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
        .library(
            name: "SwiftSigningCrypto",
            targets: ["SwiftSigningCrypto"]
        ),
        .library(
            name: "SwiftSigningTestKit",
            targets: ["SwiftSigningTestKit"]
        ),
        .library(
            name: "SwiftSigningFileKeys",
            targets: ["SwiftSigningFileKeys"]
        ),
    ],
    dependencies: [
        .package(url: "https://github.com/swiftlang/swift-docc-plugin", from: "1.4.3"),
        // 5.2.0 is the first release with ML-DSA in the `Crypto` product.
        .package(url: "https://github.com/apple/swift-crypto.git", from: "5.2.0"),
        .package(url: "https://github.com/jpurnell/SwiftSecureFileStore.git", from: "1.0.0"),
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
        // The implementations behind the seam, and key ID derivation. The only target that
        // imports a cryptography library; it contains no cryptography of its own.
        .target(
            name: "SwiftSigningCrypto",
            dependencies: [
                "SwiftSigning",
                .product(name: "Crypto", package: "swift-crypto"),
            ],
            swiftSettings: [
                .enableUpcomingFeature("ApproachableConcurrency"),
            ]
        ),
        .testTarget(
            name: "SwiftSigningCryptoTests",
            dependencies: ["SwiftSigning", "SwiftSigningCrypto"],
            swiftSettings: [
                .enableUpcomingFeature("ApproachableConcurrency"),
            ]
        ),
        // For consumers' tests: deterministic stand-in keys and a fixed clock. Foundation only,
        // so a consumer's tests run on every platform and link no cryptography library.
        .target(
            name: "SwiftSigningTestKit",
            dependencies: ["SwiftSigning"],
            swiftSettings: [
                .enableUpcomingFeature("ApproachableConcurrency"),
            ]
        ),
        .testTarget(
            name: "SwiftSigningTestKitTests",
            dependencies: ["SwiftSigning", "SwiftSigningTestKit"],
            swiftSettings: [
                .enableUpcomingFeature("ApproachableConcurrency"),
            ]
        ),
        // Private keys on disk: one owner-only file per key. File mechanics only; it does not
        // encrypt, and it links no cryptography library.
        .target(
            name: "SwiftSigningFileKeys",
            dependencies: [
                "SwiftSigning",
                .product(name: "SwiftSecureFileStore", package: "SwiftSecureFileStore"),
            ],
            swiftSettings: [
                .enableUpcomingFeature("ApproachableConcurrency"),
            ]
        ),
        .testTarget(
            name: "SwiftSigningFileKeysTests",
            dependencies: [
                "SwiftSigning",
                "SwiftSigningCrypto",
                "SwiftSigningFileKeys",
                .product(name: "SwiftSecureFileStore", package: "SwiftSecureFileStore"),
            ],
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
