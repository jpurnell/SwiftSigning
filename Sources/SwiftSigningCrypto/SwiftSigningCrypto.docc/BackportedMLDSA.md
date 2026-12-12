# ML-DSA on Apple operating systems before 26

How a root package turns on ML-DSA where the operating system has none, and how it turns it off again.

## Overview

On Apple operating systems from version 26, and on Linux, ML-DSA comes from the `Crypto` product
of swift-crypto and nothing on this page is needed. (Both halves are tested: on Linux x86_64 and on the iOS and visionOS 27.3
simulators, all of the package's tests pass with ML-DSA native.) On an Apple operating system before 26,
``MLDSA87Signer`` and ML-DSA verification throw
`SigningError.algorithmUnavailableOnThisPlatform`.

The package trait `BackportedMLDSA` changes that second sentence. With it, this module is also
compiled against `_MLDSA87` and `_MLDSA65` in swift-crypto's `CryptoExtras` product, and uses them
on an Apple operating system before 26. Released swift-crypto does not have those types. They
exist in a maintained fork, so the trait is useful only together with a SwiftPM mirror that makes
the root package resolve swift-crypto to that fork. The trait is off by default: a package that
does nothing gets released swift-crypto and the behaviour of the first paragraph.

### Turning it on

All three steps are taken in the **root** package: the app, server or tool that is built, not a
library in between. SwiftPM reads mirrors from the root package only, so a library cannot do
this for its consumers.

1. Set the mirror, and commit the file it writes (`.swiftpm/configuration/mirrors.json`) so that
   every build host resolves the same thing:

   ```bash
   swift package config set-mirror \
     --original https://github.com/apple/swift-crypto.git \
     --mirror https://github.com/jpurnell/swift-crypto.git
   ```

2. Enable the trait where the root package names this package. The manifest needs tools version
   6.1 or later:

   ```swift
   // swift-tools-version: 6.2
   import PackageDescription

   let package = Package(
       name: "Server",
       platforms: [.macOS(.v14)],
       dependencies: [
           .package(
               url: "https://github.com/jpurnell/SwiftSigning.git",
               from: "0.2.0",
               traits: ["BackportedMLDSA"]
           ),
       ],
       targets: [
           .executableTarget(
               name: "Server",
               dependencies: [.product(name: "SwiftSigningCrypto", package: "SwiftSigning")]
           ),
       ]
   )
   ```

   If the root package reaches this package only through another library, add the line above as a
   direct dependency of the root as well. SwiftPM enables a trait for the whole build if any
   package in the graph asks for it, and leaves it off, without any message, if none does.
   `swift build --traits` does not do it: that flag sets the traits of the root package, not of
   its dependencies.

3. Move swift-crypto to a version that has the types, `5.2.100` or later from the fork, and commit
   `Package.resolved`:

   ```bash
   swift package update swift-crypto
   ```

   The fork's tags are Apple's version with a patch number of 100 or more, so the newest version
   the mirror offers is the fork's. `Package.resolved` then records Apple's URL at a revision that
   is the fork's; that is what a mirror does. A root package that already uses swift-crypto in
   one of its own targets should also say so in its requirement, so that a build without the
   mirror fails at resolution with a clear message:

   ```swift
   import PackageDescription

   let swiftCrypto: Package.Dependency = .package(
       url: "https://github.com/apple/swift-crypto.git",
       "5.2.100"..<"5.3.0"
   )
   ```

   A root package that does not use swift-crypto itself should not add that line only for the
   requirement: SwiftPM warns about a dependency no target uses.

### Checking that it took

The trait compiles the backport in only if the swift-crypto that resolved is version `5.2.100`
or later. With the trait and without the mirror, or with a `Package.resolved` still pinned to a
release, the package builds and ML-DSA on an Apple operating system before 26 is still
unavailable: an error at the first signature, not at build time. Look at `Package.resolved` after
step 3, and keep a test in the root package that signs and verifies with ``MLDSA87Signer`` on the
oldest operating system it deploys to.

The second condition is there because the trait cannot be trusted alone. SwiftPM sets every
trait when it builds symbol graphs, which is how documentation is generated, whatever traits were
asked for; without the version check, generating this package's documentation against released
swift-crypto would not compile.

### What changes and what does not

- On an Apple operating system before 26, ML-DSA-87 signing, and ML-DSA-87 and ML-DSA-65
  verification, work: through ``KeyRingVerifier`` and through ``StandardFormatMLDSAVerifier``,
  whose ``StandardFormatMLDSAVerifier/verifiableAlgorithms`` is then no longer empty. Nothing
  else changes.
- On an Apple operating system from 26 and on Linux, the platform's own ML-DSA is still used,
  with or without the trait. The operating system's implementation is the one its vendor
  maintains and updates, and the backport is kept to the systems that have nothing else.
- A seed gives the same public key and the same key ID on both. A `SignedValue` made by one
  verifies under the other. All three encodings are fixed by FIPS 204, and the tests check the
  two implementations against each other and against the NIST and Wycheproof vectors.
- There is still no fallback. Without the trait, an older Apple operating system reports ML-DSA
  as unavailable; it never signs or verifies with ES384 in its place.

### Turning it off

If swift-crypto releases `_MLDSA87` and `_MLDSA65` in `CryptoExtras`, leaving the fork is a
change of configuration in the root package, with no source change:

1. Remove the mirror, and commit the change:

   ```bash
   swift package config unset-mirror --original https://github.com/apple/swift-crypto.git
   ```

2. If the root package states a swift-crypto requirement of its own, set it to the release that
   has the types.
3. Run `swift package update swift-crypto` and commit `Package.resolved`. Check that the revision
   it records is Apple's.

Keep the trait: it means "use the `CryptoExtras` types before 26", not "use the fork". If the
released API differs from the fork's, the difference is absorbed in one file of this module
(`BackportedMLDSA.swift`) and arrives as a release of this package.

To stop using the backport altogether, for example once no deployment target is below 26,
remove the trait from the dependency as well as the mirror. Stored seeds, public keys, key IDs
and signatures are unaffected either way.

### Xcode

Xcode reads the same manifest and the same mirror file when it builds a package: `xcodebuild`
(Xcode 27.2) on a root package set up as above resolved swift-crypto 5.2.100 and built with the
trait. An app whose package dependencies are listed in an Xcode project, not in a
`Package.swift`, has not been tried. A project has no manifest in which to write `traits:`, so
the dependency on SwiftSigning would go in a local package that the app depends on.

### Testing this package with the trait

This repository does not commit a mirror, because a committed mirror would change what everyone
who clones it resolves. `scripts/test-backported-mldsa.sh` sets one for the length of a test run,
builds into its own scratch directory, and puts `Package.resolved` back.
