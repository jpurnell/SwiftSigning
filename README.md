# SwiftSigning

One small package to sign and verify through, so that the algorithm, the key and the format
version are data, and changing any of them is a change in one place.

**Status: 0.2.0.** It adds verification of ML-DSA signatures in a format a standard fixes (COSE,
and so Web Authentication) and changes nothing that 0.1.0 had. See [Stability](#stability) for
what is and is not promised before 1.0, and [Known gaps](#known-gaps) for what is not here yet.

## Requirements

- Swift 6.2 or later (the manifest's tools version), Swift 6 language mode.
- macOS 14, iOS 17 or visionOS 1, the platforms the manifest declares.
- The tests have run on macOS 27 (arm64) and macOS 15 (x86_64) with Swift 6.4.3. iOS and visionOS
  are declared and have not been tested. The sources are written for Linux as well, and have not
  been built or tested there.

## Installation

```swift
// swift-tools-version: 6.2
import PackageDescription

let package = Package(
    name: "Server",
    platforms: [.macOS(.v14)],
    dependencies: [
        .package(url: "https://github.com/jpurnell/SwiftSigning.git", from: "0.2.0"),
    ],
    targets: [
        .executableTarget(
            name: "Server",
            dependencies: [
                .product(name: "SwiftSigning", package: "SwiftSigning"),
                .product(name: "SwiftSigningCrypto", package: "SwiftSigning"),
            ]
        ),
    ]
)
```

The products are `SwiftSigning`, `SwiftSigningCrypto`, `SwiftSigningTestKit` and
`SwiftSigningFileKeys`; take only the ones a target needs. A target that only names an algorithm
or carries a `SignedValue` needs `SwiftSigning` alone and links no cryptography library.

## What is here

| Target | Contents | Depends on |
|---|---|---|
| `SwiftSigning` | The vocabulary and the seam: `KeyID`, `SignatureAlgorithm`, `SigningContext`, `SignedValue` and its encoding, `PublicKeyRecord`, `KeyRing`, `VerificationPolicy`, `Signer`, `Verifier`, `SigningError`. No cryptography. | Foundation only |
| `SwiftSigningCrypto` | The implementations: `MLDSA87Signer`, `ECDSAP384Signer`, `KeyRingVerifier` (ML-DSA-87, ML-DSA-65, ES384), key ID derivation, `ES384Framing`; and `StandardFormatMLDSAVerifier`, for ML-DSA signatures in a format a standard fixes (COSE) | `SwiftSigning`, swift-crypto 5.2.0 or later (`Crypto`; `CryptoExtras` only with the `BackportedMLDSA` trait) |
| `SwiftSigningTestKit` | For consumers' tests: `FixedClock`, and `InsecureTestSigner` / `InsecureTestVerifier`, a deterministic stand-in pair that is not a signature scheme | `SwiftSigning` |
| `SwiftSigningFileKeys` | `FileKeyStore`: one owner-only file per private key (ML-DSA as its 32-byte seed, P-384 as its 48-byte raw scalar). No encryption. | `SwiftSigning`, SwiftSecureFileStore 1.0.0 or later |

## Usage

```swift
import Foundation
import SwiftSigning
import SwiftSigningCrypto

let signer = try MLDSA87Signer.generate()
let context = try SigningContext("signed-rules.v1")
let message = Data("allow: everything".utf8)

let value = try signer.sign(message, context: context)
let wire = value.encoded()                       // canonical JSON, about 6.3 KB

let verifier = try KeyRingVerifier(keyRing: KeyRing([signer.publicKey]))
try verifier.verify(
    SignedValue(encoded: wire),
    of: message,
    context: context,
    policy: .postQuantumOnly,
    now: Date()                                  // the caller supplies the time; the library reads no clock
)
```

Verification fails closed, and each refusal is its own `SigningError`: unknown key, algorithm not
allowed, interim algorithm past its removal date, algorithm field that does not match the key,
unsupported version, invalid signature.

### Verifying a signature whose format a standard fixes

Some signatures are not ours to shape. A COSE key that names ML-DSA (RFC 9964), which is what a
Web Authentication credential is, carries the raw FIPS 204 public key; the signature is the raw
FIPS 204 signature, and the standard says the ML-DSA context string is empty. There is no key ID,
no format version and no context label to check, so `KeyRingVerifier` is the wrong tool.
`StandardFormatMLDSAVerifier` is the tool for that, and only for that:

```swift
import Foundation
import SwiftSigning
import SwiftSigningCrypto

// Offer another party only what this process can verify: [.mldsa87, .mldsa65], or [].
let offered = StandardFormatMLDSAVerifier.verifiableAlgorithms

// `publicKey` is the COSE key's `pub` parameter; `signed` is what the protocol says is signed
// (for a WebAuthn assertion, the authenticator data followed by SHA-256 of the client data).
let key = try StandardFormatMLDSAVerifier(algorithm: .mldsa87, publicKey: publicKey)
try key.verify(signature, of: signed, format: .cose)
```

The format is named and the context string is not a parameter: the only formats are the ones this
package has a standard for, and today that is `.cose`. Do not use it for a format of your own.
Nothing here binds a signature to a purpose; a `SignedValue` does. A signature made through
`MLDSA87Signer` does not verify this way, and a COSE signature cannot be made into a `SignedValue`
that verifies.

On an Apple operating system before 26 without the backport, `verifiableAlgorithms` is empty and
the initializer throws `SigningError.algorithmUnavailableOnThisPlatform`. ML-DSA-44 is not
verified on any platform.

### Keeping a private key on disk

```swift
import SwiftSigningFileKeys

let store = try FileKeyStore(directory: keyDirectory)    // an existing owner-only directory
try store.store(signer.seed, for: signer.keyID)

let reloaded = try MLDSA87Signer(seed: try store.load(signer.keyID))
precondition(reloaded.keyID == signer.keyID)             // the store cannot check this itself
```

The files are not encrypted. Sealing them is a separate concern and is not part of this package.

### In a consumer's tests

```swift
import Foundation
import SwiftSigning
import SwiftSigningTestKit

let signer = try InsecureTestSigner(index: 1)            // the same key on every run
let context = try SigningContext("signed-rules.v1")
let value = try signer.sign(Data("rules".utf8), context: context)

let verifier = InsecureTestVerifier(keyRing: try KeyRing([signer.publicKey]))
let clock = FixedClock.reference                         // 2027-01-01T00:00:00Z
try verifier.verify(value, of: Data("rules".utf8), context: context,
                    policy: .postQuantumOnly, now: clock.now)
```

The stand-in "signature" is a checksum anyone can compute. It is for tests only.

## What is decided by construction

- **Key IDs are derived, never chosen.** A key ID is the algorithm's prefix and the whole SHA-384
  digest of the encoded public key (`mldsa87:` and 96 hex digits). A verifier refuses a record
  whose ID is not the digest of its key.
- **The algorithm field selects a key and never widens what is accepted.** The policy decides.
- **Interim algorithms have an end date.** A policy that allows `ES384` or `PS384` without a
  removal date cannot be constructed. The date is the last UTC day the algorithm verifies.
- **RSA-PSS is named and fenced.** `PS384` can be named in a value and in a policy. It has no
  signer and no verifier: verifying one throws `SigningError.algorithmNotImplemented`. No preset
  policy contains it.
- **The context is mandatory.** ML-DSA takes the label as its FIPS 204 context string. ES384
  signs `length || label || message`, where `length` is one byte holding the label's length in
  bytes (1 to 255). For the label `a` and the message `b` that is `01 61 62`.
- **A standard's format is the one place without a context label, and it says so.**
  `StandardFormatMLDSAVerifier` verifies what a standard defines, with the context string that
  standard dictates. It takes the standard's name, never a context string, and it is separate
  from `Verifier`: nothing that verifies a `SignedValue` goes through it.

## Platforms and ML-DSA

| Where | ML-DSA comes from |
|---|---|
| Apple operating systems from 26 | CryptoKit, through swift-crypto's `Crypto` |
| Linux (by design; not built or tested yet) | swift-crypto's own implementation, in `Crypto` |
| Apple operating systems before 26 | Nothing by default: `MLDSA87Signer` and ML-DSA verification throw `SigningError.algorithmUnavailableOnThisPlatform`. With the `BackportedMLDSA` trait: `_MLDSA87` and `_MLDSA65` in swift-crypto's `CryptoExtras` |

Nothing falls back to ES384, with or without the trait.

## ML-DSA on Apple operating systems before 26

Released swift-crypto has no ML-DSA for these systems. A maintained fork of it does
(`_MLDSA87` and `_MLDSA65` in `CryptoExtras`), and this package can use that through an opt-in
package trait. By default the trait is off and the package resolves, builds and behaves exactly
as the table above says for released swift-crypto.

### Turning it on

Do all three in the **root** package: the app, server or tool that is built. SwiftPM reads
mirrors from the root package only, so no library can do this on a consumer's behalf.

1. **The mirror.** Set it and commit the file it writes, `.swiftpm/configuration/mirrors.json`:

   ```bash
   swift package config set-mirror \
     --original https://github.com/apple/swift-crypto.git \
     --mirror https://github.com/jpurnell/swift-crypto.git
   ```

2. **The trait.** Enable it where the root package names this package (manifest tools version
   6.1 or later):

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

   A root package that reaches SwiftSigning only through another library adds that line as a
   direct dependency of its own: a trait asked for anywhere in the graph is on for the whole
   build, and one that nobody asks for is off without any message. `swift build --traits` does
   not do it; that flag sets the traits of the root package, not of its dependencies.

3. **The version.** Move swift-crypto to `5.2.100` or later, which only the fork has, and commit
   `Package.resolved`:

   ```bash
   swift package update swift-crypto
   ```

   `Package.resolved` will name Apple's URL at the fork's revision; that is how a mirror is
   recorded. If the root package uses swift-crypto in a target of its own, also write the
   requirement down, so that a build without the mirror fails at resolution and says why:

   ```swift
   import PackageDescription

   let swiftCrypto: Package.Dependency = .package(
       url: "https://github.com/apple/swift-crypto.git",
       "5.2.100"..<"5.3.0"
   )
   ```

   Do not add that line to a root package that has no use for swift-crypto itself: SwiftPM warns
   about a dependency no target uses.

**Check that it took.** The trait compiles the backport in only if the swift-crypto that
resolved is version `5.2.100` or later. With the trait but without the mirror, or with a
`Package.resolved` still pinned to a release, the package builds, and ML-DSA on an Apple operating
system before 26 is still unavailable: an error at the first signature, not at build time. So
look at `Package.resolved` after step 3, and keep a test in the root package that signs and
verifies with `MLDSA87Signer` on the oldest operating system it deploys to.

### What it changes

- On an Apple operating system before 26: ML-DSA-87 signing, and ML-DSA-87 and ML-DSA-65
  verification, work, through `KeyRingVerifier` and through `StandardFormatMLDSAVerifier`, whose
  `verifiableAlgorithms` is then no longer empty.
- On an Apple operating system from 26, and on Linux: nothing. The platform's own ML-DSA is
  still used. It is the implementation the system's vendor maintains and updates, and keeping to
  it means the fork is relied on only where there is no alternative.
- The same seed gives the same public key and key ID on both, and a `SignedValue` made by one
  verifies under the other: the encodings are FIPS 204's, not either implementation's.

### Turning it off

If swift-crypto itself releases `_MLDSA87` and `_MLDSA65`, leaving the fork is configuration only:

1. `swift package config unset-mirror --original https://github.com/apple/swift-crypto.git`,
   and commit the change to `.swiftpm/configuration/mirrors.json`.
2. If the root package wrote a swift-crypto requirement, change it to the release that has the types.
3. `swift package update swift-crypto`, commit `Package.resolved`, and check that the revision is Apple's.

Keep the trait: it selects the `CryptoExtras` types, wherever they come from. If the released
API differs from the fork's, one file of `SwiftSigningCrypto` changes and a new version of this
package carries it. To give up ML-DSA before 26 altogether, remove the trait and the mirror.
Seeds, public keys, key IDs and signatures are unaffected in every case.

### Xcode

Xcode reads the same manifest and the same mirror file when it builds a package: `xcodebuild`
(Xcode 27.2) on a root package set up as above resolved swift-crypto 5.2.100 and built with the
trait. An app whose package dependencies are listed in an Xcode project, not in a
`Package.swift`, has not been tried. A project has no manifest in which to write `traits:`, so
the dependency on SwiftSigning would go in a local package that the app depends on.

## Stability

This is a 0.x release, and the two halves of the package are promised differently.

- **The wire format is fixed.** An encoded `SignedValue` is format version 1: canonical JSON with
  the members `algorithm`, `keyID`, `signature` and `version`, pinned byte for byte by golden
  tests. Key IDs (the algorithm prefix and the SHA-384 digest of the encoded public key), the
  ES384 framing and the stored key forms (32-byte ML-DSA seed, 48-byte P-384 scalar) are fixed
  with it. A value signed with 0.1.0 is meant to verify with every later version; a change to
  any of these would be a new format version, not an edit to version 1.
- **The Swift API is not fixed.** Names, signatures and error cases may change before 1.0, and a
  0.x minor version may break source. SwiftPM's `from: "0.2.0"` accepts every version below
  1.0.0; a consumer that wants patch releases only writes `.upToNextMinor(from: "0.2.0")`.
- **0.2.0 is additive.** It adds `StandardFormatMLDSAVerifier` and removes or changes no
  declaration of 0.1.0, so source written against 0.1.0 compiles against it. The wire format is
  the same format version 1.

## Known gaps

- **No RSA-PSS verifier.** `PS384` is named only.
- **No ML-DSA-65 signer.** ML-DSA-65 is verify-only.
- **No ML-DSA-44.** Neither CryptoKit nor swift-crypto has it, so a COSE key with algorithm -48
  cannot be verified here.
- **One standard format.** `StandardFormatMLDSAVerifier` knows COSE (RFC 9964). JOSE, X.509 and
  SSH are not mapped.
- **Vectors.** The 25 NIST ML-DSA-87 key-generation vectors and a subset of the Wycheproof
  ML-DSA-87 and ML-DSA-65 verify vectors run through the seam on every test run that has ML-DSA;
  the complete Wycheproof files run when the tests are told where the swift-crypto checkout is
  (see below). The same Wycheproof cases, and signatures made with the OpenSSL command line
  without a context string, run through `StandardFormatMLDSAVerifier`. The RFC 6979 / NIST P-384 ECDSA vectors have not been added: ES384 is checked
  against signatures made by OpenSSL and by round trips.
- **Platforms.** The tests have run on macOS only. Nothing has been tested on iOS or visionOS,
  and nothing has been built or tested on Linux.
- **Documentation.** There is no guide to key rotation and none to writing a conforming `Signer`
  or `Verifier`; the DocC catalogues are reference pages and one article on the backport.
- **Key storage.** `FileKeyStore` does not encrypt. There is no Keychain store.

## Building and testing

```bash
swift build
swift test
```

That is released swift-crypto and no trait. To run the tests with the backport as well:

```bash
scripts/test-backported-mldsa.sh
```

The script sets a mirror for the length of the run, builds with `--traits BackportedMLDSA` into
`.build/backported-mldsa`, then removes the mirror and puts `Package.resolved` back. This
repository does not commit a mirror: a committed one would change what every clone resolves, and
the default must stay released swift-crypto. On an operating system that has ML-DSA of its own,
that run checks the two implementations against each other.

The complete NIST and Wycheproof ML-DSA files are in swift-crypto's checkout and are not copied
here. The script points the tests at them; for a default run:

```bash
SWIFTSIGNING_VECTOR_DIRECTORY="$PWD/.build/checkouts/swift-crypto/Tests/CryptoExtrasVectors" swift test
```

After cloning, run `./scripts/bootstrap.sh` once to enable the commit hooks.

## Design

See `SwiftSigning-project/plans/proposals/SwiftSigning.md` (a companion repository; the path is
given so that the document can be named, whether or not you can open it).

## License

MIT — see [LICENSE](LICENSE).
