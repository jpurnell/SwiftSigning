# SwiftSigning

One small package to sign and verify through, so that the algorithm, the key and the format
version are data, and changing any of them is a change in one place.

**Status: 1.1.0.** The Swift API, the wire formats and the stored key forms are fixed for 1.x; see
[Stability](#stability) for exactly what that covers, and [Known gaps](#known-gaps) for what is not here.
JWS verification requires the caller to say what `typ` it expects, so that a good signature over another
kind of token is refused (RFC 8725, section 3.11). Coming from 0.3.0, see the changelog for 0.4.0: it
removes two signatures and adds a `SigningError` case.

## Requirements

- Swift 6.2 or later (the manifest's tools version), Swift 6 language mode.
- macOS 14, iOS 17 or visionOS 1, the platforms the manifest declares.
- The tests have run on macOS 27 (arm64), macOS 15 (x86_64) and Linux (x86_64, Swift 6.4.3), where
  all of them pass. On iOS and on visionOS all of them pass on the 27.3 simulators (arm64). Nothing
  has run on iOS or visionOS before 26, where ML-DSA needs the `BackportedMLDSA` trait.

## Installation

```swift
// swift-tools-version: 6.2
import PackageDescription

let package = Package(
    name: "Server",
    platforms: [.macOS(.v14)],
    dependencies: [
        .package(url: "https://github.com/jpurnell/SwiftSigning.git", from: "1.0.0"),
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
| `SwiftSigningCrypto` | The implementations: `MLDSA87Signer`, `ECDSAP384Signer`, `KeyRingVerifier` (ML-DSA-87, ML-DSA-65, ES384), key ID derivation, `ES384Framing`; and the mappings to formats a standard fixes: `StandardFormatMLDSAVerifier` (COSE), and for JOSE `JWSSigner`, `JWSVerifier`, `JSONWebKey`, `Base64URL` and the fenced `DictatedES256Signer` | `SwiftSigning`, swift-crypto 5.2.0 or later (`Crypto`; `CryptoExtras` only with the `BackportedMLDSA` trait) |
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

### Signing and verifying a compact JWS (JOSE)

JOSE is a standard that fixes the whole wire format, so the seam maps to it and invents nothing.
What is signed is `ASCII(BASE64URL(header) || '.' || BASE64URL(payload))`, not the seam's framed
bytes, and there is no context label: a JWS has no place for one. The caller gives a payload, an
optional `typ` and how the key is named. It cannot give a context string, an algorithm or a header.

```swift
import Foundation
import SwiftSigning
import SwiftSigningCrypto

let signer: any JWSSigner = try ECDSAP384Signer.generate()     // or MLDSA87Signer: nothing else changes
let claims = Data(#"{"iss":"client","aud":"https://server.example"}"#.utf8)

// `kid` is the derived key ID unless a counterparty dictates one.
let token = try signer.compactJWS(payload: claims, type: "JWT", key: .derivedKeyID)

// A ring, so that two live keys is the normal case; a policy, so that the header's `alg` decides nothing.
let lastDay = Date(timeIntervalSince1970: 1_812_412_800)       // 2027-06-08
let verifier = try JWSVerifier(keyRing: KeyRing([signer.publicKey]))
// The caller says what kind of token it expects. There is no value for "any": a token of another
// type, with a key this ring holds, is refused with `SigningError.unexpectedType`.
let verified = try verifier.verify(
    token, expectedType: "JWT", policy: .postQuantum(acceptingES384Through: lastDay), now: Date())
print(verified.payload.count)

// A proof of possession carries its own key (a DPoP proof, RFC 9449).
let proof = try signer.compactJWS(payload: claims, type: "dpop+jwt", key: .embeddedPublicKey)
let proved = try JWSVerifier.verifyWithEmbeddedKey(
    proof, expectedType: "dpop+jwt", policy: .postQuantum(acceptingES384Through: lastDay), now: Date())
print(proved.key.thumbprint(.sha256))                          // the `jkt` a token is bound to
```

`expectedType` is matched the way RFC 7515 section 4.1.9 says: `dpop+jwt`, `DPoP+JWT` and
`application/dpop+jwt` are the same type, a value with parameters or outside RFC 6838's grammar
matches nothing, and a token with no `typ` is refused unless the caller passes `.untyped`. A
migration from an earlier type can pass `JWSTypeRequirement([newType, .jwt], orUntyped: true)`; that
is a statement that two kinds of token cannot be told apart, and is for one release.

| `alg` | Sign | Verify | Signature |
|---|---|---|---|
| `ML-DSA-87` | `MLDSA87Signer` | yes | FIPS 204, empty context string (RFC 9964); 4,627 bytes |
| `ML-DSA-65` | no | yes | the same; 3,309 bytes |
| `ES384` | `ECDSAP384Signer` | yes | 96 bytes, R then S (RFC 7518, section 3.4); DER is refused |
| `ES256` | `DictatedES256Signer` | yes | 64 bytes, R then S. An exception; see below |

The verifier fails closed, each refusal with its own `SigningError`: an algorithm the policy does
not allow or whose date has passed; `none`, a MAC algorithm or any `alg` it cannot name; any
`crit`; a `kid` it does not know, or one that names a key of another algorithm; a signature of
the wrong length or encoding; base64url that is not canonical; a header that is not one JSON
object or repeats a member; more or fewer than three segments; more than 32,768 bytes. A key in a
token's header is never used by a verifier that has a ring. A token with no `kid` is refused
unless the verifier was built with `acceptingTokensWithoutKeyIdentifier: true`, which tries every
ring key of the token's algorithm; that is for signers that predate key IDs.

Use one key for one purpose. A JWS has no context label, so what separates a DPoP proof from a
request object is the `typ` and the claims, and what separates a JWS key from a `SignedValue` key
is that they are different keys.

#### ES256, for a counterparty that dictates it

This package adds a 256-bit curve deliberately, in one place. A push provider's provider token is
a JWT that the provider says must be ES256, signed with a key the provider issues and named by a
`kid` the provider assigns. Nothing stronger can be chosen, so the choice is between this and a
second JWS implementation in the consumer.

```swift
import Foundation
import SwiftSigning
import SwiftSigningCrypto

func providerToken(issuedKeyPEM: String, keyIdentifier: String, claims: Data) throws(SigningError) -> String {
    let signer = try DictatedES256Signer(pemRepresentation: issuedKeyPEM)
    return try signer.compactJWS(payload: claims, type: nil, key: .dictated(keyIdentifier))
}
```

It is fenced the way `PS384` is. It exists only as a compact JWS: `DictatedES256Signer` is not a
`Signer`, a `SignedValue` that names ES256 has no verifier, and `FileKeyStore` does not store its
key. No preset policy contains it, and a policy that allows it must give it a date. It is expected
to be removed when the counterparty accepts something stronger; the exception is recorded in
`cryptography-inventory.json` and is next reviewed on 2027-06-08. A consumer that uses it needs
its own inventory entry for the key: a cryptography checker will report the use until it has one.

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
- **JOSE is mapped, not reinvented, and the header's `alg` decides nothing.** A compact JWS is
  signed over the bytes RFC 7515 says, with the signature encoding RFC 7518 and RFC 9964 say. The
  verifier takes its algorithms from the policy and its keys from the ring, and refuses a token
  whose `alg` and key disagree.
- **ES256 is named and fenced.** It can be signed and verified only as a compact JWS for a
  counterparty that dictates it, never as a `SignedValue`; no preset policy contains it; it needs
  a date; and it has a review date of its own.
- **A standard's format is the one place without a context label, and it says so.**
  `StandardFormatMLDSAVerifier` verifies what a standard defines, with the context string that
  standard dictates. It takes the standard's name, never a context string, and it is separate
  from `Verifier`: nothing that verifies a `SignedValue` goes through it.

## Platforms and ML-DSA

| Where | ML-DSA comes from |
|---|---|
| Apple operating systems from 26 | CryptoKit, through swift-crypto's `Crypto` |
| Linux (built and tested on x86_64) | swift-crypto's own implementation, in `Crypto` |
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
               from: "1.0.0",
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

From 1.0.0 this package follows [semantic versioning](https://semver.org/spec/v2.0.0.html).

**Fixed for all of 1.x.** Changing any of these is 2.0, or a new format version for the encodings:

- **The wire formats.** An encoded `SignedValue` is format version 1: canonical JSON with the members
  `algorithm`, `keyID`, `signature` and `version`, pinned byte for byte by golden tests. Key IDs (the
  algorithm prefix and the SHA-384 digest of the encoded public key), the ES384 framing, and the stored key
  forms (32-byte ML-DSA seed, 48-byte P-384 scalar) are fixed with it. A value signed with 0.1.0 verifies.
- **What this package writes for the standards.** The JOSE header (`alg`, then `typ`, then `kid` or `jwk`, no
  whitespace), the canonical JWK forms, the signature encodings (ES384 96 bytes and ES256 64 bytes, R then S;
  ML-DSA as FIPS 204 under the empty context string), and the empty context string of `StandardFormatMLDSAVerifier`'s
  COSE format.
- **The Swift API of the four products** (`SwiftSigning`, `SwiftSigningCrypto`, `SwiftSigningFileKeys`,
  `SwiftSigningTestKit`): the name, signature and conformances of every public declaration at the 1.0.0 tag.
  Nothing on that list is removed or changed in 1.x. A release checks this with
  `swift package diagnose-api-breaking-changes 1.0.0`, which also reports a new case of `SignatureAlgorithm`
  or `SigningError` as breaking; those two are allowed to grow (below), and anything else it reports is a defect.
- **The `BackportedMLDSA` trait name.** A trait is part of the manifest's interface.
- **A verifier does not get looser.** A token or value refused in 1.0.0 is refused in every 1.x. A minor
  release may refuse more, only to close a vulnerability, and will say so in the changelog.
- **`JWSVerifier.maximumTokenLength` is a floor.** It may be raised; it will not be lowered.

**May change in a minor release.** `SignatureAlgorithm` and `SigningError` are not frozen, and a minor release
may add a case to either. Write `@unknown default` in a `switch` over them: a consumer that lists every case
and ends with it compiles without a warning today, and a case added later is then a warning, not an error. A
`switch` without it stops compiling when a case is added. New types, methods and parameters with defaults are
also additive.

**ES384 and ES256 are interim algorithms.** This package sets no end date for either: the caller's
`VerificationPolicy` does. The maintainer's review of both is on 2027-06-08, recorded in
`cryptography-inventory.json`, and consumers in this stack end ES384 verification after that day (refused from
2027-06-09). The 1.x line keeps both: `SignatureAlgorithm.ecdsaP384SHA384` and `.ecdsaP256SHA256`,
`ECDSAP384Signer` and `DictatedES256Signer` are not removed within 1.x. The review may deprecate them in a 1.x
minor; removal would be 2.0. ES256 stays a fenced exception: JOSE only, not a `Signer`, no preset policy, and a
policy that allows it must give it a date.

**`PS384` is named only.** There is no signer and no verifier, and `SigningError.algorithmNotImplemented`
says so. A verifier would be an addition.

**Where this was tested.** macOS 27 (arm64) and macOS 15 (x86_64), Linux x86_64, and the iOS and visionOS 27.3
simulators. Not run: iOS and visionOS before 26, Linux arm64, and the declared minimums (macOS 14, iOS 17,
visionOS 1) other than macOS 15.

## Known gaps

- **No RSA-PSS verifier.** `PS384` is named only.
- **No ML-DSA-65 signer.** ML-DSA-65 is verify-only.
- **No ML-DSA-44.** Neither CryptoKit nor swift-crypto has it, so a COSE key with algorithm -48
  cannot be verified here.
- **Two standard formats.** COSE (`StandardFormatMLDSAVerifier`, RFC 9964) and JOSE compact JWS.
  X.509 and SSH are not mapped. Of JOSE: no JSON serialization, no unprotected header, no detached
  payload, no `PS384`.
- **No JWS stand-in in the test kit.** `SwiftSigningTestKit` has no `JWSSigner` or `JWSVerifier`
  double; a consumer's tests use the real ones, which need `SwiftSigningCrypto`.
- **Vectors.** The 25 NIST ML-DSA-87 key-generation vectors and a subset of the Wycheproof
  ML-DSA-87 and ML-DSA-65 verify vectors run through the seam on every test run that has ML-DSA;
  the complete Wycheproof files run when the tests are told where the swift-crypto checkout is
  (see below). The same Wycheproof cases, and signatures made with the OpenSSL command line
  without a context string, run through `StandardFormatMLDSAVerifier`. ES384 has RFC 6979 appendix A.2.6
  (the P-384 key, and the deterministic signatures of SHA-384 over "sample" and "test") and a 37-case subset
  of Wycheproof's 270-case `ecdsa_secp384r1_sha384_p1363_test.json` (complete when the tests are pointed at the
  checkout). They pin that the RFC private scalar gives the RFC public key and the derived key ID, that the
  RFC `(r, s)` as 96 bytes R then S verifies and any one-bit change refuses it, and that the 96-byte parse and
  the primitive refuse a wrong length, a zero and an out-of-range `r` or `s`. They do not compare signature
  bytes (the signer is randomized), and they are checked at the key, not through `KeyRingVerifier`: the seam
  signs a context-framed message, which an RFC pair is not. ES384 through the verifier is checked against
  signatures made by OpenSSL and by round trips. The JOSE mapping is checked against
  tokens made by OpenSSL, the ES256 example of RFC 7515 and the ML-DSA examples of RFC 9964.
- **Platforms.** All 218 tests of 1.1.0 pass on macOS 27 (arm64), on Linux x86_64 (also with the complete
  NIST and Wycheproof files, the ECDSA P-384 file included, and a value signed on Linux is a committed
  fixture that macOS verifies), and on the iOS and visionOS 27.3 simulators. Nothing has been run on iOS or
  visionOS before 26, or on Linux arm64.
- **Documentation.** There are guides to key and algorithm rotation (`SigningAndRotationGuide`), to
  writing a conforming `Signer` or `Verifier` (`SigningConformanceGuide`), both in the `SwiftSigningCrypto`
  catalogue, and one on the backport.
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

The complete ECDSA file is in the sibling `Tests/Test Vectors` directory of the same checkout; the tests find it
from the same variable.

After cloning, run `./scripts/bootstrap.sh` once to enable the commit hooks.

## Design

See `SwiftSigning-project/plans/proposals/SwiftSigning.md` (a companion repository; the path is
given so that the document can be named, whether or not you can open it).

## License

MIT — see [LICENSE](LICENSE).
