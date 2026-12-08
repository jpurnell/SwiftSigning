# Changelog

All notable changes to this project are documented here.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project
adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.2.0] - 2026-12-08

Additive: no declaration of 0.1.0 is removed or changed, and the wire format is still format
version 1. A value signed with 0.1.0 verifies with 0.2.0.

### Added
- `StandardFormatMLDSAVerifier`, in `SwiftSigningCrypto`: verifies an ML-DSA-87 or ML-DSA-65
  signature in a format that a published standard fixes. It takes the raw FIPS 204 public key, the
  raw signature and the message, and uses the context string the named standard dictates. The one
  format is `.cose` (RFC 9964, where the context string is empty), which is what a Web
  Authentication credential that names ML-DSA uses. The context string is not a parameter, so this
  is not a way to verify a format of our own without a context label; `KeyRingVerifier` and
  `SignedValue` are unchanged, and a signature made through the seam does not verify here.
- `StandardFormatMLDSAVerifier.verifiableAlgorithms`: the ML-DSA parameter sets this process can
  verify, strongest first. `[.mldsa87, .mldsa65]` on an Apple operating system from 26, and on an
  older one in a build that carries the backport; empty otherwise, where the initializer throws
  `algorithmUnavailableOnThisPlatform` before it looks at the key. A caller that offers algorithms
  to another party, such as a relying party, offers only these.
- Tests: the bundled Wycheproof ML-DSA-87 and ML-DSA-65 verify cases as COSE signatures (cases
  with no context keep their verdict; the valid cases signed under a context are refused), the
  complete files when `SWIFTSIGNING_VECTOR_DIRECTORY` is set, and new fixtures made with the
  OpenSSL 4.1.0 command line: a deterministic and a hedged signature with no context string for
  each parameter set, and one under a context that must be refused. Each runs for every ML-DSA
  implementation the process has.

### Not in this release
- ML-DSA-44 (COSE algorithm -48): neither CryptoKit nor swift-crypto has it.
- Any standard format other than COSE.

## [0.1.0] - 2026-12-08

The first release. The encoded `SignedValue` (format version 1), key ID derivation, the ES384
framing and the stored key forms are fixed from here: a change to any of them would be a new format
version. The Swift API is not: it may change before 1.0, in a 0.x minor version.

### Added
- `LICENSE`: the MIT licence.
- The package scaffold: manifest (tools version 6.2; macOS 14, iOS 17, visionOS 1), commit hooks,
  quality-gate configuration and the DocC catalogue.
- `SignatureAlgorithm`: `ML-DSA-87`, `ML-DSA-65`, `ES384` and `PS384`, with `isInterim` and the
  key ID prefix of each.
- `KeyID`: an algorithm prefix and the whole SHA-384 digest of the encoded public key (96 lowercase
  hex digits), validated on construction and on decoding. Built from a digest here; hashing the
  key is not done in this target.
- `SigningContext`: a mandatory label of 1 to 255 bytes of UTF-8, compared by its bytes.
- `SignedValue`: format version, algorithm, key ID and signature, with a canonical JSON encoding
  pinned by golden tests and a 16,384-byte limit on what is parsed.
- `PublicKeyRecord` and `KeyRing`: public keys by key ID; duplicate IDs are refused; `adding` and
  `removing` return new rings.
- `VerificationPolicy`: the allowed algorithms and the last UTC day of each interim one. Allowing
  `ES384` or `PS384` without a removal date fails to construct. Presets: `postQuantumOnly`
  (`ML-DSA-87` only) and `postQuantum(acceptingES384Through:)`; neither contains `PS384`.
- `KeyRing.selectKey(for:policy:now:)`: the part of verification that needs no cryptography
  (version, policy, key lookup, algorithm matches key), each refusal with its own error.
- `Signer` and `Verifier` protocols, and `SigningError`.
- Target `SwiftSigningCrypto`, on swift-crypto 5.2.0 or later (`Crypto` product only):
  - `MLDSA87Signer`: from a 32-byte seed or newly generated. The context label is the FIPS 204
    context string. Where ML-DSA-87 is not available (Apple operating systems before 26) it throws
    `algorithmUnavailableOnThisPlatform(.mldsa87)`; nothing falls back to another algorithm.
  - `ECDSAP384Signer`: from a 48-byte raw scalar or newly generated; 96-byte `r || s` signatures.
  - `ES384Framing`: the context binding for ES384, `length || label || message` with a one-byte
    length, with known-answer tests.
  - `KeyRingVerifier`: verifies ML-DSA-87, ML-DSA-65 and ES384, and refuses a record whose key ID
    is not the digest of its key. `PS384` has no verifier and throws `algorithmNotImplemented`.
  - `KeyID.derived(algorithm:encodedPublicKey:)` and
    `PublicKeyRecord(algorithm:encodedPublicKey:)`: SHA-384 over the FIPS 204 encoding (ML-DSA) or
    the X9.63 uncompressed point (P-384).
- Target `SwiftSigningTestKit`, on `SwiftSigning` only: `FixedClock`, and `InsecureTestSigner` with
  `InsecureTestVerifier`, a deterministic stand-in pair (fixed key IDs, a checksum in place of a
  signature) that refuses what a real verifier refuses, with the same errors. Not a signature
  scheme; for tests only.
- Target `SwiftSigningFileKeys`, on SwiftSecureFileStore 1.0.0 or later: `FileKeyStore` keeps one
  owner-only file per private key, named after its key ID. An ML-DSA key is stored as its 32-byte
  seed and a P-384 key as its 48-byte raw scalar. Different material under an ID that is already
  stored is refused. The files are not encrypted.
- Package trait `BackportedMLDSA`, off by default. With it, and with a root package that resolves
  swift-crypto through a mirror to a build that has `_MLDSA87` and `_MLDSA65` in `CryptoExtras`
  (version 5.2.100 or later of the maintained fork), ML-DSA-87 signing and ML-DSA-87 and ML-DSA-65
  verification work on Apple operating systems before 26. On version 26 and later, and on Linux,
  the platform's own ML-DSA is still used. Seeds, public keys, key IDs and signatures are the same
  bytes on both, and a value signed by one verifies under the other. Without the trait nothing
  changes: the package resolves against released swift-crypto, links `Crypto` only, and reports
  ML-DSA as unavailable on those systems. With the trait against released swift-crypto the
  package still builds, documentation included, and still reports ML-DSA as unavailable there:
  the backport is compiled in only when the resolved swift-crypto is 5.2.100 or later. There is no fallback to ES384 in either case. The README
  and the `BackportedMLDSA` article say what a root package does to turn it on and off.
- `scripts/test-backported-mldsa.sh`: runs the tests with the trait behind a mirror that exists
  only for the run. The repository commits no mirror.
- Tests: the 25 NIST ML-DSA-87 key-generation vectors (by public key digest) and a subset of the
  Wycheproof ML-DSA-87 and ML-DSA-65 verify vectors, bundled with their source named, run through
  the seam for every ML-DSA implementation the process has; the complete files run from the
  swift-crypto checkout when `SWIFTSIGNING_VECTOR_DIRECTORY` names it. The two implementations
  are checked against each other where both exist, and against values signed on other operating
  systems.
- `.gitignore` ignores `.swiftpm/configuration/mirrors.json`, so a local mirror is not committed
  by accident.

### Not in this release
- A verifier for `PS384` (it is named only), a signer for ML-DSA-65, the RFC 6979 / NIST P-384
  vectors, and guides to rotation and to conforming to `Signer` and `Verifier`.
- Any test run on Linux, iOS or visionOS: the tests have run on macOS 27 (arm64) and macOS 15 (x86_64).

[Unreleased]: https://github.com/jpurnell/SwiftSigning/compare/0.2.0...HEAD
[0.2.0]: https://github.com/jpurnell/SwiftSigning/compare/0.1.0...0.2.0
[0.1.0]: https://github.com/jpurnell/SwiftSigning/releases/tag/0.1.0
