# Changelog

All notable changes to this project are documented here.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project
adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [1.1.0] - 2026-12-12

Documentation and tests. No public API change: `swift package diagnose-api-breaking-changes 1.0.0` is clean.

### Added
- `SigningConformanceGuide`, a DocC article on writing a conforming `Signer` or `Verifier` (for a key in a
  Keychain or an HSM, or a verifier with another policy): what a signer must put in a value, how each algorithm
  binds the context (ES384 `len(label) || label || message`, ML-DSA the FIPS 204 context string), the order a verifier
  checks in (`KeyRing.selectKey(for:policy:now:)`, then the signature), that the value's algorithm selects a key and never
  widens the policy, the errors, no clock, no fallback, `Sendable`, and how to test a conformer so that the test can
  fail. Two conformers in it are run by the documentation build.
- The RFC 6979 appendix A.2.6 (NIST P-384) vectors: the private scalar gives the RFC public key and the derived
  key ID, and the RFC `(r, s)` as 96 bytes R then S verifies for SHA-384 of "sample" and "test", and any one-bit
  change in r, s or the message, or swapping r and s, refuses it. Constants were extracted from the RFC text and checked
  with the OpenSSL command line.
- A 37-case subset of Wycheproof's `ecdsa_secp384r1_sha384_p1363_test.json` (270 cases), bundled, with the complete
  file run when `SWIFTSIGNING_VECTOR_DIRECTORY` is set; it pins the 96-byte parse and the primitive against a wrong
  length, zero and out-of-range `r` and `s`.
- Eight tests (218 in all).

### Changed
- `KeyRingVerifier`'s 96-byte signature reader is `internal`, not `private`, so the tests can run the vectors through
  the rule the verifier applies. No public declaration changed.

### What the vectors do not prove
- Signature bytes are not compared: the signer is randomized. And an RFC `(message, signature)` pair cannot go through
  `KeyRingVerifier`, which verifies a context-framed message, so those vectors are checked at the key with the same
  parse and primitive. ES384 through the verifier is still checked by OpenSSL-made signatures and round trips.

## [1.0.0] - 2026-12-11

The API is fixed. There is no source change from 0.4.0, which is the last release that breaks source in the
verification path. What 1.0.0 adds is the promise: see Stability in the README for exactly what is fixed for
1.x, which is the wire formats, what this package writes for JOSE and COSE, the Swift API of the four products,
the `BackportedMLDSA` trait name, that a verifier does not get looser, and that `maximumTokenLength` is a floor.

### Added
- Stability, rewritten for 1.x, including the statement that ES384 and ES256 are interim: no end date here, a
  maintainer review on 2027-06-08, neither removed within 1.x.
- The ES384 entry in `cryptography-inventory.json`, beside ES256 and the thumbprint.
- Tested: Linux x86_64, and the iOS and visionOS 27.3 simulators; see 0.4.0.

### Not in 1.0.0
- A guide to conforming to `Signer` and `Verifier`, and the RFC 6979 / NIST P-384 vectors. Both are additive.

## [0.4.0] - 2026-12-11

JWS verification now requires the caller to state the `typ` it expects. A JWS has no context
label, and the signature covers `typ`, so it is the only thing that tells a DPoP proof from a
request object; a verifier that returned a payload without checking it handed back a payload whose
purpose was not established (RFC 8725, section 3.11). The `SignedValue` wire format is still format
version 1, and nothing this package writes changes.

### Added
- `JWSType`: a media type, compared as RFC 7515 section 4.1.9 says (`application/` is implied,
  case does not matter; parameters and names outside RFC 6838 section 4.2 never match).
- `JWSTypeRequirement`: what a verifier accepts. `.exactly(_:)` (also a string literal),
  `.untyped` for a format with no `typ`, and `init(_:orUntyped:)` for a migration.
- `SigningError.unexpectedType`: the signature verified and the type is not the expected one.
  It is judged after the signature, so it always means a trusted key made the token for another
  purpose, and it carries no text from the token.

### Tested
- First build and test run on Linux (x86_64, Swift 6.4.3): clean build, all 210 tests pass, including the
  complete NIST and Wycheproof files. ML-DSA runs natively there. A value signed on Linux is committed as
  `interop_native_linux_x86_64.json`, and macOS verifies it, as Linux verifies the two made on macOS.

- iOS and visionOS: all 210 tests pass on the iOS 27.3 and the visionOS 27.3 simulators (arm64), and the
  package builds for an iOS device.
- `SigningAndRotationGuide`: a DocC article on adding a key beside another, switching the signer, retiring
  the old key, and moving from ES384 to ML-DSA-87 through the policy. Its code is compiled and run by the
  quality gate.

### Changed (source-breaking)
- `JWSVerifier.verify(_:policy:now:)` is now `verify(_:expectedType:policy:now:)`, and
  `verifyWithEmbeddedKey(_:policy:now:)` is now `verifyWithEmbeddedKey(_:expectedType:policy:now:)`.
  The old signatures are removed, not deprecated. Pass `expectedType: "<typ>"` for a token that has
  one and `.untyped` for one that has none. There is no spelling of "any type".
- `SigningError` gains a case, so an exhaustive `switch` needs one more arm.
- `VerifiedJWS.type` is the header value as written, already checked.
- The documentation examples use 2027-06-08 (1_812_412_800) as the last ES384 day instead of
  2027-01-01, so that they do not start throwing `interimAlgorithmExpired` when copied.

## [0.3.0] - 2026-12-08

Adds the mapping to JOSE: compact JWS signing and verification. The wire format of a
`SignedValue` is still format version 1, and a value signed with 0.1.0 or 0.2.0 verifies. The
Swift API changes in one source-breaking way: `SignatureAlgorithm` and `SigningError` gain cases,
so an exhaustive `switch` over either needs them.

### Added
- **Compact JWS (RFC 7515), in `SwiftSigningCrypto`.** `JWSSigner` signs a payload as
  `header.payload.signature`, and `ECDSAP384Signer` (`ES384`) and `MLDSA87Signer` (`ML-DSA-87`)
  conform. What is signed is `ASCII(BASE64URL(header) || '.' || BASE64URL(payload))`, as the
  standard says: the seam's context framing is not applied, and a caller cannot supply a context
  string, an algorithm or a header. An ES384 signature is 96 bytes, R then S (RFC 7518, section
  3.4), never DER. An ML-DSA signature is the FIPS 204 encoding under the empty context string
  (RFC 9964, which registers `ML-DSA-87` and `ML-DSA-65` as JOSE algorithms and `AKP` as a JWK
  key type).
- `JWSKeyIdentification`: the header's `kid` is the signer's derived `KeyID` by default; it can be
  a value a counterparty dictates; or the header can carry the public key as `jwk` and no `kid`,
  which is what a DPoP proof (RFC 9449) does.
- `JWSVerifier`: built from a `KeyRing`, so two live keys is the normal case. It accepts only the
  algorithms the caller's `VerificationPolicy` allows, on the date given; refuses `none`, the MAC
  algorithms and every `alg` it cannot name; refuses any `crit`; refuses a header that is not one
  JSON object or that repeats a member name; refuses base64url that is not canonical (padding,
  `+` or `/`, whitespace, loose bits); refuses anything but three segments and anything over
  32,768 bytes; uses a key only with its own algorithm; and never uses a key from the header.
  Each refusal has its own `SigningError`. A token with no `kid` is refused unless the verifier
  was built with `acceptingTokensWithoutKeyIdentifier`, in which case it is tried against every
  ring key of its algorithm. `verifyWithEmbeddedKey` verifies a proof of possession against the
  `jwk` in its own header, under the same policy.
- `VerifiedJWS`: the payload, the algorithm, the `typ`, the `kid` and the key. A payload is
  returned only from a token that verified.
- `JSONWebKey`: a public key as a JWK (EC for P-384 and P-256, AKP for ML-DSA), its canonical
  form, and its RFC 7638 thumbprint with SHA-256 or SHA-384. A JWK with a private member is
  refused.
- `Base64URL`: the one encoder and strict decoder, so that a consumer does not write another.
- `StandardFormatMLDSAVerifier.Format.jose`: the raw ML-DSA check for JOSE, beside `.cose`.
- **`SignatureAlgorithm.ecdsaP256SHA256` (`ES256`) and `DictatedES256Signer`: a 256-bit curve,
  added deliberately, as a fenced exception.** This package treats 256-bit curves as at risk and
  offers none for anything its users control. One situation is outside their control: a
  counterparty that fixes the format, accepts only ES256 and issues the key, as a push provider
  does for its provider tokens. Without this, such a consumer keeps its own JWS code, which is the
  duplication this release exists to remove. The fence:
  - ES256 exists only as a compact JWS. `DictatedES256Signer` is not a `Signer`; `KeyRingVerifier`
    throws `algorithmNotImplemented` for a `SignedValue` that names ES256; `FileKeyStore` has no
    stored form for it; there is no `generate()`.
  - No preset `VerificationPolicy` contains it. It is interim, so a policy that allows it must
    give it a date or does not construct, and it is refused the day after that date.
  - It is expected to be removed when the counterparty accepts something stronger. The exception
    is next reviewed on **2027-06-08**, and `cryptography-inventory.json` in this repository
    records it with that date.
  - A consumer that uses it is using a forbidden algorithm under the same rule, and a
    cryptography checker that reads its source will say so until the consumer's own key inventory
    has an entry for the key, with an owner and a review date. That friction is intended.
- `SigningError.malformedJWS`, `.unrecognizedAlgorithm`, `.unsupportedCriticalHeader` and
  `.unknownKeyIdentifier`.
- Tests, with known answers from outside the package: tokens signed with the OpenSSL 4.1.0
  command line (ES384 with a derived `kid` and with an embedded key, ES256 under a dictated `kid`,
  ML-DSA-87 with no context string, and the DER-encoded ECDSA variants, which must be refused);
  the ES256 example of RFC 7515, Appendix A.3, verified with its published key; the ML-DSA-65 and
  ML-DSA-87 examples of RFC 9964, Appendix A.1, whose `kid` values are also the AKP thumbprint
  vectors; and the tokens and the thumbprint in swift-oauth's ES384 known-answer tests, which
  verify unchanged. The commands are in `Tests/SwiftSigningCryptoTests/ReferenceVectors/README-jose.md`.

### Changed
- An encoded `SignedValue` whose `algorithm` is `"ES256"` now parses, because the name is known;
  it was `malformedEnvelope`. It still never verifies: a preset policy refuses it as
  `algorithmNotAllowed`, and under a policy that allows ES256 `KeyRingVerifier` throws
  `algorithmNotImplemented`.
- `PublicKeyRecord(algorithm:encodedPublicKey:)` and `KeyID.derived` accept a P-256 key (X9.63
  uncompressed, 65 bytes; prefix `es256:`), so that a `KeyRing` can hold one for `JWSVerifier`.

### Not in this release
- A `JWSSigner` or `JWSVerifier` stand-in in `SwiftSigningTestKit`.
- The JWS JSON serialization, unprotected headers, detached payloads, `PS384`, `ML-DSA-44`, and
  an ML-DSA-65 signer.
- X.509 and SSH.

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

[Unreleased]: https://github.com/jpurnell/SwiftSigning/compare/1.1.0...HEAD
[1.1.0]: https://github.com/jpurnell/SwiftSigning/compare/1.0.0...1.1.0
[1.0.0]: https://github.com/jpurnell/SwiftSigning/compare/0.4.0...1.0.0
[0.4.0]: https://github.com/jpurnell/SwiftSigning/compare/0.3.0...0.4.0
[0.3.0]: https://github.com/jpurnell/SwiftSigning/compare/0.2.0...0.3.0
[0.2.0]: https://github.com/jpurnell/SwiftSigning/compare/0.1.0...0.2.0
[0.1.0]: https://github.com/jpurnell/SwiftSigning/releases/tag/0.1.0
