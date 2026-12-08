# Changelog

All notable changes to this project are documented here.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project
adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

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
