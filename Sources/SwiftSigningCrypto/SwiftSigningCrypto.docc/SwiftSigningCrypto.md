# ``SwiftSigningCrypto``

The implementations behind the signing seam: ML-DSA-87 and ES384 signers, a verifier for a key ring, and key ID derivation.

## Overview

This is the only module of the package that imports a cryptography library (swift-crypto), and
it contains no cryptography of its own. It turns the vocabulary of `SwiftSigning` into
signatures and checks.

| Algorithm | Sign | Verify | How the context is bound |
|---|---|---|---|
| ML-DSA-87 | ``MLDSA87Signer`` | ``KeyRingVerifier`` | The label is the FIPS 204 context string |
| ML-DSA-65 | no | ``KeyRingVerifier`` | The label is the FIPS 204 context string |
| ES384 | ``ECDSAP384Signer`` | ``KeyRingVerifier`` | ``ES384Framing``: one length byte, the label, the message |
| PS384 | no | no | Named only; verification throws `algorithmNotImplemented` |

### Platforms

ML-DSA comes from swift-crypto: CryptoKit on Apple operating systems from version 26, and
swift-crypto's own implementation on Linux (by design: the package has not been built or tested
on Linux). On an Apple operating system before 26, signing and
verifying with ML-DSA throw `SigningError.algorithmUnavailableOnThisPlatform`, unless the package
is built with the `BackportedMLDSA` trait against a swift-crypto that has `_MLDSA87`; see
<doc:BackportedMLDSA>. Nothing falls back to ES384 in either case; a caller that wants ES384 has
to ask for it and has to give it a removal date in the policy.

Only this module imports `CryptoExtras`, and only one file of it names the backported types.

### Key encodings

A key ID is the SHA-384 digest of the encoded public key, so the encoding is fixed: the FIPS 204
encoding for ML-DSA, and X9.63 uncompressed (`0x04`, X, Y) for P-384. Private keys are kept as
the 32-byte seed (ML-DSA) and the 48-byte raw scalar (P-384).

See `SwiftSigning-project/plans/proposals/SwiftSigning.md` for the design this implements.

## Topics

### Platforms

- <doc:BackportedMLDSA>

### Signing

- ``MLDSA87Signer``
- ``ECDSAP384Signer``

### Verifying

- ``KeyRingVerifier``

### Context framing

- ``ES384Framing``
