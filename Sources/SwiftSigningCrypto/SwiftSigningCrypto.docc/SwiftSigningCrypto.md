# ``SwiftSigningCrypto``

The implementations behind the signing seam: ML-DSA-87 and ES384 signers, a verifier for a key ring, key ID derivation, and the mappings to COSE and JOSE.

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
| ES256 | no | no | Not a seam algorithm; a `SignedValue` that names it throws `algorithmNotImplemented` |

### Formats a standard fixes

Everything in the table verifies a `SignedValue`, which is this package's own format. Where a
published standard fixes the bytes instead, there is no `SignedValue` to verify:
``StandardFormatMLDSAVerifier`` takes a raw FIPS 204 public key and a raw signature and uses the
context string the standard dictates. The standards it knows are COSE and JOSE (RFC 9964), where that
string is empty; a Web Authentication credential that names ML-DSA is such a key. It verifies
ML-DSA-87 and ML-DSA-65, and not ML-DSA-44. It is not a way round the context label for a format
of our own: the caller names a standard and cannot supply a context string.

``StandardFormatMLDSAVerifier/verifiableAlgorithms`` says which parameter sets this process can
verify, so that a caller offers another party only those.

### Compact JWS (JOSE)

JOSE is the other standard this module maps to, and it fixes more than a context string: the
header, the serialization and, for ECDSA, the signature encoding. ``JWSSigner`` and
``JWSVerifier`` are that mapping.

| `alg` | Sign | Verify | What is signed, and how |
|---|---|---|---|
| `ML-DSA-87` | ``MLDSA87Signer`` | ``JWSVerifier`` | The signing input, FIPS 204, empty context string (RFC 9964) |
| `ML-DSA-65` | no | ``JWSVerifier`` | The same |
| `ES384` | ``ECDSAP384Signer`` | ``JWSVerifier`` | The signing input; 96 bytes, R then S (RFC 7518, section 3.4) |
| `ES256` | ``DictatedES256Signer`` | ``JWSVerifier`` | The signing input; 64 bytes, R then S. An exception: see below |
| `PS384` | no | no | Named only |

The signing input is `ASCII(BASE64URL(header) || '.' || BASE64URL(payload))`. The seam's own
context framing is not applied and a caller cannot supply a context string, an algorithm or a
header: it gives a payload, an optional `typ`, and how the key is named
(``JWSKeyIdentification``). The verifier accepts only the algorithms its `VerificationPolicy`
allows, refuses `none` and every name it does not know, refuses any `crit`, uses a key only with
its own algorithm, and takes keys from a `KeyRing`, so two live keys is the normal case.
``Base64URL``, the header's bytes and ``JSONWebKey`` (with RFC 7638 thumbprints) live here so
that a consumer does not write them again.

**ES256 is a fenced exception.** A 256-bit curve is in this package deliberately, for a
counterparty that accepts nothing else and issues the key, such as a push provider's provider
tokens. It exists only as a compact JWS: ``DictatedES256Signer`` is not a `Signer`, and
``KeyRingVerifier`` refuses a `SignedValue` that names ES256. No preset policy contains it, and a
policy that allows it must give it a date. It is expected to be removed; the exception is next
reviewed on 2027-06-08.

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

- <doc:SigningAndRotationGuide>
- <doc:SigningConformanceGuide>
- <doc:BackportedMLDSA>

### Signing

- ``MLDSA87Signer``
- ``ECDSAP384Signer``

### Verifying

- ``KeyRingVerifier``

### Verifying a format a standard fixes

- ``StandardFormatMLDSAVerifier``

### Compact JWS

- ``JWSSigner``
- ``JWSKeyIdentification``
- ``JWSVerifier``
- ``VerifiedJWS``
- ``JWSType``
- ``JWSTypeRequirement``
- ``JSONWebKey``
- ``Base64URL``
- ``DictatedES256Signer``

### Context framing

- ``ES384Framing``
