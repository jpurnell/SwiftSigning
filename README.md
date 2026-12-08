# SwiftSigning

One small package to sign and verify through, so that the algorithm, the key and the format
version are data, and changing any of them is a change in one place.

**Status: unreleased, in development.** No version is tagged and the API may change.
No license has been chosen yet; until one is added, no rights are granted.

**Platforms:** macOS 14, iOS 17 and visionOS 1 are declared. The sources are written for Linux as well, but have not been built there yet.

## What is here

| Target | Contents | Depends on |
|---|---|---|
| `SwiftSigning` | The vocabulary and the seam: `KeyID`, `SignatureAlgorithm`, `SigningContext`, `SignedValue` and its encoding, `PublicKeyRecord`, `KeyRing`, `VerificationPolicy`, `Signer`, `Verifier`, `SigningError`. No cryptography. | Foundation only |
| `SwiftSigningCrypto` | The implementations: `MLDSA87Signer`, `ECDSAP384Signer`, `KeyRingVerifier` (ML-DSA-87, ML-DSA-65, ES384), key ID derivation, `ES384Framing` | `SwiftSigning`, swift-crypto 5.2.0 or later |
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
- **RSA-PSS is named and fenced.** It has no signer and, so far, no verifier; no preset policy
  contains it.
- **The context is mandatory.** ML-DSA takes the label as its FIPS 204 context string. ES384
  signs `length || label || message`, where `length` is one byte holding the label's length in
  bytes (1 to 255). For the label `a` and the message `b` that is `01 61 62`.

## Platforms and ML-DSA

ML-DSA comes from swift-crypto: CryptoKit on Apple operating systems from version 26, and
swift-crypto's own implementation on Linux. On an Apple operating system before 26,
`MLDSA87Signer` and ML-DSA verification throw `SigningError.algorithmUnavailableOnThisPlatform`.
Nothing falls back to ES384 silently.

## Known gaps

- The tests check ML-DSA and ES384 against signatures made by another implementation (OpenSSL),
  and against sign-then-verify round trips. The NIST and Wycheproof vector files have not yet
  been run through the seam.
- The tests have run on macOS only. Linux, and Apple operating systems before 26, are not yet
  exercised.

## Building and testing

```bash
swift build
swift test
```

After cloning, run `./scripts/bootstrap.sh` once to enable the commit hooks.

## Design

See `SwiftSigning-project/plans/proposals/SwiftSigning.md` (a companion repository; the path is
given so that the document can be named, whether or not you can open it).
