# SwiftSigning

One small package to sign and verify through, so that the algorithm, the key and the format
version are data, and changing any of them is a change in one place.

**Status: unreleased, in development.** No version is tagged and the API may change.
No license has been chosen yet; until one is added, no rights are granted.

**Platforms:** macOS 14, iOS 17, visionOS 1, and Linux.

## What is here

| Target | Contents | Depends on |
|---|---|---|
| `SwiftSigning` | The vocabulary and the seam: `KeyID`, `SignatureAlgorithm`, `SigningContext`, `SignedValue` and its encoding, `PublicKeyRecord`, `KeyRing`, `VerificationPolicy`, `Signer`, `Verifier`, `SigningError`. No cryptography. | Foundation only |

## Building and testing

```bash
swift build
swift test
```

After cloning, run `./scripts/bootstrap.sh` once to enable the commit hooks.

## Design

See `SwiftSigning-project/plans/proposals/SwiftSigning.md` (a companion repository; the path is
given so that the document can be named, whether or not you can open it).
