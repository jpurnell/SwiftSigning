# ``SwiftSigning``

The signing seam: the algorithm, the key and the format version are data, so changing any of them is a change in one place.

## Overview

This module is the vocabulary. It depends on Foundation only, so a package that merely names an
algorithm, or carries a signed value on the wire or in a database row, does not link a
cryptography library. It contains no cryptography: the implementations are in
`SwiftSigningCrypto`.

What the seam fixes by construction:

- A ``SignedValue`` always carries a format version, an algorithm and a key ID.
- Verification is against a ``KeyRing``, which holds any number of public keys by ``KeyID``.
  Two live keys is the normal case.
- Verification takes a ``VerificationPolicy``. The value's own algorithm field selects a key;
  it never widens what is accepted. An interim algorithm cannot be allowed without a removal date.
- A ``SigningContext`` is mandatory, so a signature made for one purpose does not verify for another.
- The time is a parameter. Nothing here reads a clock.

### Stability

From 1.0.0 the Swift API of this module is fixed for 1.x, and an encoded ``SignedValue`` is format version 1,
pinned byte for byte by golden tests. ``SignatureAlgorithm`` and ``SigningError`` may gain cases in a minor
release: write `@unknown default`. The README has the full statement.

See `SwiftSigning-project/plans/proposals/SwiftSigning.md` for the design this implements.

## Topics

### Algorithms and keys

- ``SignatureAlgorithm``
- ``KeyID``
- ``PublicKeyRecord``
- ``KeyRing``

### Signed values

- ``SigningContext``
- ``SignedValue``

### Signing and verifying

- ``Signer``
- ``Verifier``
- ``VerificationPolicy``
- ``SigningError``
