# Signing, and rotating keys and algorithms

How a signer and its verifiers change a key, and later an algorithm, without a moment at which a
good signature is refused.

## Overview

A `KeyRingVerifier` is built from a `KeyRing`, not from a key, and every signed value names the
key that made it. So a key is never replaced; a second key is added beside it, and the first is
removed when nothing it signed still needs to verify. Two live keys is the normal case.

Rotation is a sequence, and the order is the whole point:

1. **Add** the new key's public record to every verifier's ring, beside the old one.
2. **Wait** until every verifier has it.
3. **Switch** the signer to the new key.
4. **Wait** for the longest-lived signature the old key made to stop mattering.
5. **Remove** the old record.

Switching the signer before step 2 is finished produces values that some verifier refuses with
`SigningError/unknownKey(_:)`. Removing the record before step 4 refuses values that are still
good. Nothing in the package enforces the waiting: it is a property of the system around it.

### Sign with the new key while the old one still verifies

```swift
import Foundation
import SwiftSigning
import SwiftSigningCrypto

let context = try SigningContext("signed-rules.v1")
let message = Data("rule set 41".utf8)
let today = Date(timeIntervalSince1970: 1_812_412_800)       // 2027-06-08

// Today: one key.
let old = try ECDSAP384Signer.generate()
let before = try old.sign(message, context: context)

// Step 1: a ring that holds both keys, handed to every verifier.
let new = try ECDSAP384Signer.generate()
let both = try KeyRing([old.publicKey]).adding(new.publicKey)
let verifier = try KeyRingVerifier(keyRing: both)
let policy = VerificationPolicy.postQuantum(acceptingES384Through: today)

// Step 3: the signer switches. Values made by either key verify.
let after = try new.sign(message, context: context)
try verifier.verify(before, of: message, context: context, policy: policy, now: today)
try verifier.verify(after, of: message, context: context, policy: policy, now: today)

// Step 5: the old key is retired. Its values no longer verify, and the error names why.
let retired = try KeyRingVerifier(keyRing: both.removing(old.keyID))
do {
    try retired.verify(before, of: message, context: context, policy: policy, now: today)
} catch SigningError.unknownKey {
    print("refused: the key is not in the ring")
}
```

`KeyRing/adding(_:)` and `KeyRing/removing(_:)` return a new ring and change nothing in place,
so a verifier that is already running keeps the ring it was built with until it is replaced.
Adding a key that is already in the ring throws `SigningError/duplicateKey(_:)`; removing one that
is not changes nothing.

A key ID is derived from the public key (the algorithm and the whole SHA-384 digest of its encoded
form), so two parties that hold the same public key agree on its ID without exchanging one, and an
ID cannot be reassigned to a different key.

### Changing the algorithm

Replacing ES384 with ML-DSA-87 is the same sequence with a second thing to wait for: the policy.
A `VerificationPolicy` says which algorithms are accepted, and an interim one cannot be accepted
without a removal date.

```swift
import Foundation
import SwiftSigning

let lastES384Day = Date(timeIntervalSince1970: 1_812_412_800)   // 2027-06-08

// While both are signed and verified: ML-DSA-87 always, ES384 through a named day.
let migrating = VerificationPolicy.postQuantum(acceptingES384Through: lastES384Day)

// After that day, with no change to the keys: ES384 is refused with `interimAlgorithmExpired`.
// Once nothing signed with ES384 needs to verify, this is the end state.
let finished = VerificationPolicy.postQuantumOnly

print(migrating.allowed.count, finished.allowed.count)         // 2 1
```

The removal date belongs to the caller, because only the caller knows how long its signatures live.
The package sets none and never reads a clock: the time is the `now` parameter. A value's own
algorithm field selects a key but never widens the policy, so a value that claims ES384 after the
last day is refused even though its key is still in the ring.

What to do on a platform that has no ML-DSA is not a fallback. ``MLDSA87Signer`` and verification
of ML-DSA values throw `SigningError.algorithmUnavailableOnThisPlatform`; nothing is signed with
ES384 in its place. See <doc:BackportedMLDSA> for the operating systems that need a trait.

### Where private keys live

``MLDSA87Signer`` and ``ECDSAP384Signer`` hold a key in memory. Storing a private key is the
caller's decision, and `SwiftSigningFileKeys` offers one answer: one owner-only file per key, named by
its key ID, so that two live keys are two files and retiring one is deleting one. ES256 has no
stored form here: its counterparty issues the key.

### Compact JWS

The same sequence applies to a ``JWSVerifier``, which is also built from a ring. A token's `kid` is the
derived key ID unless a counterparty dictates one, and the policy decides the algorithm. Verification
also requires the caller to say which `typ` it expects (``JWSTypeRequirement``), since a JWS has no
context label to tell one kind of token from another.
