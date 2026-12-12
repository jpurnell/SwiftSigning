# Writing your own Signer or Verifier

What a conforming `Signer` or `Verifier` must do, in the order it must do it, for a key that lives in
a Keychain or an HSM, or a verifier with a stricter policy.

## Overview

`Signer` and `Verifier` are two small protocols, and almost everything that matters about them is
a rule that the compiler cannot check. This guide states those rules, shows a conformer of each kind
that is run by the documentation build, and says how to test one so that the test can fail.

A conformer is usually a wrapper. The cryptography is somebody else's (a secure enclave, a
hardware module, a remote service, swift-crypto), and the conformer's job is to make that look like
the seam: the same values, the same order of checks, the same errors. A consumer that holds an
`any Signer` or an `any Verifier` must not be able to tell which one it has, except by the key.

### What a Signer produces

`Signer/sign(_:context:)` returns a `SignedValue`, and every field of it is a promise.

| Field | Rule |
|---|---|
| `version` | `SignedValue.currentVersion`. Use the initializer that does not take a version. |
| `algorithm` | The algorithm the key really is, and the same as the signer's `algorithm` property. |
| `keyID` | Derived from the public key, never assigned, and the same as the signer's `keyID` property. |
| `signature` | The algorithm's own encoding of a signature over the bytes the context binds, below. |

The key ID is the algorithm's prefix and the whole SHA-384 digest of the encoded public key. Do not
compute it by hand: `PublicKeyRecord.init(algorithm:encodedPublicKey:)` checks the key and derives the
ID together, and a verifier built on `KeyRingVerifier` refuses a record whose ID is not the digest of its
key. A signer that invents an ID produces values that no ring can use.

How the context is bound depends on the algorithm, and a conformer that gets it wrong produces
signatures that verify nowhere:

- **ES384.** The key signs the bytes `len(label) || label || message`: one byte holding the label's
  length, the label's UTF-8 bytes, then the message unchanged. ``ES384Framing/framedMessage(_:context:)``
  builds them. The signature is 96 bytes, R then S, each 48 bytes big-endian (not DER). A device that
  returns DER has to be converted, and the conversion belongs in the conformer.
- **ML-DSA-87.** The label is passed to the algorithm as the FIPS 204 context string. Nothing is
  prepended to the message, and the signature is the standard encoding.

A signer must not substitute another algorithm. If the device is unavailable, or the platform lacks the
algorithm, throw `SigningError/algorithmUnavailableOnThisPlatform(_:)` or `SigningError/keyMaterial(_:)`:
the caller asked for one algorithm, and a value that quietly names a weaker one is the failure this
package exists to prevent. Everything a signer throws is a `SigningError`, and a message in
`keyMaterial` says why and never contains key material.

### What a Verifier checks, and in what order

A verifier fails closed: it returns only if the signature is valid, and otherwise throws the error of
the *first* check that failed. The first four checks are one function,
`KeyRing/selectKey(for:policy:now:)`, and a verifier calls it rather than reimplementing it:

1. The value's version is `SignedValue.currentVersion`: else `SigningError/unsupportedVersion(_:)`.
2. The policy allows the value's algorithm, and its removal date has not passed:
   `SigningError/algorithmNotAllowed(_:)` or `SigningError/interimAlgorithmExpired(_:)`.
3. The ring holds a key with the value's key ID: else `SigningError/unknownKey(_:)`.
4. That key's algorithm is the one the value names: else `SigningError/algorithmKeyMismatch`.
5. Only then, the signature: else `SigningError/invalidSignature`.

The order is observable and it is part of the contract. A test of a consumer's handling of an expired
algorithm sends a value whose key is also unknown and expects the policy error, not the key error. And
the cryptography runs last on purpose: nothing about a value that fails a cheap check reaches a key.

The value's algorithm field **selects** a key. It never decides what is accepted. A verifier takes the
algorithm to verify with from the *key record* that `selectKey` returns, and `selectKey` has already
checked that the record's algorithm is the value's and that the policy allows it. A verifier that
read the algorithm from the value and then looked for a matching verification routine would let a
sender widen the policy, and would verify an ES384 value under a policy that allows only ML-DSA-87
whenever the key happens to be in the ring.

The remaining rules are short:

- **No clock.** `now` is a parameter. A conformer that calls `Date()` makes every test of an expiry
  depend on the day it runs.
- **No fallback.** If the algorithm cannot be verified here, throw
  `SigningError/algorithmUnavailableOnThisPlatform(_:)` or `SigningError/algorithmNotImplemented(_:)`.
  Do not try another algorithm, and do not treat "cannot check" as "valid".
- **Bind the context.** The same framing and context string as the signer, or the verifier refuses what
  the signer wrote.
- **Refuse malformed signatures with `invalidSignature`.** A 95-byte ES384 signature is not an error
  of a different kind; it is a signature that does not verify.
- **Only add refusals.** A verifier may be stricter than the policy it is handed. It must never accept
  what `selectKey` or the signature check refused.
- **Value types that are `Sendable`.** Both protocols require `Sendable`, and a conformer that holds a
  reference to a device holds it behind something that is itself safe to share. A mutable class with
  `@unchecked Sendable` is a promise the compiler cannot check; prefer a struct holding closures or an
  actor.

### A Signer backed by a key somewhere else

The signer below wraps a *backend*: any function that takes the message and the context and returns a
value. In production the backend calls the Keychain or the HSM. Here it calls an `ECDSAP384Signer` made
from a fixed scalar, so that the example is deterministic. The scalar is the documentation's own and is
not a secret: never use bytes `1...48` for a key.

The wrapper's work is to make the contract true whatever the backend does. It advertises a key ID derived
from the public key, and it refuses to return a value that names another key or algorithm, so a
misconfigured device cannot make it lie.

```swift
import Foundation
import SwiftSigning
import SwiftSigningCrypto

struct DeviceBackedSigner: Signer {
    /// What the device does: sign these bytes for this context.
    typealias Backend = @Sendable (Data, SigningContext) throws(SigningError) -> SignedValue

    let publicKey: PublicKeyRecord
    private let backend: Backend

    /// The ID is the one derived from the public key, so it cannot be assigned.
    var keyID: KeyID { publicKey.keyID }
    var algorithm: SignatureAlgorithm { publicKey.algorithm }

    init(publicKey: PublicKeyRecord, backend: @escaping Backend) {
        self.publicKey = publicKey
        self.backend = backend
    }

    func sign(_ message: some DataProtocol, context: SigningContext) throws(SigningError) -> SignedValue {
        let value = try backend(Data(message), context)
        // The device is not trusted to say which key it used.
        guard value.version == SignedValue.currentVersion,
              value.algorithm == algorithm,
              value.keyID == keyID
        else {
            throw SigningError.keyMaterial("the device signed with a different key")
        }
        return value
    }
}

// The "device": an ES384 key from a fixed scalar (the documentation's, not a secret).
let device = try ECDSAP384Signer(rawScalar: Data((1...48).map { UInt8($0) }))
let backend: DeviceBackedSigner.Backend = { message, context in
    try device.sign(message, context: context)
}
let signer = DeviceBackedSigner(publicKey: device.publicKey, backend: backend)

let context = try SigningContext("signed-rules.v1")
let message = Data("rule set 41".utf8)
let value = try signer.sign(message, context: context)

let verifier = try KeyRingVerifier(keyRing: KeyRing([signer.publicKey]))
let policy = VerificationPolicy.postQuantum(acceptingES384Through: Date(timeIntervalSince1970: 1_812_412_800))
let now = Date(timeIntervalSince1970: 1_798_761_600)                  // 2027-01-01
try verifier.verify(value, of: message, context: context, policy: policy, now: now)

print(value.algorithm.rawValue, value.signature.count)                // ES384 96
print(value.keyID == signer.keyID, value.version == SignedValue.currentVersion)   // true true
```

A real HSM-backed backend differs from this one in a few ways that the wrapper does not hide. The
signature may arrive as DER, in which case it is converted to 96 bytes, R then S, before the value is
built. The device may be asked to sign the framed bytes or their SHA-384 digest; either way the bytes
that are hashed are `ES384Framing.framedMessage(_:context:)`. And signing may fail for reasons that have
nothing to do with the message: a locked Keychain, a device that is gone. Those are thrown as
`SigningError/keyMaterial(_:)` with text that names the cause and nothing secret.

### A Verifier with another policy

Another policy usually means *more* refusals: only certain contexts, only certain keys. The verifier below
accepts values only for the contexts it was given, and leaves everything else to `KeyRingVerifier`. It calls
`KeyRing/selectKey(for:policy:now:)` first, so that the order of the standard checks is the real one,
and screens the context afterwards: a value that fails a standard check gets that check's error
whatever its context.

A refused context is reported as `SigningError/invalidSignature`, because a signature made for another purpose
is a signature that does not verify for this one, and there is no more specific case to add: the error
type is the package's, not the conformer's.

```swift
import Foundation
import SwiftSigning
import SwiftSigningCrypto

struct ContextScreeningVerifier: Verifier {
    let keyRing: KeyRing
    let acceptedContexts: Set<SigningContext>
    private let inner: KeyRingVerifier

    init(keyRing: KeyRing, acceptedContexts: Set<SigningContext>) throws(SigningError) {
        self.keyRing = keyRing
        self.acceptedContexts = acceptedContexts
        self.inner = try KeyRingVerifier(keyRing: keyRing)
    }

    func verify(
        _ value: SignedValue,
        of message: some DataProtocol,
        context: SigningContext,
        policy: VerificationPolicy,
        now: Date
    ) throws(SigningError) {
        // Version, policy, key by ID, algorithm match: in that order, the package's own errors.
        _ = try keyRing.selectKey(for: value, policy: policy, now: now)
        // Our addition. It can only refuse; it never accepts what the checks above or below refuse.
        guard acceptedContexts.contains(context) else { throw SigningError.invalidSignature }
        // The signature, last.
        try inner.verify(value, of: message, context: context, policy: policy, now: now)
    }
}

let keyScreen = try ECDSAP384Signer(rawScalar: Data((1...48).map { UInt8($0) }))
let rules = try SigningContext("signed-rules.v1")
let release = try SigningContext("release-attestation.v1")
let messageScreen = Data("rule set 41".utf8)
let policyScreen = VerificationPolicy.postQuantum(acceptingES384Through: Date(timeIntervalSince1970: 1_812_412_800))
let nowScreen = Date(timeIntervalSince1970: 1_798_761_600)

let verifierScreen = try ContextScreeningVerifier(keyRing: KeyRing([keyScreen.publicKey]), acceptedContexts: [rules])

// Signed and checked for the accepted context: verifies.
try verifierScreen.verify(try keyScreen.sign(messageScreen, context: rules), of: messageScreen, context: rules, policy: policyScreen, now: nowScreen)
print("accepted context: verified")

// Signed and checked for a context that was not accepted: refused, though the signature is good.
do {
    try verifierScreen.verify(try keyScreen.sign(messageScreen, context: release), of: messageScreen, context: release, policy: policyScreen, now: nowScreen)
} catch SigningError.invalidSignature {
    print("other context: refused")
}

// After the removal date the standard check speaks first, whatever the context.
do {
    let lateScreen = Date(timeIntervalSince1970: 1_812_412_800 + 86_400)
    try verifierScreen.verify(try keyScreen.sign(messageScreen, context: rules), of: messageScreen, context: rules, policy: policyScreen, now: lateScreen)
} catch SigningError.interimAlgorithmExpired {
    print("after the removal date: expired")
}
```

A verifier that does its own cryptography (a device that checks signatures) follows the same shape. It calls
`selectKey`, takes the algorithm and the public key from the record it returns, builds the bytes the algorithm
signs, and asks the device last. The stand-in `InsecureTestVerifier` in `SwiftSigningTestKit` is the shortest
complete example: `selectKey`, then one comparison.

### Testing a conformer

Two kinds of test, and the second is the one that is easy to get wrong.

**Against the seam.** Run the conformer through the same cases as the package's own: a value it signs
verifies, under the context it was signed for and not under another; one bit of the message, the
signature or the context flips the result; a key that is not in the ring, an algorithm the policy does
not allow, a removal date that has passed each give the specific error. For a signer, check that the
fields of the value are what the contract says; for a verifier, check the *order* by sending a value
that fails two checks at once.

**So that the test can fail.** A test that only shows a good value verifies would also pass for a verifier
that accepts everything. Every refusal needs a control: the same call with the one thing changed back,
which must succeed, in the same test. The package's own tests do this throughout, and so does the check
below. Expected values come from outside the code under test: a signature made by another
implementation, a digest computed with another tool, a published vector, never the conformer's own output.

`SwiftSigningTestKit` supplies what a consumer's tests need and links no cryptography library:
`InsecureTestSigner` and `InsecureTestVerifier` have fixed key IDs and repeatable output and make the same
refusals as a real verifier, and `FixedClock` supplies `now` and moves it across a removal date with
`advanced(byDays:)`. They are not signatures and must never be linked into a product.

```swift
import Foundation
import SwiftSigning
import SwiftSigningCrypto

let keyCheck = try ECDSAP384Signer(rawScalar: Data((1...48).map { UInt8($0) }))
let verifierCheck = try KeyRingVerifier(keyRing: KeyRing([keyCheck.publicKey]))
let contextCheck = try SigningContext("signed-rules.v1")
let messageCheck = Data("rule set 41".utf8)
let policyCheck = VerificationPolicy.postQuantum(acceptingES384Through: Date(timeIntervalSince1970: 1_812_412_800))
let nowCheck = Date(timeIntervalSince1970: 1_798_761_600)
let valueCheck = try keyCheck.sign(messageCheck, context: contextCheck)

func accepted(_ candidate: SignedValue, _ text: Data, _ purpose: SigningContext) -> Bool {
    (try? verifierCheck.verify(candidate, of: text, context: purpose, policy: policyCheck, now: nowCheck)) != nil
}

// The control comes first: without it, every refusal below could be a verifier that refuses everything.
print("control:", accepted(valueCheck, messageCheck, contextCheck))                                  // true

// One thing changed at a time, each of which must make the result false.
var flippedCheck = valueCheck.signature
flippedCheck[0] ^= 0x01
let badSignature = SignedValue(algorithm: valueCheck.algorithm, keyID: valueCheck.keyID, signature: flippedCheck)
print("signature bit:", accepted(badSignature, messageCheck, contextCheck))                     // false
print("message:", accepted(valueCheck, Data("rule set 42".utf8), contextCheck))                 // false
print("context:", accepted(valueCheck, messageCheck, try SigningContext("release-attestation.v1")))   // false

// The order: this value fails the version check and names a key that is not in the ring.
let strangerCheck = try ECDSAP384Signer(rawScalar: Data((2...49).map { UInt8($0) }))
let bothCheck = SignedValue(version: 2, algorithm: .ecdsaP384SHA384, keyID: strangerCheck.keyID, signature: valueCheck.signature)
do {
    try verifierCheck.verify(bothCheck, of: messageCheck, context: contextCheck, policy: policyCheck, now: nowCheck)
} catch SigningError.unsupportedVersion {
    print("two failures: the version is reported first")
}
```

### Checklist

- The value's version, algorithm and key ID are the current version, the key's algorithm and the
  digest-derived ID, and the same as the signer's own properties.
- ES384 signs `len(label) || label || message` and encodes 96 bytes, R then S; ML-DSA passes the label as the
  FIPS 204 context string and prepends nothing.
- A verifier calls `KeyRing/selectKey(for:policy:now:)`, takes the algorithm from the record, and checks the
  signature last.
- No clock is read, nothing falls back, and every failure is a `SigningError`.
- The types are `Sendable` values, or hold what they share behind something that is.
- Every refusal in the tests has a control that succeeds, and every expected value came from elsewhere.

See <doc:SigningAndRotationGuide> for how keys and algorithms change over time.
