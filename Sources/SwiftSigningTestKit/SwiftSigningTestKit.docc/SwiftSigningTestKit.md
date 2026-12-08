# ``SwiftSigningTestKit``

Deterministic stand-in keys and a fixed clock, for testing code that signs or verifies through the seam.

## Overview

A consumer's tests should not need a cryptography library, a random key or the real time. This
module gives them a signer and verifier pair with fixed key IDs and repeatable output, and a
clock that only moves when told to. It depends on `SwiftSigning` and Foundation only.

The stand-in signer is not a signature scheme. Its output is a checksum anyone can compute.
It exists so that tests can exercise every refusal a real verifier makes (wrong context,
unknown key, algorithm not allowed, interim algorithm expired, algorithm that does not match
the key, unknown version) with the same errors. Never link this module into a product.

## Topics

### Time

- ``FixedClock``

### Stand-in keys

- ``InsecureTestSigner``
- ``InsecureTestVerifier``
