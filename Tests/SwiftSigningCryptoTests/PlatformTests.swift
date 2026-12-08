import Foundation
import Testing
import SwiftSigning
@testable import SwiftSigningCrypto

/// Where ML-DSA is not available the seam says so. It never substitutes another algorithm.
@Suite("Platform availability")
struct PlatformTests {
    @Test("The platform decision: native where the OS has it, the backport only where it does not, else unavailable")
    func currentSupport() {
        if #available(macOS 26.0, iOS 26.0, tvOS 26.0, watchOS 26.0, visionOS 26.0, *) {
            // Native is preferred even in a build that carries the backport.
            #expect(PlatformSupport.current == .native)
            #expect(PlatformSupport.nativeIsAvailable)
        } else if PlatformSupport.backportIsBuilt {
            #expect(PlatformSupport.current == .backported)
            #expect(!PlatformSupport.nativeIsAvailable)
        } else {
            #expect(PlatformSupport.current == .unavailable)
            #expect(!PlatformSupport.nativeIsAvailable)
        }
        #expect(PlatformSupport.current.hasMLDSA == (PlatformSupport.nativeIsAvailable || PlatformSupport.backportIsBuilt))
        #expect(PlatformSupport.native.hasMLDSA)
        #expect(PlatformSupport.backported.hasMLDSA)
        #expect(!PlatformSupport.unavailable.hasMLDSA)
    }

    @Test("A build that does not carry the backport, asked for it, says unavailable: it is never another algorithm",
          .enabled(if: !Support.hasBackport))
    func backportNotBuilt() throws {
        #expect(throws: SigningError.algorithmUnavailableOnThisPlatform(.mldsa87)) {
            try MLDSA87Signer(seed: Vectors.mldsaSeed, support: .backported)
        }
        #expect(throws: SigningError.algorithmUnavailableOnThisPlatform(.mldsa87)) {
            try MLDSA87Signer.generate(support: .backported)
        }
        let key = try Vectors.data(Vectors.mldsa65PublicKeyBase64)
        let record = try PublicKeyRecord(keyID: KeyID.derived(algorithm: .mldsa65, encodedPublicKey: key), publicKey: key)
        let value = SignedValue(algorithm: .mldsa65, keyID: record.keyID, signature: try Vectors.data(Vectors.mldsa65SignatureBase64))
        let verifier = try KeyRingVerifier(keyRing: KeyRing([record]), support: .backported)
        let policy = try VerificationPolicy(allowed: [.mldsa87, .mldsa65])
        #expect(throws: SigningError.algorithmUnavailableOnThisPlatform(.mldsa65)) {
            try verifier.verify(value, of: Vectors.message, context: try Support.context(), policy: policy, now: Support.now)
        }
    }

    @Test("An operating system without ML-DSA asked for the native path says unavailable", .enabled(if: !Support.hasNative))
    func nativeNotPresent() {
        #expect(throws: SigningError.algorithmUnavailableOnThisPlatform(.mldsa87)) {
            try MLDSA87Signer(seed: Vectors.mldsaSeed, support: .native)
        }
    }

    @Test("Without ML-DSA, building a signer from a seed throws the unavailable error")
    func signerFromSeed() {
        #expect(throws: SigningError.algorithmUnavailableOnThisPlatform(.mldsa87)) {
            try MLDSA87Signer(seed: Vectors.mldsaSeed, support: .unavailable)
        }
    }

    @Test("Without ML-DSA, generating a key throws the unavailable error")
    func generate() {
        #expect(throws: SigningError.algorithmUnavailableOnThisPlatform(.mldsa87)) {
            try MLDSA87Signer.generate(support: .unavailable)
        }
    }

    @Test("Without ML-DSA, a bad seed is still reported as unavailable: nothing about the key is examined")
    func unavailableComesFirst() {
        #expect(throws: SigningError.algorithmUnavailableOnThisPlatform(.mldsa87)) {
            try MLDSA87Signer(seed: Data(), support: .unavailable)
        }
    }

    @Test("Without ML-DSA, verifying an ML-DSA value throws the unavailable error", .enabled(if: Support.hasMLDSA))
    func verifyUnavailable() throws {
        let pq = try MLDSA87Signer(seed: Vectors.mldsaSeed)
        let context = try Support.context()
        let value = try pq.sign(Vectors.message, context: context)
        let verifier = try KeyRingVerifier(keyRing: KeyRing([pq.publicKey]), support: .unavailable)
        #expect(throws: SigningError.algorithmUnavailableOnThisPlatform(.mldsa87)) {
            try verifier.verify(value, of: Vectors.message, context: context, policy: .postQuantumOnly, now: Support.now)
        }
    }

    @Test("Without ML-DSA, an ML-DSA-65 value is unavailable under its own name")
    func verify65Unavailable() throws {
        let record = try PublicKeyRecord(
            keyID: KeyID.derived(algorithm: .mldsa65, encodedPublicKey: try Vectors.data(Vectors.mldsa65PublicKeyBase64)),
            publicKey: try Vectors.data(Vectors.mldsa65PublicKeyBase64)
        )
        let value = SignedValue(algorithm: .mldsa65, keyID: record.keyID, signature: try Vectors.data(Vectors.mldsa65SignatureBase64))
        let verifier = try KeyRingVerifier(keyRing: KeyRing([record]), support: .unavailable)
        let policy = try VerificationPolicy(allowed: [.mldsa87, .mldsa65])
        #expect(throws: SigningError.algorithmUnavailableOnThisPlatform(.mldsa65)) {
            try verifier.verify(value, of: Vectors.message, context: try Support.context(), policy: policy, now: Support.now)
        }
    }

    @Test("No silent fallback: with both keys in the ring, ES384 still verifies and ML-DSA is still unavailable")
    func noFallback() throws {
        let ec = try ECDSAP384Signer(rawScalar: Vectors.p384Scalar)
        let pqKey = try PublicKeyRecord(
            keyID: KeyID(algorithm: .mldsa87, publicKeyDigest: Data(repeating: 0x22, count: 48)),
            publicKey: Data(repeating: 0x5A, count: 2_592)
        )
        // The digest above is not the digest of those bytes, so the ring is refused: an ID is never taken on trust.
        #expect(throws: SigningError.keyMaterial("the key ID is not the digest of the public key")) {
            try KeyRingVerifier(keyRing: KeyRing([ec.publicKey, pqKey]), support: .unavailable)
        }

        let placeholder = Data(repeating: 0x5A, count: 2_592)
        let honestKey = try PublicKeyRecord(
            keyID: KeyID.derived(algorithm: .mldsa87, encodedPublicKey: placeholder),
            publicKey: placeholder
        )
        let verifier = try KeyRingVerifier(keyRing: KeyRing([ec.publicKey, honestKey]), support: .unavailable)
        let context = try Support.context()
        let ecValue = try ec.sign(Vectors.message, context: context)

        #expect(throws: Never.self) {
            try verifier.verify(ecValue, of: Vectors.message, context: context, policy: Support.bothUntilToday, now: Support.now)
        }
        // The same ES384 signature relabelled as ML-DSA-87 under the ML-DSA key's ID: unavailable, not verified.
        let relabelled = SignedValue(algorithm: .mldsa87, keyID: honestKey.keyID, signature: ecValue.signature)
        #expect(throws: SigningError.algorithmUnavailableOnThisPlatform(.mldsa87)) {
            try verifier.verify(relabelled, of: Vectors.message, context: context, policy: Support.bothUntilToday, now: Support.now)
        }
        // The policy still comes first: unavailable is not a way around it.
        let expired = Support.now.addingTimeInterval(Support.secondsPerDay)
        #expect(throws: SigningError.interimAlgorithmExpired(.ecdsaP384SHA384)) {
            try verifier.verify(ecValue, of: Vectors.message, context: context, policy: Support.bothUntilToday, now: expired)
        }
    }

    @Test("On a platform without ML-DSA the public entry points throw the unavailable error", .enabled(if: !Support.hasMLDSA))
    func realPlatformWithoutMLDSA() {
        #expect(throws: SigningError.algorithmUnavailableOnThisPlatform(.mldsa87)) {
            try MLDSA87Signer(seed: Vectors.mldsaSeed)
        }
        #expect(throws: SigningError.algorithmUnavailableOnThisPlatform(.mldsa87)) {
            try MLDSA87Signer.generate()
        }
    }
}
