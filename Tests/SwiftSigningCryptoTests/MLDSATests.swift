import Foundation
import Testing
import SwiftSigning
import SwiftSigningCrypto

/// The native ML-DSA path. These run where the platform has ML-DSA; `PlatformTests` covers the rest.
@Suite("ML-DSA through the seam", .enabled(if: Support.hasMLDSA))
struct MLDSATests {
    static func signer() throws -> MLDSA87Signer { try MLDSA87Signer(seed: Vectors.mldsaSeed) }

    @Test("A key from a seed has the public key an independent implementation derives")
    func keyFromSeed() throws {
        let signer = try Self.signer()
        #expect(signer.algorithm == .mldsa87)
        #expect(signer.publicKey.publicKey.count == 2_592)
        #expect(signer.keyID.rawValue == "mldsa87:" + Vectors.mldsa87PublicKeyDigestHex)
        #expect(signer.publicKey.keyID == signer.keyID)
        #expect(signer.seed == Vectors.mldsaSeed)
    }

    @Test("The same seed always gives the same key; another seed gives another")
    func seedStability() throws {
        let first = try Self.signer()
        let second = try Self.signer()
        #expect(first.publicKey == second.publicKey)
        var otherSeed = Vectors.mldsaSeed
        otherSeed[0] ^= 0x01
        #expect(try MLDSA87Signer(seed: otherSeed).keyID != first.keyID)
    }

    @Test("Seeds that are not 32 bytes are refused", arguments: [0, 31, 33, 64])
    func badSeed(count: Int) {
        #expect(throws: SigningError.keyMaterial("not a 32-byte ML-DSA seed")) {
            try MLDSA87Signer(seed: Data(repeating: 7, count: count))
        }
    }

    @Test("Sign then verify, under the post-quantum-only policy")
    func roundTrip() throws {
        let signer = try Self.signer()
        let value = try signer.sign(Vectors.message, context: try Support.context())
        #expect(value.version == 1)
        #expect(value.algorithm == .mldsa87)
        #expect(value.keyID == signer.keyID)
        #expect(value.signature.count == 4_627)
        let verifier = try Support.verifier([signer.publicKey])
        #expect(throws: Never.self) {
            try verifier.verify(value, of: Vectors.message, context: try Support.context(),
                                policy: .postQuantumOnly, now: Support.now)
        }
        let decoded = try SignedValue(encoded: value.encoded())
        #expect(throws: Never.self) {
            try verifier.verify(decoded, of: Vectors.message, context: try Support.context(),
                                policy: .postQuantumOnly, now: Support.now)
        }
    }

    @Test("A signature made by another implementation under the same context string verifies")
    func independentSignatureVerifies() throws {
        let signer = try Self.signer()
        let signature = try Vectors.data(Vectors.mldsa87SignatureBase64)
        #expect(signature.count == 4_627)
        let value = SignedValue(algorithm: .mldsa87, keyID: signer.keyID, signature: signature)
        let verifier = try Support.verifier([signer.publicKey])
        #expect(throws: Never.self) {
            try verifier.verify(value, of: Vectors.message, context: try Support.context(),
                                policy: .postQuantumOnly, now: Support.now)
        }
        // The label is the FIPS 204 context string: the same signature under another label fails.
        #expect(throws: SigningError.invalidSignature) {
            try verifier.verify(value, of: Vectors.message, context: try SigningContext("signed-rules.v2"),
                                policy: .postQuantumOnly, now: Support.now)
        }
    }

    @Test("Wrong context: a signature made for one context is refused under another")
    func wrongContext() throws {
        let signer = try Self.signer()
        let value = try signer.sign(Vectors.message, context: try Support.context())
        let verifier = try Support.verifier([signer.publicKey])
        for label in ["signed-rules.v2", "signed-rules.v", "release.v1"] {
            #expect(throws: SigningError.invalidSignature) {
                try verifier.verify(value, of: Vectors.message, context: try SigningContext(label),
                                    policy: .postQuantumOnly, now: Support.now)
            }
        }
    }

    @Test("The longest context label signs and verifies")
    func longestContext() throws {
        let signer = try Self.signer()
        let context = try SigningContext(String(repeating: "k", count: 255))
        let value = try signer.sign(Vectors.message, context: context)
        let verifier = try Support.verifier([signer.publicKey])
        #expect(throws: Never.self) {
            try verifier.verify(value, of: Vectors.message, context: context, policy: .postQuantumOnly, now: Support.now)
        }
    }

    @Test("A changed message is refused")
    func changedMessage() throws {
        let signer = try Self.signer()
        let value = try signer.sign(Vectors.message, context: try Support.context())
        let verifier = try Support.verifier([signer.publicKey])
        #expect(throws: SigningError.invalidSignature) {
            try verifier.verify(value, of: Data(Vectors.message.dropLast()), context: try Support.context(),
                                policy: .postQuantumOnly, now: Support.now)
        }
    }

    @Test("Truncated, extended and empty signatures are refused", arguments: [0, 1, 4_626, 4_628])
    func badSignatureLength(count: Int) throws {
        let signer = try Self.signer()
        let value = try signer.sign(Vectors.message, context: try Support.context())
        let padded = value.signature + Data([0])
        let bad = SignedValue(algorithm: .mldsa87, keyID: value.keyID, signature: Data(padded.prefix(count)))
        let verifier = try Support.verifier([signer.publicKey])
        #expect(throws: SigningError.invalidSignature) {
            try verifier.verify(bad, of: Vectors.message, context: try Support.context(),
                                policy: .postQuantumOnly, now: Support.now)
        }
    }

    @Test("A flipped bit in the signature is refused")
    func flippedBit() throws {
        let signer = try Self.signer()
        let value = try signer.sign(Vectors.message, context: try Support.context())
        var altered = value.signature
        altered[100] ^= 0x80
        let bad = SignedValue(algorithm: .mldsa87, keyID: value.keyID, signature: altered)
        let verifier = try Support.verifier([signer.publicKey])
        #expect(throws: SigningError.invalidSignature) {
            try verifier.verify(bad, of: Vectors.message, context: try Support.context(),
                                policy: .postQuantumOnly, now: Support.now)
        }
    }

    @Test("The algorithm field does not match the key: each direction is its own error, not a bad signature")
    func algorithmKeyMismatch() throws {
        let pq = try Self.signer()
        let ec = try ECDSAP384Signer(rawScalar: Vectors.p384Scalar)
        let context = try Support.context()
        let verifier = try Support.verifier([pq.publicKey, ec.publicKey])

        let pqValue = try pq.sign(Vectors.message, context: context)
        let claimsEC = SignedValue(algorithm: .ecdsaP384SHA384, keyID: pqValue.keyID, signature: pqValue.signature)
        #expect(throws: SigningError.algorithmKeyMismatch) {
            try verifier.verify(claimsEC, of: Vectors.message, context: context, policy: Support.bothUntilToday, now: Support.now)
        }

        let ecValue = try ec.sign(Vectors.message, context: context)
        let claimsPQ = SignedValue(algorithm: .mldsa87, keyID: ecValue.keyID, signature: ecValue.signature)
        #expect(throws: SigningError.algorithmKeyMismatch) {
            try verifier.verify(claimsPQ, of: Vectors.message, context: context, policy: Support.bothUntilToday, now: Support.now)
        }
        // Under the post-quantum-only policy the relabelled ES384 signature still gets nowhere.
        #expect(throws: SigningError.algorithmKeyMismatch) {
            try verifier.verify(claimsPQ, of: Vectors.message, context: context, policy: .postQuantumOnly, now: Support.now)
        }
        #expect(throws: SigningError.algorithmNotAllowed(.ecdsaP384SHA384)) {
            try verifier.verify(ecValue, of: Vectors.message, context: context, policy: .postQuantumOnly, now: Support.now)
        }
    }

    @Test("Rotation: old and new keys both verify; after removing the old key it is unknown")
    func rotation() throws {
        let old = try Self.signer()
        let new = try MLDSA87Signer.generate()
        #expect(new.keyID != old.keyID)
        #expect(new.seed.count == 32)
        let context = try Support.context()
        let oldValue = try old.sign(Vectors.message, context: context)
        let newValue = try new.sign(Vectors.message, context: context)

        let during = try KeyRing([old.publicKey]).adding(new.publicKey)
        let both = try KeyRingVerifier(keyRing: during)
        #expect(throws: Never.self) {
            try both.verify(oldValue, of: Vectors.message, context: context, policy: .postQuantumOnly, now: Support.now)
        }
        #expect(throws: Never.self) {
            try both.verify(newValue, of: Vectors.message, context: context, policy: .postQuantumOnly, now: Support.now)
        }

        let after = try KeyRingVerifier(keyRing: during.removing(old.keyID))
        #expect(throws: SigningError.unknownKey(old.keyID)) {
            try after.verify(oldValue, of: Vectors.message, context: context, policy: .postQuantumOnly, now: Support.now)
        }
        #expect(throws: Never.self) {
            try after.verify(newValue, of: Vectors.message, context: context, policy: .postQuantumOnly, now: Support.now)
        }
    }

    @Test("ML-DSA-65 verifies, but only under a policy that names it")
    func mldsa65VerifyOnly() throws {
        let record = try PublicKeyRecord(algorithm: .mldsa65, encodedPublicKey: try Vectors.data(Vectors.mldsa65PublicKeyBase64))
        let signature = try Vectors.data(Vectors.mldsa65SignatureBase64)
        #expect(signature.count == 3_309)
        let value = SignedValue(algorithm: .mldsa65, keyID: record.keyID, signature: signature)
        let verifier = try Support.verifier([record])
        let exception = try VerificationPolicy(allowed: [.mldsa87, .mldsa65])
        #expect(throws: Never.self) {
            try verifier.verify(value, of: Vectors.message, context: try Support.context(), policy: exception, now: Support.now)
        }
        #expect(throws: SigningError.algorithmNotAllowed(.mldsa65)) {
            try verifier.verify(value, of: Vectors.message, context: try Support.context(), policy: .postQuantumOnly, now: Support.now)
        }
        #expect(throws: SigningError.invalidSignature) {
            try verifier.verify(value, of: Vectors.message, context: try SigningContext("other"), policy: exception, now: Support.now)
        }
        // An ML-DSA-87 signature is not an ML-DSA-65 signature.
        let wrongSize = SignedValue(algorithm: .mldsa65, keyID: record.keyID, signature: try Vectors.data(Vectors.mldsa87SignatureBase64))
        #expect(throws: SigningError.invalidSignature) {
            try verifier.verify(wrongSize, of: Vectors.message, context: try Support.context(), policy: exception, now: Support.now)
        }
    }

    @Test("A signer's description names the key and shows no key material")
    func description() throws {
        let signer = try Self.signer()
        #expect(String(describing: signer) == "MLDSA87Signer(mldsa87:57a8bdb8699c4db0…)")
        #expect(String(reflecting: signer) == "MLDSA87Signer(mldsa87:57a8bdb8699c4db0…)")
    }
}
