import Foundation
import Testing
import SwiftSigning
@testable import SwiftSigningCrypto

/// The backported ML-DSA path on its own, forced by injection so that it runs on an operating
/// system that also has the native one. Known answers are OpenSSL's, as in `MLDSATests`.
@Suite("Backported ML-DSA", .enabled(if: Support.hasBackport))
struct BackportTests {
    static func signer() throws -> MLDSA87Signer { try MLDSA87Signer(seed: Vectors.mldsaSeed, support: .backported) }

    static func verifier(_ records: [PublicKeyRecord]) throws -> KeyRingVerifier {
        try KeyRingVerifier(keyRing: KeyRing(records), support: .backported)
    }

    @Test("A key from a seed has the public key an independent implementation derives")
    func keyFromSeed() throws {
        let signer = try Self.signer()
        #expect(signer.publicKey.publicKey.count == 2_592)
        #expect(signer.keyID.rawValue == "mldsa87:" + Vectors.mldsa87PublicKeyDigestHex)
        #expect(signer.seed == Vectors.mldsaSeed)
    }

    @Test("Seeds that are not 32 bytes are refused", arguments: [0, 31, 33, 64])
    func badSeed(count: Int) {
        #expect(throws: SigningError.keyMaterial("not a 32-byte ML-DSA seed")) {
            try MLDSA87Signer(seed: Data(repeating: 7, count: count), support: .backported)
        }
    }

    @Test("A generated key has a 32-byte seed that reloads to the same key")
    func generate() throws {
        let first = try MLDSA87Signer.generate(support: .backported)
        let second = try MLDSA87Signer.generate(support: .backported)
        #expect(first.seed.count == 32)
        #expect(first.keyID != second.keyID)
        #expect(try MLDSA87Signer(seed: first.seed, support: .backported).publicKey == first.publicKey)
    }

    @Test("A signature made by another implementation under the same context string verifies")
    func independentSignatureVerifies() throws {
        let signer = try Self.signer()
        let value = SignedValue(algorithm: .mldsa87, keyID: signer.keyID, signature: try Vectors.data(Vectors.mldsa87SignatureBase64))
        let verifier = try Self.verifier([signer.publicKey])
        #expect(throws: Never.self) {
            try verifier.verify(value, of: Vectors.message, context: try Support.context(), policy: .postQuantumOnly, now: Support.now)
        }
        #expect(throws: SigningError.invalidSignature) {
            try verifier.verify(value, of: Vectors.message, context: try SigningContext("signed-rules.v2"),
                                policy: .postQuantumOnly, now: Support.now)
        }
    }

    @Test("Sign then verify; a wrong context, a changed message and a flipped bit are each refused")
    func roundTrip() throws {
        let signer = try Self.signer()
        let context = try Support.context()
        let value = try signer.sign(Vectors.message, context: context)
        #expect(value.version == 1)
        #expect(value.algorithm == .mldsa87)
        #expect(value.keyID == signer.keyID)
        #expect(value.signature.count == 4_627)
        let verifier = try Self.verifier([signer.publicKey])
        #expect(throws: Never.self) {
            try verifier.verify(value, of: Vectors.message, context: context, policy: .postQuantumOnly, now: Support.now)
        }
        for label in ["signed-rules.v2", "signed-rules.v", "release.v1"] {
            #expect(throws: SigningError.invalidSignature) {
                try verifier.verify(value, of: Vectors.message, context: try SigningContext(label),
                                    policy: .postQuantumOnly, now: Support.now)
            }
        }
        #expect(throws: SigningError.invalidSignature) {
            try verifier.verify(value, of: Data(Vectors.message.dropLast()), context: context, policy: .postQuantumOnly, now: Support.now)
        }
        var altered = value.signature
        altered[100] ^= 0x80
        let flipped = SignedValue(algorithm: .mldsa87, keyID: value.keyID, signature: altered)
        #expect(throws: SigningError.invalidSignature) {
            try verifier.verify(flipped, of: Vectors.message, context: context, policy: .postQuantumOnly, now: Support.now)
        }
    }

    @Test("Truncated, extended and empty signatures are refused", arguments: [0, 1, 4_626, 4_628])
    func badSignatureLength(count: Int) throws {
        let signer = try Self.signer()
        let value = try signer.sign(Vectors.message, context: try Support.context())
        let padded = value.signature + Data([0])
        let bad = SignedValue(algorithm: .mldsa87, keyID: value.keyID, signature: Data(padded.prefix(count)))
        #expect(throws: SigningError.invalidSignature) {
            try Self.verifier([signer.publicKey]).verify(bad, of: Vectors.message, context: try Support.context(),
                                                         policy: .postQuantumOnly, now: Support.now)
        }
    }

    @Test("The longest context label signs and verifies")
    func longestContext() throws {
        let signer = try Self.signer()
        let context = try SigningContext(String(repeating: "k", count: 255))
        let value = try signer.sign(Vectors.message, context: context)
        #expect(throws: Never.self) {
            try Self.verifier([signer.publicKey]).verify(value, of: Vectors.message, context: context,
                                                         policy: .postQuantumOnly, now: Support.now)
        }
    }

    @Test("ML-DSA-65 verifies, but only under a policy that names it")
    func mldsa65VerifyOnly() throws {
        let key = try Vectors.data(Vectors.mldsa65PublicKeyBase64)
        let record = try PublicKeyRecord(keyID: KeyID.derived(algorithm: .mldsa65, encodedPublicKey: key), publicKey: key)
        #expect(record.keyID.rawValue == "mldsa65:" + Vectors.mldsa65PublicKeyDigestHex)
        let value = SignedValue(algorithm: .mldsa65, keyID: record.keyID, signature: try Vectors.data(Vectors.mldsa65SignatureBase64))
        let verifier = try Self.verifier([record])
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
        let wrongSize = SignedValue(algorithm: .mldsa65, keyID: record.keyID, signature: try Vectors.data(Vectors.mldsa87SignatureBase64))
        #expect(throws: SigningError.invalidSignature) {
            try verifier.verify(wrongSize, of: Vectors.message, context: try Support.context(), policy: exception, now: Support.now)
        }
    }

    @Test("Bytes of the right length that are not a signature made with the key are refused, not accepted as ES384")
    func noFallback() throws {
        let pq = try Self.signer()
        let ec = try ECDSAP384Signer(rawScalar: Vectors.p384Scalar)
        let context = try Support.context()
        let ecValue = try ec.sign(Vectors.message, context: context)
        let verifier = try Self.verifier([pq.publicKey, ec.publicKey])
        let relabelled = SignedValue(algorithm: .mldsa87, keyID: pq.keyID, signature: ecValue.signature)
        #expect(throws: SigningError.invalidSignature) {
            try verifier.verify(relabelled, of: Vectors.message, context: context, policy: Support.bothUntilToday, now: Support.now)
        }
        #expect(try pq.sign(Vectors.message, context: context).algorithm == .mldsa87)
    }

    @Test("One verifier serves concurrent callers")
    func concurrentUse() async throws {
        let signer = try Self.signer()
        let context = try Support.context()
        let value = try signer.sign(Vectors.message, context: context)
        let verifier = try Self.verifier([signer.publicKey])
        let passed = await withTaskGroup(of: Bool.self) { group in
            for _ in 0..<16 {
                group.addTask {
                    do {
                        try verifier.verify(value, of: Vectors.message, context: context,
                                            policy: .postQuantumOnly, now: Support.now)
                        return true
                    } catch {
                        return false
                    }
                }
            }
            var count = 0
            for await accepted in group where accepted { count += 1 }
            return count
        }
        #expect(passed == 16)
    }
}

/// The two implementations against each other. Runs where both exist: a build with the trait
/// on an operating system that has ML-DSA of its own.
@Suite("Native and backported ML-DSA agree", .enabled(if: Support.hasBackport && Support.hasNative))
struct BackportInteroperabilityTests {
    @Test("The same seed gives the same public key bytes and the same key ID")
    func sameKey() throws {
        let native = try MLDSA87Signer(seed: Vectors.mldsaSeed, support: .native)
        let backported = try MLDSA87Signer(seed: Vectors.mldsaSeed, support: .backported)
        #expect(native.publicKey.publicKey == backported.publicKey.publicKey)
        #expect(native.keyID == backported.keyID)
        #expect(native.seed == backported.seed)

        let generated = try MLDSA87Signer.generate(support: .backported)
        #expect(try MLDSA87Signer(seed: generated.seed, support: .native).publicKey == generated.publicKey)
        let generatedNatively = try MLDSA87Signer.generate(support: .native)
        #expect(try MLDSA87Signer(seed: generatedNatively.seed, support: .backported).publicKey == generatedNatively.publicKey)
    }

    @Test("A signature made by one verifies under the other, and only for its context",
          arguments: [(PlatformSupport.native, PlatformSupport.backported), (PlatformSupport.backported, PlatformSupport.native)])
    func crossVerify(signing: PlatformSupport, verifying: PlatformSupport) throws {
        let signer = try MLDSA87Signer(seed: Vectors.mldsaSeed, support: signing)
        let context = try Support.context()
        let value = try signer.sign(Vectors.message, context: context)
        // The value is the same shape whichever implementation made it.
        #expect(value.algorithm == .mldsa87)
        #expect(value.keyID.rawValue == "mldsa87:" + Vectors.mldsa87PublicKeyDigestHex)
        #expect(value.signature.count == 4_627)

        let verifier = try KeyRingVerifier(keyRing: KeyRing([signer.publicKey]), support: verifying)
        let decoded = try SignedValue(encoded: value.encoded())
        #expect(throws: Never.self) {
            try verifier.verify(decoded, of: Vectors.message, context: context, policy: .postQuantumOnly, now: Support.now)
        }
        #expect(throws: SigningError.invalidSignature) {
            try verifier.verify(decoded, of: Vectors.message, context: try SigningContext("signed-rules.v2"),
                                policy: .postQuantumOnly, now: Support.now)
        }
        #expect(throws: SigningError.invalidSignature) {
            try verifier.verify(decoded, of: Data(Vectors.message.dropLast()), context: context,
                                policy: .postQuantumOnly, now: Support.now)
        }
    }
}
