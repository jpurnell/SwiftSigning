import Foundation
import Testing
import SwiftSigning
import SwiftSigningCrypto

@Suite("ES384 through the seam")
struct ECDSATests {
    static func signer() throws -> ECDSAP384Signer { try ECDSAP384Signer(rawScalar: Vectors.p384Scalar) }

    static func goldenValue(_ base64: String) throws -> SignedValue {
        SignedValue(algorithm: .ecdsaP384SHA384, keyID: try signer().keyID, signature: try Vectors.data(base64))
    }

    @Test("A key from a raw scalar has the public key and ID an independent implementation computes")
    func keyFromScalar() throws {
        let signer = try Self.signer()
        #expect(signer.algorithm == .ecdsaP384SHA384)
        #expect(signer.publicKey.publicKey == (try Vectors.data(Vectors.p384PublicKeyX963Base64)))
        #expect(signer.keyID.rawValue == "es384:" + Vectors.p384PublicKeyDigestHex)
        #expect(signer.publicKey.keyID == signer.keyID)
        #expect(signer.rawScalar == Vectors.p384Scalar)
    }

    @Test("Scalars that are not a P-384 private key are refused", arguments: [
        Data(), Data(repeating: 1, count: 47), Data(repeating: 1, count: 49),
        Data(repeating: 0, count: 48), Data(repeating: 0xFF, count: 48),
    ])
    func badScalar(scalar: Data) {
        #expect(throws: SigningError.keyMaterial("not a P-384 private scalar")) {
            try ECDSAP384Signer(rawScalar: scalar)
        }
    }

    @Test("A signature made over the framed bytes by another implementation verifies")
    func independentSignatureVerifies() throws {
        let verifier = try Support.verifier([try Self.signer().publicKey])
        let value = try Self.goldenValue(Vectors.es384SignatureOverFramedMessageBase64)
        #expect(throws: Never.self) {
            try verifier.verify(value, of: Vectors.message, context: try Support.context(),
                                policy: Support.bothUntilToday, now: Support.now)
        }
    }

    @Test("A signature over the bare message, with no context framing, does not verify")
    func bareSignatureIsRefused() throws {
        let verifier = try Support.verifier([try Self.signer().publicKey])
        let value = try Self.goldenValue(Vectors.es384SignatureOverBareMessageBase64)
        #expect(throws: SigningError.invalidSignature) {
            try verifier.verify(value, of: Vectors.message, context: try Support.context(),
                                policy: Support.bothUntilToday, now: Support.now)
        }
    }

    @Test("Sign then verify")
    func roundTrip() throws {
        let signer = try Self.signer()
        let value = try signer.sign(Vectors.message, context: try Support.context())
        #expect(value.version == 1)
        #expect(value.algorithm == .ecdsaP384SHA384)
        #expect(value.keyID == signer.keyID)
        #expect(value.signature.count == 96)
        let verifier = try Support.verifier([signer.publicKey])
        #expect(throws: Never.self) {
            try verifier.verify(value, of: Vectors.message, context: try Support.context(),
                                policy: Support.bothUntilToday, now: Support.now)
        }
    }

    @Test("A value survives its encoding")
    func encodedRoundTrip() throws {
        let signer = try Self.signer()
        let value = try signer.sign(Vectors.message, context: try Support.context())
        let decoded = try SignedValue(encoded: value.encoded())
        #expect(decoded == value)
        let verifier = try Support.verifier([signer.publicKey])
        #expect(throws: Never.self) {
            try verifier.verify(decoded, of: Vectors.message, context: try Support.context(),
                                policy: Support.bothUntilToday, now: Support.now)
        }
    }

    @Test("Wrong context: a signature made for one context is refused under another")
    func wrongContext() throws {
        let signer = try Self.signer()
        let value = try signer.sign(Vectors.message, context: try Support.context())
        let verifier = try Support.verifier([signer.publicKey])
        for label in ["signed-rules.v2", "signed-rules.v", "s", "release.v1"] {
            #expect(throws: SigningError.invalidSignature) {
                try verifier.verify(value, of: Vectors.message, context: try SigningContext(label),
                                    policy: Support.bothUntilToday, now: Support.now)
            }
        }
    }

    @Test("A label byte cannot be moved into the message")
    func contextBoundary() throws {
        let signer = try Self.signer()
        let verifier = try Support.verifier([signer.publicKey])
        let value = try signer.sign(Data("c".utf8), context: try SigningContext("ab"))
        #expect(throws: SigningError.invalidSignature) {
            try verifier.verify(value, of: Data("bc".utf8), context: try SigningContext("a"),
                                policy: Support.bothUntilToday, now: Support.now)
        }
    }

    @Test("A changed message is refused")
    func changedMessage() throws {
        let signer = try Self.signer()
        let value = try signer.sign(Vectors.message, context: try Support.context())
        let verifier = try Support.verifier([signer.publicKey])
        #expect(throws: SigningError.invalidSignature) {
            try verifier.verify(value, of: Vectors.message + Data([0x2E]), context: try Support.context(),
                                policy: Support.bothUntilToday, now: Support.now)
        }
    }

    @Test("Truncated, extended, empty and altered signatures are refused", arguments: [0, 1, 48, 95, 97, 192])
    func badSignatureLength(count: Int) throws {
        let signer = try Self.signer()
        let value = try signer.sign(Vectors.message, context: try Support.context())
        let padded = value.signature + Data(repeating: 0, count: 96)
        let bad = SignedValue(algorithm: value.algorithm, keyID: value.keyID, signature: Data(padded.prefix(count)))
        let verifier = try Support.verifier([signer.publicKey])
        #expect(throws: SigningError.invalidSignature) {
            try verifier.verify(bad, of: Vectors.message, context: try Support.context(),
                                policy: Support.bothUntilToday, now: Support.now)
        }
    }

    @Test("A flipped bit in the signature is refused")
    func flippedBit() throws {
        let signer = try Self.signer()
        let value = try signer.sign(Vectors.message, context: try Support.context())
        var altered = value.signature
        altered[10] ^= 0x01
        let bad = SignedValue(algorithm: value.algorithm, keyID: value.keyID, signature: altered)
        let verifier = try Support.verifier([signer.publicKey])
        #expect(throws: SigningError.invalidSignature) {
            try verifier.verify(bad, of: Vectors.message, context: try Support.context(),
                                policy: Support.bothUntilToday, now: Support.now)
        }
    }

    @Test("A signature by another key, presented under this key's ID, is refused")
    func wrongKey() throws {
        let signer = try Self.signer()
        let other = try ECDSAP384Signer.generate()
        #expect(other.keyID != signer.keyID)
        let theirs = try other.sign(Vectors.message, context: try Support.context())
        let forged = SignedValue(algorithm: .ecdsaP384SHA384, keyID: signer.keyID, signature: theirs.signature)
        let verifier = try Support.verifier([signer.publicKey, other.publicKey])
        #expect(throws: SigningError.invalidSignature) {
            try verifier.verify(forged, of: Vectors.message, context: try Support.context(),
                                policy: Support.bothUntilToday, now: Support.now)
        }
    }

    @Test("Algorithm not in the policy")
    func notAllowed() throws {
        let signer = try Self.signer()
        let value = try signer.sign(Vectors.message, context: try Support.context())
        let verifier = try Support.verifier([signer.publicKey])
        #expect(throws: SigningError.algorithmNotAllowed(.ecdsaP384SHA384)) {
            try verifier.verify(value, of: Vectors.message, context: try Support.context(),
                                policy: .postQuantumOnly, now: Support.now)
        }
    }

    @Test("Interim expiry: verifies in the last second of its last day, refused in the first of the next")
    func expiryBoundary() throws {
        let signer = try Self.signer()
        let value = try signer.sign(Vectors.message, context: try Support.context())
        let verifier = try Support.verifier([signer.publicKey])
        let lastSecond = Support.now.addingTimeInterval(Support.secondsPerDay - 1)
        let nextDay = Support.now.addingTimeInterval(Support.secondsPerDay)
        #expect(throws: Never.self) {
            try verifier.verify(value, of: Vectors.message, context: try Support.context(),
                                policy: Support.bothUntilToday, now: lastSecond)
        }
        #expect(throws: SigningError.interimAlgorithmExpired(.ecdsaP384SHA384)) {
            try verifier.verify(value, of: Vectors.message, context: try Support.context(),
                                policy: Support.bothUntilToday, now: nextDay)
        }
    }

    @Test("Unknown key ID and unknown version")
    func unknownKeyAndVersion() throws {
        let signer = try Self.signer()
        let value = try signer.sign(Vectors.message, context: try Support.context())
        let stranger = try Support.verifier([try ECDSAP384Signer.generate().publicKey])
        #expect(throws: SigningError.unknownKey(signer.keyID)) {
            try stranger.verify(value, of: Vectors.message, context: try Support.context(),
                                policy: Support.bothUntilToday, now: Support.now)
        }
        let versionTwo = SignedValue(version: 2, algorithm: value.algorithm, keyID: value.keyID, signature: value.signature)
        let verifier = try Support.verifier([signer.publicKey])
        #expect(throws: SigningError.unsupportedVersion(2)) {
            try verifier.verify(versionTwo, of: Vectors.message, context: try Support.context(),
                                policy: Support.bothUntilToday, now: Support.now)
        }
    }

    @Test("Rotation: old and new keys both verify; after removing the old key it is unknown")
    func rotation() throws {
        let old = try Self.signer()
        let new = try ECDSAP384Signer.generate()
        let context = try Support.context()
        let oldValue = try old.sign(Vectors.message, context: context)
        let newValue = try new.sign(Vectors.message, context: context)

        let during = try KeyRing([old.publicKey]).adding(new.publicKey)
        let both = try KeyRingVerifier(keyRing: during)
        #expect(throws: Never.self) {
            try both.verify(oldValue, of: Vectors.message, context: context, policy: Support.bothUntilToday, now: Support.now)
        }
        #expect(throws: Never.self) {
            try both.verify(newValue, of: Vectors.message, context: context, policy: Support.bothUntilToday, now: Support.now)
        }

        let after = try KeyRingVerifier(keyRing: during.removing(old.keyID))
        #expect(throws: SigningError.unknownKey(old.keyID)) {
            try after.verify(oldValue, of: Vectors.message, context: context, policy: Support.bothUntilToday, now: Support.now)
        }
        #expect(throws: Never.self) {
            try after.verify(newValue, of: Vectors.message, context: context, policy: Support.bothUntilToday, now: Support.now)
        }
    }

    @Test("Generated keys are distinct and usable")
    func generate() throws {
        let a = try ECDSAP384Signer.generate()
        let b = try ECDSAP384Signer.generate()
        #expect(a.keyID != b.keyID)
        #expect(a.rawScalar.count == 48)
        #expect(try ECDSAP384Signer(rawScalar: a.rawScalar).keyID == a.keyID)
    }

    @Test("A signer's description names the key and shows no key material")
    func description() throws {
        let signer = try Self.signer()
        #expect(String(describing: signer) == "ECDSAP384Signer(es384:a85625c423c3ef61…)")
        #expect(String(reflecting: signer) == "ECDSAP384Signer(es384:a85625c423c3ef61…)")
    }

    @Test("One verifier serves concurrent callers")
    func concurrentUse() async throws {
        let signer = try Self.signer()
        let context = try Support.context()
        let value = try signer.sign(Vectors.message, context: context)
        let verifier = try Support.verifier([signer.publicKey])
        let passed = await withTaskGroup(of: Bool.self) { group in
            for _ in 0..<16 {
                group.addTask {
                    (try? verifier.verify(value, of: Vectors.message, context: context,
                                          policy: Support.bothUntilToday, now: Support.now)) != nil
                }
            }
            var count = 0
            for await ok in group where ok { count += 1 }
            return count
        }
        #expect(passed == 16)
    }
}
