import Foundation
import Testing
import SwiftSigning
import SwiftSigningCrypto

@Suite("KeyRingVerifier construction")
struct VerifierTests {
    @Test("A record whose ID is not the digest of its key is refused")
    func idMustMatchKey() throws {
        let key = try Vectors.data(Vectors.p384PublicKeyX963Base64)
        let wrongID = try KeyID(algorithm: .ecdsaP384SHA384, publicKeyDigest: Data(repeating: 0x11, count: 48))
        let record = try PublicKeyRecord(keyID: wrongID, publicKey: key)
        #expect(throws: SigningError.keyMaterial("the key ID is not the digest of the public key")) {
            try KeyRingVerifier(keyRing: KeyRing([record]))
        }
    }

    @Test("A record whose bytes are not a key of its algorithm is refused, even with a matching ID")
    func keyMustParse() throws {
        let junk = Data(repeating: 0x04, count: 97)
        let record = try PublicKeyRecord(
            keyID: KeyID.derived(algorithm: .ecdsaP384SHA384, encodedPublicKey: junk),
            publicKey: junk
        )
        #expect(throws: SigningError.keyMaterial("not an X9.63 uncompressed P-384 public key")) {
            try KeyRingVerifier(keyRing: KeyRing([record]))
        }
    }

    @Test("An empty ring verifies nothing")
    func emptyRing() throws {
        let signer = try ECDSAP384Signer(rawScalar: Vectors.p384Scalar)
        let value = try signer.sign(Vectors.message, context: try Support.context())
        let verifier = try KeyRingVerifier(keyRing: KeyRing())
        #expect(verifier.keyRing.isEmpty)
        #expect(throws: SigningError.unknownKey(signer.keyID)) {
            try verifier.verify(value, of: Vectors.message, context: try Support.context(),
                                policy: Support.bothUntilToday, now: Support.now)
        }
    }

    @Test("RSA-PSS can be named and allowed with a date, and still does not verify: there is no implementation")
    func rsaIsNotImplemented() throws {
        let placeholder = Data(repeating: 0x30, count: 422)
        let record = try PublicKeyRecord(
            keyID: KeyID.derived(algorithm: .rsaPSS3072SHA384, encodedPublicKey: placeholder),
            publicKey: placeholder
        )
        let verifier = try KeyRingVerifier(keyRing: KeyRing([record]))
        let value = SignedValue(algorithm: .rsaPSS3072SHA384, keyID: record.keyID, signature: Data(repeating: 1, count: 384))
        let policy = try VerificationPolicy(
            allowed: [.mldsa87, .rsaPSS3072SHA384],
            interimUntil: [.rsaPSS3072SHA384: Support.now]
        )
        #expect(throws: SigningError.algorithmNotImplemented(.rsaPSS3072SHA384)) {
            try verifier.verify(value, of: Vectors.message, context: try Support.context(), policy: policy, now: Support.now)
        }
        // Without the policy entry it does not get that far.
        #expect(throws: SigningError.algorithmNotAllowed(.rsaPSS3072SHA384)) {
            try verifier.verify(value, of: Vectors.message, context: try Support.context(), policy: .postQuantumOnly, now: Support.now)
        }
    }
}
