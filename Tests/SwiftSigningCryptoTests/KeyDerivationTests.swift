import Foundation
import Testing
import SwiftSigning
@testable import SwiftSigningCrypto

@Suite("Key ID derivation and public key records")
struct KeyDerivationTests {
    @Test("A key ID is the algorithm prefix and SHA-384 of the encoded public key")
    func derivation() throws {
        let key = try Vectors.data(Vectors.p384PublicKeyX963Base64)
        let id = try KeyID.derived(algorithm: .ecdsaP384SHA384, encodedPublicKey: key)
        #expect(id.rawValue == "es384:" + Vectors.p384PublicKeyDigestHex)
    }

    @Test("SHA-384 known answer: the digest of 'abc'")
    func sha384KnownAnswer() throws {
        // FIPS 180-4 example, SHA-384("abc").
        let id = try KeyID.derived(algorithm: .mldsa87, encodedPublicKey: Data("abc".utf8))
        #expect(id.digestHex == "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7")
    }

    @Test("The algorithm is part of the ID: the same bytes under another algorithm are another key")
    func algorithmSeparates() throws {
        let key = try Vectors.data(Vectors.p384PublicKeyX963Base64)
        let ec = try KeyID.derived(algorithm: .ecdsaP384SHA384, encodedPublicKey: key)
        let rsa = try KeyID.derived(algorithm: .rsaPSS3072SHA384, encodedPublicKey: key)
        #expect(ec != rsa)
        #expect(ec.digestHex == rsa.digestHex)
    }

    @Test("An empty key has no ID")
    func emptyKey() {
        #expect(throws: SigningError.keyMaterial("the public key is empty")) {
            try KeyID.derived(algorithm: .mldsa87, encodedPublicKey: Data())
        }
    }

    @Test("A P-384 record is built from the X9.63 uncompressed key and carries the derived ID")
    func p384Record() throws {
        let key = try Vectors.data(Vectors.p384PublicKeyX963Base64)
        let record = try PublicKeyRecord(algorithm: .ecdsaP384SHA384, encodedPublicKey: key)
        #expect(record.keyID.rawValue == "es384:" + Vectors.p384PublicKeyDigestHex)
        #expect(record.publicKey == key)
        #expect(record.algorithm == .ecdsaP384SHA384)
    }

    @Test("P-384 keys in any other form are refused")
    func p384Malformed() throws {
        let key = try Vectors.data(Vectors.p384PublicKeyX963Base64)
        let rawXY = Data(key.dropFirst())                           // 96 bytes, no 0x04
        let compressed = Data([0x02]) + key.dropFirst().prefix(48)  // 49 bytes
        var offCurve = key
        offCurve[offCurve.count - 1] ^= 0x01                        // 97 bytes, not on the curve
        var wrongTag = key
        wrongTag[0] = 0x05
        for bad in [rawXY, compressed, offCurve, wrongTag, Data([0x04])] {
            #expect(throws: SigningError.keyMaterial("not an X9.63 uncompressed P-384 public key")) {
                try PublicKeyRecord(algorithm: .ecdsaP384SHA384, encodedPublicKey: bad)
            }
        }
    }

    @Test("ML-DSA public keys of the wrong length are refused", arguments: [
        (SignatureAlgorithm.mldsa87, 2_591), (.mldsa87, 2_593), (.mldsa87, 1_952), (.mldsa87, 0),
        (.mldsa65, 1_951), (.mldsa65, 1_953), (.mldsa65, 2_592),
    ])
    func mldsaWrongLength(algorithm: SignatureAlgorithm, count: Int) {
        #expect(throws: SigningError.keyMaterial("not a FIPS 204 public key of this parameter set")) {
            try PublicKeyRecord(algorithm: algorithm, encodedPublicKey: Data(repeating: 1, count: count))
        }
    }

    @Test("The length rule for ML-DSA keys holds where ML-DSA itself is unavailable")
    func mldsaLengthWithoutPlatform() throws {
        #expect(throws: SigningError.keyMaterial("not a FIPS 204 public key of this parameter set")) {
            try VerifyingKey.parse(.mldsa87, Data(repeating: 1, count: 100), support: .unavailable)
        }
        let key = try Vectors.data(Vectors.mldsa65PublicKeyBase64)
        guard case .unavailable(.mldsa65) = try VerifyingKey.parse(.mldsa65, key, support: .unavailable) else {
            Issue.record("a well-sized ML-DSA key on a platform without ML-DSA should parse as unavailable")
            return
        }
    }

    @Test("An ML-DSA-65 record carries the ID an independent implementation computes", .enabled(if: Support.hasMLDSA))
    func mldsa65Record() throws {
        let key = try Vectors.data(Vectors.mldsa65PublicKeyBase64)
        #expect(key.count == 1_952)
        let record = try PublicKeyRecord(algorithm: .mldsa65, encodedPublicKey: key)
        #expect(record.keyID.rawValue == "mldsa65:" + Vectors.mldsa65PublicKeyDigestHex)
    }

    @Test("No RSA record can be built here")
    func rsaRecord() {
        #expect(throws: SigningError.algorithmNotImplemented(.rsaPSS3072SHA384)) {
            try PublicKeyRecord(algorithm: .rsaPSS3072SHA384, encodedPublicKey: Data(repeating: 1, count: 422))
        }
    }
}
