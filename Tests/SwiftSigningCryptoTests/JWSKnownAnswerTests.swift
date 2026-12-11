import Foundation
import Testing
import SwiftSigning
@testable import SwiftSigningCrypto

/// Compact JWS tokens made outside this package must verify through it, unchanged.
@Suite("Compact JWS: known answers from outside this package")
struct JWSKnownAnswerTests {
    // MARK: ES384

    @Test("An ES384 token signed by OpenSSL, whose kid is the derived key ID, verifies")
    func openSSLES384() throws {
        let file = try JOSEVectors.openSSL().p384
        let record = try PublicKeyRecord(algorithm: .ecdsaP384SHA384, encodedPublicKey: try Support.hexData(file.x963Hex))
        #expect(record.keyID.rawValue == file.keyID)
        let verified = try JOSESupport.verifier([record]).verify(file.withKeyID, expectedType: JOSESupport.expected(file.withKeyID), policy: Support.bothUntilToday, now: Support.now)
        #expect(String(decoding: verified.payload, as: UTF8.self) == #"{"iss":"joe","exp":1300819380}"#)
        #expect(verified.algorithm == .ecdsaP384SHA384)
        #expect(verified.type == "JWT")
        #expect(verified.keyIdentifier == file.keyID)
        #expect(verified.key.record == record)
    }

    @Test("The token in swift-oauth's known-answer tests, which has no kid, verifies when the verifier accepts that")
    func swiftOAuthToken() throws {
        let record = try JOSEVectors.oauthRecord()
        let verifier = try JOSESupport.verifier([record], withoutKeyIdentifier: true)
        let verified = try verifier.verify(JOSEVectors.oauthJWS, expectedType: JOSESupport.expected(JOSEVectors.oauthJWS), policy: Support.bothUntilToday, now: Support.now)
        #expect(String(decoding: verified.payload, as: UTF8.self) == #"{"iss":"joe","exp":1300819380}"#)
        #expect(verified.type == "JWT")
        #expect(verified.keyIdentifier == nil)
        #expect(verified.key.record == record)

        // By default a token that names no key is refused: a format carries a key ID.
        #expect(throws: SigningError.unknownKeyIdentifier) {
            try JOSESupport.verifier([record]).verify(JOSEVectors.oauthJWS, expectedType: JOSESupport.expected(JOSEVectors.oauthJWS), policy: Support.bothUntilToday, now: Support.now)
        }
    }

    @Test("That token with one payload byte changed is refused")
    func swiftOAuthTokenTampered() throws {
        let tampered = JOSEVectors.oauthJWS.replacingOccurrences(of: ".eyJpc3MiOiJqb2Ui", with: ".eyJpc3MiOiJqb2Vi")
        #expect(tampered != JOSEVectors.oauthJWS)
        let verifier = try JOSESupport.verifier([try JOSEVectors.oauthRecord()], withoutKeyIdentifier: true)
        #expect(throws: SigningError.invalidSignature) {
            try verifier.verify(tampered, expectedType: JOSESupport.expected(tampered), policy: Support.bothUntilToday, now: Support.now)
        }
    }

    @Test("A token with no kid is tried against every key of its algorithm, so two live keys still work")
    func noKeyIdentifierWithTwoKeys() throws {
        let other = try JOSESupport.es384Signer().publicKey
        let mine = try JOSEVectors.oauthRecord()
        let verifier = try JOSESupport.verifier([other, mine], withoutKeyIdentifier: true)
        let verified = try verifier.verify(JOSEVectors.oauthJWS, expectedType: JOSESupport.expected(JOSEVectors.oauthJWS), policy: Support.bothUntilToday, now: Support.now)
        #expect(verified.key.record == mine)
        // With only the other key, the signature is simply not valid.
        #expect(throws: SigningError.invalidSignature) {
            try JOSESupport.verifier([other], withoutKeyIdentifier: true)
                .verify(JOSEVectors.oauthJWS, expectedType: JOSESupport.expected(JOSEVectors.oauthJWS), policy: Support.bothUntilToday, now: Support.now)
        }
        // With no key of the algorithm at all, there is nothing to identify.
        #expect(throws: SigningError.unknownKeyIdentifier) {
            try JOSESupport.verifier([try JOSESupport.es256Signer().publicKey], withoutKeyIdentifier: true)
                .verify(JOSEVectors.oauthJWS, expectedType: JOSESupport.expected(JOSEVectors.oauthJWS), policy: Support.bothUntilToday, now: Support.now)
        }
    }

    @Test("The DPoP proof in swift-oauth's known-answer tests verifies against the key in its own header")
    func swiftOAuthProof() throws {
        let verified = try JWSVerifier.verifyWithEmbeddedKey(JOSEVectors.oauthProof, expectedType: JOSESupport.expected(JOSEVectors.oauthProof), policy: Support.bothUntilToday, now: Support.now)
        #expect(verified.type == "dpop+jwt")
        #expect(verified.algorithm == .ecdsaP384SHA384)
        #expect(verified.keyIdentifier == nil)
        #expect(verified.key.record == (try JOSEVectors.oauthRecord()))
        #expect(verified.key.thumbprint(.sha256) == JOSEVectors.oauthThumbprint)
        #expect(String(decoding: verified.payload, as: UTF8.self)
                == #"{"htm":"POST","htu":"https://server.example.com/token","iat":1562262616,"jti":"-BwC3ESc6acc2lTc"}"#)
    }

    @Test("A proof signed by OpenSSL with the key embedded verifies, and its thumbprint is OpenSSL's")
    func openSSLProof() throws {
        let file = try JOSEVectors.openSSL().p384
        let verified = try JWSVerifier.verifyWithEmbeddedKey(file.withEmbeddedKey, expectedType: JOSESupport.expected(file.withEmbeddedKey), policy: Support.bothUntilToday, now: Support.now)
        #expect(verified.type == "dpop+jwt")
        #expect(verified.key.keyID.rawValue == file.keyID)
        #expect(verified.key.thumbprint(.sha256) == file.thumbprintSHA256)
    }

    // MARK: ES256, for a counterparty that dictates it

    @Test("RFC 7515 Appendix A.3: the published ES256 JWS verifies with the published key")
    func rfc7515() throws {
        let verifier = try JOSESupport.verifier([try JOSEVectors.rfc7515Record()], withoutKeyIdentifier: true)
        let verified = try verifier.verify(JOSEVectors.rfc7515JWS, expectedType: JOSESupport.expected(JOSEVectors.rfc7515JWS), policy: try JOSESupport.es256Policy(), now: Support.now)
        #expect(String(decoding: verified.payload, as: UTF8.self) == JOSEVectors.rfc7515Payload)
        #expect(verified.algorithm == .ecdsaP256SHA256)
        #expect(verified.type == nil)
    }

    @Test("RFC 7515 Appendix A.3: the published private key is the published public key")
    func rfc7515Key() throws {
        let signer = try DictatedES256Signer(rawScalar: try Base64URL.decode(JOSEVectors.rfc7515D))
        #expect(signer.publicKey == (try JOSEVectors.rfc7515Record()))
    }

    @Test("An ES256 token signed by OpenSSL under a kid its counterparty assigned verifies")
    func openSSLES256() throws {
        let file = try JOSEVectors.openSSL().p256
        let record = try PublicKeyRecord(algorithm: .ecdsaP256SHA256, encodedPublicKey: try Support.hexData(file.x963Hex))
        #expect(record.keyID.rawValue == file.keyID)
        let verifier = try JWSVerifier(keyRing: KeyRing([record]), dictatedKeyIdentifiers: [file.dictatedKeyIdentifier: record.keyID])
        let verified = try verifier.verify(file.withDictatedKeyID, expectedType: JOSESupport.expected(file.withDictatedKeyID), policy: try JOSESupport.es256Policy(), now: Support.now)
        #expect(String(decoding: verified.payload, as: UTF8.self) == #"{"iss":"DEF123GHIJ","iat":1437179036}"#)
        #expect(verified.keyIdentifier == "ABC123DEFG")
        #expect(verified.key.record == record)

        // Without the mapping the verifier has no idea whose "ABC123DEFG" that is.
        #expect(throws: SigningError.unknownKeyIdentifier) {
            try JOSESupport.verifier([record]).verify(file.withDictatedKeyID, expectedType: JOSESupport.expected(file.withDictatedKeyID), policy: try JOSESupport.es256Policy(), now: Support.now)
        }
    }

    // MARK: ML-DSA (RFC 9964)

    static func verifier(_ record: PublicKeyRecord, kid: String? = nil, support: PlatformSupport) throws -> JWSVerifier {
        try JWSVerifier(
            keyRing: KeyRing([record]),
            dictatedKeyIdentifiers: kid.map { [$0: record.keyID] } ?? [:],
            acceptingTokensWithoutKeyIdentifier: false,
            support: support
        )
    }

    @Test("RFC 9964 Appendix A.1: the published ML-DSA JWS verifies with the published key",
          .enabled(if: Support.hasMLDSA), arguments: [SignatureAlgorithm.mldsa87, .mldsa65], Support.mldsaPaths)
    func rfc9964(algorithm: SignatureAlgorithm, support: PlatformSupport) throws {
        let example = try JOSEVectors.rfc9964(algorithm)
        let publicKey = try Base64URL.decode(example.pub)
        let record = try PublicKeyRecord(
            keyID: KeyID.derived(algorithm: algorithm, encodedPublicKey: publicKey), publicKey: publicKey
        )
        let policy = try VerificationPolicy(allowed: [.mldsa87, .mldsa65])
        let verified = try Self.verifier(record, kid: example.kid, support: support).verify(example.jws, expectedType: JOSESupport.expected(example.jws), policy: policy, now: Support.now)
        #expect(String(decoding: verified.payload, as: UTF8.self) == "It\u{2019}s a dangerous business, Frodo, going out your door.")
        #expect(verified.algorithm == algorithm)
        #expect(verified.keyIdentifier == example.kid)
        #expect(verified.key.thumbprint(.sha256) == example.kid)

        var parts = JOSESupport.parts(example.jws)
        parts[1] = JOSESupport.segment("It\u{2019}s a dangerous business, Frodo, going out your door!")
        #expect(throws: SigningError.invalidSignature) {
            try Self.verifier(record, kid: example.kid, support: support)
                .verify(parts.joined(separator: "."), expectedType: JOSESupport.expected(parts.joined(separator: ".")), policy: policy, now: Support.now)
        }
    }

    @Test("RFC 9964 Appendix A.1: the ML-DSA-87 key is the one the all-zero seed gives",
          .enabled(if: Support.hasMLDSA), arguments: Support.mldsaPaths)
    func rfc9964Seed(support: PlatformSupport) throws {
        let example = try JOSEVectors.rfc9964(.mldsa87)
        let signer = try MLDSA87Signer(seed: try Support.hexData(example.seedHex), support: support)
        #expect(signer.publicKey.publicKey == (try Base64URL.decode(example.pub)))
    }

    @Test("An ML-DSA-87 token signed by OpenSSL with no context string, whose kid is the derived key ID, verifies",
          .enabled(if: Support.hasMLDSA), arguments: Support.mldsaPaths)
    func openSSLMLDSA87(support: PlatformSupport) throws {
        let file = try JOSEVectors.openSSL().mldsa87
        let signer = try MLDSA87Signer(seed: try Support.hexData(file.seedHex), support: support)
        #expect(signer.keyID.rawValue == file.keyID)
        let verified = try Self.verifier(signer.publicKey, support: support).verify(file.withKeyID, expectedType: JOSESupport.expected(file.withKeyID), policy: .postQuantumOnly, now: Support.now)
        #expect(String(decoding: verified.payload, as: UTF8.self) == #"{"iss":"joe","exp":1300819380}"#)
        #expect(verified.keyIdentifier == file.keyID)
    }

    @Test("Where ML-DSA is unavailable an ML-DSA token is refused as unavailable, and nothing is substituted")
    func mldsaUnavailable() throws {
        let example = try JOSEVectors.rfc9964(.mldsa87)
        let publicKey = try Base64URL.decode(example.pub)
        let record = try PublicKeyRecord(
            keyID: KeyID.derived(algorithm: .mldsa87, encodedPublicKey: publicKey), publicKey: publicKey
        )
        #expect(throws: SigningError.algorithmUnavailableOnThisPlatform(.mldsa87)) {
            try Self.verifier(record, kid: example.kid, support: .unavailable).verify(example.jws, expectedType: JOSESupport.expected(example.jws), policy: .postQuantumOnly, now: Support.now)
        }
    }
}
