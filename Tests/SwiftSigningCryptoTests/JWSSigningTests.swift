import Foundation
import Testing
import SwiftSigning
@testable import SwiftSigningCrypto

@Suite("Compact JWS: what this package writes")
struct JWSSigningTests {
    static let payload = Data(#"{"iss":"joe","exp":1300819380}"#.utf8)

    // MARK: Golden headers: the exact bytes, since they are what is signed

    @Test("By default the header is alg then kid, and the kid is the derived key ID")
    func defaultHeader() throws {
        let signer = try JOSESupport.es384Signer()
        let token = try signer.compactJWS(payload: Self.payload)
        #expect(try JOSESupport.header(of: token) == #"{"alg":"ES384","kid":"es384:\#(Vectors.p384PublicKeyDigestHex)"}"#)
        #expect(JOSESupport.parts(token).count == 3)
        #expect(JOSESupport.parts(token)[1] == "eyJpc3MiOiJqb2UiLCJleHAiOjEzMDA4MTkzODB9")
        #expect(try JOSESupport.signature(of: token).count == 96)
    }

    @Test("With a type the header is alg, typ, kid")
    func typedHeader() throws {
        let token = try JOSESupport.es384Signer().compactJWS(payload: Self.payload, type: "JWT", key: .derivedKeyID)
        #expect(try JOSESupport.header(of: token) == #"{"alg":"ES384","typ":"JWT","kid":"es384:\#(Vectors.p384PublicKeyDigestHex)"}"#)
    }

    @Test("A kid a counterparty dictates is written as given")
    func dictatedHeader() throws {
        let token = try JOSESupport.es256Signer().compactJWS(payload: Self.payload, type: nil, key: .dictated("ABC123DEFG"))
        #expect(try JOSESupport.header(of: token) == #"{"alg":"ES256","kid":"ABC123DEFG"}"#)
        #expect(JOSESupport.parts(token).first == "eyJhbGciOiJFUzI1NiIsImtpZCI6IkFCQzEyM0RFRkcifQ")
        #expect(try JOSESupport.signature(of: token).count == 64)
    }

    @Test("An embedded key is the canonical JWK, last, with no kid")
    func embeddedKeyHeader() throws {
        let signer = try JOSESupport.es384Signer()
        let token = try signer.compactJWS(payload: Self.payload, type: "dpop+jwt", key: .embeddedPublicKey)
        let jwk = try JSONWebKey(signer.publicKey).canonicalJSON
        #expect(try JOSESupport.header(of: token) == #"{"alg":"ES384","typ":"dpop+jwt","jwk":\#(jwk)}"#)
        #expect(jwk.hasPrefix(#"{"crv":"P-384","kty":"EC","x":""#))
    }

    @Test("The payload is carried byte for byte, whatever it is", arguments: [
        Data(), Data([0x00, 0xFF, 0x7B]), Data("{\"a\":\r\n 1}".utf8),
    ])
    func payloadIsVerbatim(payload: Data) throws {
        let signer = try JOSESupport.es384Signer()
        let token = try signer.compactJWS(payload: payload)
        #expect(JOSESupport.parts(token)[1] == Base64URL.encode(payload))
        let verified = try JOSESupport.verifier([signer.publicKey]).verify(token, expectedType: JOSESupport.expected(token), policy: Support.bothUntilToday, now: Support.now)
        #expect(verified.payload == payload)
        // Byte sequences that are not `Data` are accepted as they are.
        #expect(JOSESupport.parts(try signer.compactJWS(payload: Array(payload)))[1] == Base64URL.encode(payload))
    }

    @Test("A kid or a type that would need escaping in JSON is refused, not escaped", arguments: [
        "", "a\"b", "a\\b", "line\nbreak", "caf\u{e9}", String(repeating: "k", count: 257),
    ])
    func unwritableText(text: String) throws {
        let signer = try JOSESupport.es384Signer()
        #expect(throws: SigningError.malformedJWS) {
            try signer.compactJWS(payload: Self.payload, type: nil, key: .dictated(text))
        }
        #expect(throws: SigningError.malformedJWS) {
            try signer.compactJWS(payload: Self.payload, type: text, key: .derivedKeyID)
        }
    }

    // MARK: Round trips

    @Test("ES384: sign, then verify by kid")
    func es384RoundTrip() throws {
        let signer = try JOSESupport.es384Signer()
        let token = try signer.compactJWS(payload: Self.payload, type: "JWT", key: .derivedKeyID)
        let verified = try JOSESupport.verifier([signer.publicKey]).verify(token, expectedType: JOSESupport.expected(token), policy: Support.bothUntilToday, now: Support.now)
        #expect(verified == VerifiedJWS(
            payload: Self.payload, algorithm: .ecdsaP384SHA384, type: "JWT",
            keyIdentifier: signer.keyID.rawValue, key: try JSONWebKey(signer.publicKey)
        ))
    }

    @Test("ES384: a proof carrying its own key verifies, and names the key that signed it")
    func es384EmbeddedRoundTrip() throws {
        let signer = try ECDSAP384Signer.generate()
        let token = try signer.compactJWS(payload: Self.payload, type: "dpop+jwt", key: .embeddedPublicKey)
        let verified = try JWSVerifier.verifyWithEmbeddedKey(token, expectedType: JOSESupport.expected(token), policy: Support.bothUntilToday, now: Support.now)
        #expect(verified.key.record == signer.publicKey)
        #expect(verified.type == "dpop+jwt")
        #expect(verified.keyIdentifier == nil)
    }

    @Test("ES256: sign under a dictated kid, then verify through the mapping")
    func es256RoundTrip() throws {
        let signer = try JOSESupport.es256Signer()
        let token = try signer.compactJWS(payload: Self.payload, type: nil, key: .dictated("ABC123DEFG"))
        let verifier = try JWSVerifier(keyRing: KeyRing([signer.publicKey]), dictatedKeyIdentifiers: ["ABC123DEFG": signer.keyID])
        let verified = try verifier.verify(token, expectedType: JOSESupport.expected(token), policy: try JOSESupport.es256Policy(), now: Support.now)
        #expect(verified.payload == Self.payload)
        #expect(verified.algorithm == .ecdsaP256SHA256)
    }

    @Test("ML-DSA-87: sign with no context string, then verify; the signature is 4,627 bytes",
          .enabled(if: Support.hasMLDSA), arguments: Support.mldsaPaths)
    func mldsaRoundTrip(support: PlatformSupport) throws {
        let signer = try MLDSA87Signer(seed: Vectors.mldsaSeed, support: support)
        let token = try signer.compactJWS(payload: Self.payload)
        #expect(try JOSESupport.header(of: token) == #"{"alg":"ML-DSA-87","kid":"mldsa87:\#(Vectors.mldsa87PublicKeyDigestHex)"}"#)
        #expect(try JOSESupport.signature(of: token).count == 4_627)
        let verifier = try JWSKnownAnswerTests.verifier(signer.publicKey, support: support)
        #expect(try verifier.verify(token, expectedType: JOSESupport.expected(token), policy: .postQuantumOnly, now: Support.now).payload == Self.payload)

        let embedded = try signer.compactJWS(payload: Self.payload, type: "dpop+jwt", key: .embeddedPublicKey)
        #expect(try JOSESupport.header(of: embedded).hasPrefix(#"{"alg":"ML-DSA-87","typ":"dpop+jwt","jwk":{"alg":"ML-DSA-87","kty":"AKP","pub":""#))
        let verified = try JWSVerifier.verifyWithEmbeddedKey(embedded, expectedType: JOSESupport.expected(embedded), policy: .postQuantumOnly, now: Support.now, support: support)
        #expect(verified.key.record == signer.publicKey)
        #expect(embedded.utf8.count <= JWSVerifier.maximumTokenLength)
    }

    @Test("ML-DSA: where both implementations exist, a token signed by one verifies under the other",
          .enabled(if: Support.hasNative && Support.hasBackport),
          arguments: [(PlatformSupport.native, PlatformSupport.backported), (.backported, .native)])
    func mldsaAcrossImplementations(pair: (signing: PlatformSupport, verifying: PlatformSupport)) throws {
        let signer = try MLDSA87Signer(seed: Vectors.mldsaSeed, support: pair.signing)
        let token = try signer.compactJWS(payload: Self.payload)
        let verifier = try JWSKnownAnswerTests.verifier(signer.publicKey, support: pair.verifying)
        #expect(throws: Never.self) { try verifier.verify(token, expectedType: JOSESupport.expected(token), policy: .postQuantumOnly, now: Support.now) }
    }

    // MARK: Two live keys

    @Test("Rotation: a ring with the old and the new key verifies both; after removal the old key is unknown")
    func rotation() throws {
        let old = try JOSESupport.es384Signer()
        let new = try ECDSAP384Signer.generate()
        let oldToken = try old.compactJWS(payload: Self.payload)
        let newToken = try new.compactJWS(payload: Self.payload)
        let during = try KeyRing([old.publicKey]).adding(new.publicKey)
        let both = try JWSVerifier(keyRing: during)
        #expect(try both.verify(oldToken, expectedType: JOSESupport.expected(oldToken), policy: Support.bothUntilToday, now: Support.now).key.record == old.publicKey)
        #expect(try both.verify(newToken, expectedType: JOSESupport.expected(newToken), policy: Support.bothUntilToday, now: Support.now).key.record == new.publicKey)

        let after = try JWSVerifier(keyRing: during.removing(old.keyID))
        #expect(throws: SigningError.unknownKey(old.keyID)) {
            try after.verify(oldToken, expectedType: JOSESupport.expected(oldToken), policy: Support.bothUntilToday, now: Support.now)
        }
        #expect(throws: Never.self) { try after.verify(newToken, expectedType: JOSESupport.expected(newToken), policy: Support.bothUntilToday, now: Support.now) }
    }

    @Test("Moving from ES384 to ML-DSA-87 is a second key in the ring and a change of signer",
          .enabled(if: Support.hasMLDSA))
    func algorithmChange() throws {
        let old: any JWSSigner = try JOSESupport.es384Signer()
        let new: any JWSSigner = try MLDSA87Signer(seed: Vectors.mldsaSeed)
        let verifier = try JWSVerifier(keyRing: KeyRing([old.publicKey, new.publicKey]))
        for signer in [old, new] {
            let token = try signer.compactJWS(payload: Self.payload)
            #expect(try verifier.verify(token, expectedType: JOSESupport.expected(token), policy: Support.bothUntilToday, now: Support.now).key.record == signer.publicKey)
        }
        // The day after ES384's removal date only the new key's tokens verify.
        let nextDay = Support.now.addingTimeInterval(Support.secondsPerDay)
        #expect(throws: SigningError.interimAlgorithmExpired(.ecdsaP384SHA384)) {
            try verifier.verify(try old.compactJWS(payload: Self.payload), expectedType: JOSESupport.expected(try old.compactJWS(payload: Self.payload)), policy: Support.bothUntilToday, now: nextDay)
        }
        #expect(throws: Never.self) {
            try verifier.verify(try new.compactJWS(payload: Self.payload), expectedType: JOSESupport.expected(try new.compactJWS(payload: Self.payload)), policy: Support.bothUntilToday, now: nextDay)
        }
    }

    // MARK: Construction

    @Test("A verifier refuses a record whose ID is not the digest of its key, as the seam's verifier does")
    func idMustBeDerived() throws {
        let record = try PublicKeyRecord(
            keyID: KeyID(algorithm: .ecdsaP384SHA384, publicKeyDigest: Data(repeating: 7, count: 48)),
            publicKey: try Vectors.data(Vectors.p384PublicKeyX963Base64)
        )
        #expect(throws: SigningError.keyMaterial("the key ID is not the digest of the public key")) {
            try JWSVerifier(keyRing: KeyRing([record]))
        }
    }

    @Test("A dictated kid must name a key the ring holds")
    func dictatedMustBeHeld() throws {
        let held = try JOSESupport.es256Signer().publicKey
        let other = try JOSESupport.es384Signer().keyID
        #expect(throws: SigningError.unknownKey(other)) {
            try JWSVerifier(keyRing: KeyRing([held]), dictatedKeyIdentifiers: ["ABC123DEFG": other])
        }
    }

    @Test("The bound on a token is 32,768 bytes, and the verifier's ring is the one it was given")
    func surface() throws {
        #expect(JWSVerifier.maximumTokenLength == 32_768)
        let ring = try KeyRing([try JOSESupport.es384Signer().publicKey])
        #expect(try JWSVerifier(keyRing: ring).keyRing == ring)
    }

    @Test("JOSE is the empty ML-DSA context string, as COSE is")
    func joseContext() {
        #expect(StandardFormatMLDSAVerifier.Format.jose.context == Data())
        #expect(StandardFormatMLDSAVerifier.Format.jose.description == "JOSE")
    }
}
