import Foundation
import Testing
import SwiftSigning
@testable import SwiftSigningCrypto

/// Every refusal, each with its own error. Where a header is the fault, the token is signed for
/// real over that header, so that the refusal cannot be a failed signature in disguise.
@Suite("Compact JWS: what is refused")
struct JWSRefusalTests {
    static let policy = Support.bothUntilToday

    static func signer() throws -> ECDSAP384Signer { try JOSESupport.es384Signer() }

    static func verify(
        _ token: String,
        keys: [PublicKeyRecord]? = nil,
        policy: VerificationPolicy = policy,
        now: Date = Support.now
    ) throws {
        _ = try JOSESupport.verifier(try keys ?? [signer().publicKey]).verify(token, expectedType: JOSESupport.expected(token), policy: policy, now: now)
    }

    static func header(_ members: String) throws -> String {
        "{\(members),\"kid\":\"\(try signer().keyID.rawValue)\"}"
    }

    @Test("The control: the header these tests vary verifies when nothing is wrong with it")
    func control() throws {
        let token = try JOSESupport.token(header: try Self.header(#""alg":"ES384""#), signer: try Self.signer())
        #expect(throws: Never.self) { try Self.verify(token) }
    }

    // MARK: The algorithm

    @Test("An alg this package cannot name is refused, whatever is in the signature", arguments: [
        "none", "None", "NONE", "HS384", "HS256", "RS256", "ES512", "EdDSA", "ML-DSA-44", "es384", "ES384 ", "",
    ])
    func unrecognizedAlgorithm(name: String) throws {
        let signed = try JOSESupport.token(header: try Self.header("\"alg\":\"\(name)\""), signer: try Self.signer())
        #expect(throws: SigningError.unrecognizedAlgorithm) { try Self.verify(signed) }
        let unsigned = JOSESupport.parts(signed).prefix(2).joined(separator: ".") + "."
        #expect(throws: SigningError.unrecognizedAlgorithm) { try Self.verify(unsigned) }
    }

    @Test("A header with no alg names no algorithm")
    func missingAlgorithm() throws {
        let token = try JOSESupport.token(header: #"{"kid":"\#(try Self.signer().keyID.rawValue)"}"#, signer: try Self.signer())
        #expect(throws: SigningError.unrecognizedAlgorithm) { try Self.verify(token) }
    }

    @Test("HS384 over the public key as the secret, the algorithm-confusion forgery, is not an algorithm here")
    func algorithmConfusion() throws {
        // The forger cannot be simulated further than this without an HMAC: the point is that the
        // verifier never reaches a code path in which the public key is a secret.
        let signer = try Self.signer()
        let input = JOSESupport.segment(try Self.header(#""alg":"HS384""#)) + "." + JOSESupport.segment("{}")
        let forged = input + "." + Base64URL.encode(signer.publicKey.publicKey.prefix(48))
        #expect(throws: SigningError.unrecognizedAlgorithm) { try Self.verify(forged) }
    }

    @Test("An algorithm the policy does not allow is refused before any key is looked at")
    func notAllowed() throws {
        let token = try Self.signer().compactJWS(payload: Data("{}".utf8))
        #expect(throws: SigningError.algorithmNotAllowed(.ecdsaP384SHA384)) {
            try Self.verify(token, policy: .postQuantumOnly)
        }
        // Even with no key that could verify it.
        #expect(throws: SigningError.algorithmNotAllowed(.ecdsaP384SHA384)) {
            try Self.verify(token, keys: [], policy: .postQuantumOnly)
        }
    }

    @Test("An interim algorithm verifies through its removal date and not the day after")
    func interimExpired() throws {
        let token = try Self.signer().compactJWS(payload: Data("{}".utf8))
        #expect(throws: Never.self) { try Self.verify(token, now: Support.now.addingTimeInterval(86_399)) }
        #expect(throws: SigningError.interimAlgorithmExpired(.ecdsaP384SHA384)) {
            try Self.verify(token, now: Support.now.addingTimeInterval(Support.secondsPerDay))
        }
    }

    @Test("ES256 presented to an ES384 key: refused by the policy, and as a mismatch where the policy allows both")
    func es256ToAnES384Key() throws {
        let signer = try Self.signer()
        let token = try JOSESupport.token(header: try Self.header(#""alg":"ES256""#), signer: signer)
        #expect(throws: SigningError.algorithmNotAllowed(.ecdsaP256SHA256)) { try Self.verify(token) }
        #expect(throws: SigningError.algorithmKeyMismatch) {
            try Self.verify(token, policy: try JOSESupport.bothCurvesPolicy())
        }
        // A genuine ES256 signature under the ES384 key's kid fares no better.
        let p256 = try JOSESupport.es256Signer()
        let genuine = try JOSESupport.token(header: try Self.header(#""alg":"ES256""#), signer: p256)
        #expect(throws: SigningError.algorithmKeyMismatch) {
            try Self.verify(genuine, keys: [signer.publicKey, p256.publicKey], policy: try JOSESupport.bothCurvesPolicy())
        }
    }

    @Test("A PS384 token can be named and has no verifier")
    func rsaIsNotImplemented() throws {
        let placeholder = Data(repeating: 1, count: 422)
        let record = try PublicKeyRecord(
            keyID: KeyID.derived(algorithm: .rsaPSS3072SHA384, encodedPublicKey: placeholder), publicKey: placeholder
        )
        let token = try JOSESupport.token(header: #"{"alg":"PS384","kid":"\#(record.keyID.rawValue)"}"#, signer: try Self.signer())
        let policy = try VerificationPolicy(allowed: [.rsaPSS3072SHA384], interimUntil: [.rsaPSS3072SHA384: Support.now])
        #expect(throws: SigningError.algorithmNotImplemented(.rsaPSS3072SHA384)) {
            try Self.verify(token, keys: [record], policy: policy)
        }
    }

    // MARK: The key

    @Test("A kid that is a key ID the ring does not hold is an unknown key")
    func unknownKey() throws {
        let stranger = try ECDSAP384Signer.generate()
        let token = try stranger.compactJWS(payload: Data("{}".utf8))
        #expect(throws: SigningError.unknownKey(stranger.keyID)) { try Self.verify(token) }
    }

    @Test("A kid that is not a key ID, and that nobody mapped, identifies nothing", arguments: [
        "ABC123DEFG", "es384:abc", "1", "es384:" + String(repeating: "A", count: 96),
    ])
    func foreignKeyIdentifier(kid: String) throws {
        let token = try JOSESupport.token(header: #"{"alg":"ES384","kid":"\#(kid)"}"#, signer: try Self.signer())
        #expect(throws: SigningError.unknownKeyIdentifier) { try Self.verify(token) }
    }

    @Test("A kid that names a key of another algorithm is a mismatch, whichever way round",
          .enabled(if: Support.hasMLDSA))
    func keyOfAnotherAlgorithm() throws {
        let es384 = try Self.signer()
        let mldsa = try MLDSA87Signer(seed: Vectors.mldsaSeed)
        let keys = [es384.publicKey, mldsa.publicKey]
        // An ES384 signature that says its key is the ML-DSA one.
        let first = try JOSESupport.token(header: #"{"alg":"ES384","kid":"\#(mldsa.keyID.rawValue)"}"#, signer: es384)
        #expect(throws: SigningError.algorithmKeyMismatch) { try Self.verify(first, keys: keys) }
        // An ML-DSA header over the ES384 key.
        let second = try JOSESupport.token(header: #"{"alg":"ML-DSA-87","kid":"\#(es384.keyID.rawValue)"}"#, signer: es384)
        #expect(throws: SigningError.algorithmKeyMismatch) { try Self.verify(second, keys: keys) }
    }

    @Test("A key in the header is never trusted by a verifier that has a ring")
    func embeddedKeyIsIgnoredByTheRing() throws {
        let attacker = try ECDSAP384Signer.generate()
        let token = try attacker.compactJWS(payload: Data("{}".utf8), type: nil, key: .embeddedPublicKey)
        #expect(throws: SigningError.unknownKeyIdentifier) { try Self.verify(token) }
        let jwk = try JSONWebKey(attacker.publicKey).canonicalJSON
        let withVictimsKid = try JOSESupport.token(header: try Self.header("\"alg\":\"ES384\",\"jwk\":\(jwk)"), signer: attacker)
        #expect(throws: SigningError.invalidSignature) { try Self.verify(withVictimsKid) }
    }

    // MARK: The signature

    @Test("A DER-encoded ECDSA signature, which OpenSSL writes by default, is not a JWS signature")
    func derSignature() throws {
        let file = try JOSEVectors.openSSL().p384
        let record = try PublicKeyRecord(algorithm: .ecdsaP384SHA384, encodedPublicKey: try Support.hexData(file.x963Hex))
        #expect(throws: Never.self) { try Self.verify(file.withKeyID, keys: [record]) }
        #expect(try JOSESupport.signature(of: file.withKeyIDButDER).first == 0x30)
        #expect(throws: SigningError.invalidSignature) { try Self.verify(file.withKeyIDButDER, keys: [record]) }
    }

    @Test("An ES384 signature is exactly 96 bytes", arguments: [0, 1, 64, 95, 97, 132, 192])
    func signatureLength(count: Int) throws {
        let token = try Self.signer().compactJWS(payload: Data("{}".utf8))
        let real = try JOSESupport.signature(of: token)
        let resized = count <= real.count ? Data(real.prefix(count)) : real + Data(repeating: 0, count: count - real.count)
        #expect(throws: SigningError.invalidSignature) {
            try Self.verify(JOSESupport.replacingSignature(of: token, with: resized))
        }
    }

    @Test("A changed header, payload or signature does not verify")
    func altered() throws {
        let signer = try Self.signer()
        let token = try signer.compactJWS(payload: Data(#"{"a":1}"#.utf8), type: "JWT", key: .derivedKeyID)
        let parts = JOSESupport.parts(token)
        var signature = try JOSESupport.signature(of: token)
        signature[10] ^= 0x01
        #expect(throws: SigningError.invalidSignature) { try Self.verify(JOSESupport.replacingSignature(of: token, with: signature)) }
        let otherPayload = [parts[0], JOSESupport.segment(#"{"a":2}"#), parts[2]].joined(separator: ".")
        #expect(throws: SigningError.invalidSignature) { try Self.verify(otherPayload) }
        // The same members without the type: a different header, so a different signing input.
        let otherHeader = [JOSESupport.segment(try Self.header(#""alg":"ES384""#)), parts[1], parts[2]].joined(separator: ".")
        #expect(throws: SigningError.invalidSignature) { try Self.verify(otherHeader) }
    }

    @Test("The seam's own signatures and JWS signatures do not cross")
    func formatsDoNotCross() throws {
        let signer = try Self.signer()
        let payload = Data("{}".utf8)
        let token = try signer.compactJWS(payload: payload)
        let input = Data(JOSESupport.parts(token).prefix(2).joined(separator: ".").utf8)

        // A SignedValue over the signing input is over `length || label || input`: not a JWS signature.
        let value = try signer.sign(input, context: try Support.context())
        #expect(throws: SigningError.invalidSignature) {
            try Self.verify(JOSESupport.replacingSignature(of: token, with: value.signature))
        }
        // And a JWS signature, wrapped as a SignedValue, does not verify through the seam.
        let wrapped = SignedValue(algorithm: .ecdsaP384SHA384, keyID: signer.keyID, signature: try JOSESupport.signature(of: token))
        #expect(throws: SigningError.invalidSignature) {
            try Support.verifier([signer.publicKey]).verify(wrapped, of: input, context: try Support.context(),
                                                            policy: Self.policy, now: Support.now)
        }
    }

    @Test("ML-DSA: a signature made through the seam, which always has a context, is not a JWS signature",
          .enabled(if: Support.hasMLDSA))
    func mldsaFormatsDoNotCross() throws {
        let signer = try MLDSA87Signer(seed: Vectors.mldsaSeed)
        let token = try signer.compactJWS(payload: Data("{}".utf8))
        let input = Data(JOSESupport.parts(token).prefix(2).joined(separator: ".").utf8)
        let value = try signer.sign(input, context: try Support.context())
        #expect(throws: SigningError.invalidSignature) {
            try Self.verify(JOSESupport.replacingSignature(of: token, with: value.signature), keys: [signer.publicKey])
        }
        var short = try JOSESupport.signature(of: token)
        short.removeLast()
        #expect(throws: SigningError.invalidSignature) {
            try Self.verify(JOSESupport.replacingSignature(of: token, with: short), keys: [signer.publicKey])
        }
    }

    // MARK: The serialization

    @Test("Anything but three segments is not a compact JWS", arguments: [
        "", ".", "..", "a.b", "a.b.c.d", "....",
    ])
    func segmentCount(token: String) {
        #expect(throws: SigningError.malformedJWS) { try Self.verify(token) }
    }

    @Test("A fourth segment appended to a good token is refused")
    func fourthSegment() throws {
        let token = try Self.signer().compactJWS(payload: Data("{}".utf8))
        #expect(throws: SigningError.malformedJWS) { try Self.verify(token + ".") }
        #expect(throws: SigningError.malformedJWS) { try Self.verify(token + ".AAAA") }
    }

    @Test("Base64url that is not canonical is refused in every segment: padding, the standard alphabet, whitespace, loose bits")
    func nonCanonicalEncoding() throws {
        let signer = try Self.signer()
        // A payload of one byte and a header whose length leaves a remainder, so that every segment could carry padding.
        let token = try signer.compactJWS(payload: Data("{}".utf8))
        let parts = JOSESupport.parts(token)
        for index in 0..<3 {
            for suffix in ["=", "==", " ", "\n"] {
                var changed = parts
                changed[index] += suffix
                #expect(throws: SigningError.malformedJWS, "segment \(index), suffix \(suffix.debugDescription)") {
                    try Self.verify(changed.joined(separator: "."))
                }
            }
        }
        // The same signature bytes in the standard alphabet: find one that needs '-' or '_'.
        var standard: String?
        for attempt in 0..<64 where standard == nil {
            let candidate = try signer.compactJWS(payload: Data("{\"n\":\(attempt)}".utf8))
            if JOSESupport.parts(candidate)[2].contains(where: { $0 == "-" || $0 == "_" }) { standard = candidate }
        }
        let urlSafe = try #require(standard)
        #expect(throws: Never.self) { try Self.verify(urlSafe) }
        var changed = JOSESupport.parts(urlSafe)
        changed[2] = changed[2].replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
        #expect(throws: SigningError.malformedJWS) { try Self.verify(changed.joined(separator: ".")) }

        // "{}" is "e30"; "e31" decodes to the same byte with a loose bit set, so it is another spelling.
        #expect(parts[1] == "e30")
        #expect(throws: SigningError.malformedJWS) { try Self.verify([parts[0], "e31", parts[2]].joined(separator: ".")) }
    }

    @Test("A header that is not one JSON object is refused", arguments: [
        "[]", "\"ES384\"", "null", "123", "true", "", "{", "not json", "{\"alg\":\"ES384\"}{}", "[{\"alg\":\"ES384\"}]",
    ])
    func headerNotAnObject(header: String) throws {
        let token = try JOSESupport.token(header: header, signer: try Self.signer())
        #expect(throws: SigningError.malformedJWS) { try Self.verify(token) }
    }

    @Test("A header that is not UTF-8 is refused")
    func headerNotUTF8() throws {
        let signer = try Self.signer()
        let input = Base64URL.encode(Data([0x7B, 0xFF, 0x7D])) + "." + JOSESupport.segment("{}")
        let token = input + "." + Base64URL.encode(try signer.jwsSignature(over: Data(input.utf8)))
        #expect(throws: SigningError.malformedJWS) { try Self.verify(token) }
    }

    @Test("A header with a member twice is refused, even when both say the same and the signature is good", arguments: [
        #""alg":"ES384","alg":"ES384""#,
        #""alg":"none","alg":"ES384""#,
        #""alg":"ES384","alg":"none""#,
        #""alg":"ES384","alg":"none""#,
        #""alg":"ES384","kid":"ABC123DEFG""#,
        #""alg":"ES384","typ":"JWT","typ":"dpop+jwt""#,
    ])
    func duplicateMembers(members: String) throws {
        // `header` appends the kid, so the fifth case carries two of those.
        let token = try JOSESupport.token(header: try Self.header(members), signer: try Self.signer())
        #expect(throws: SigningError.malformedJWS) { try Self.verify(token) }
    }

    @Test("A header member of the wrong JSON type is refused", arguments: [
        #""alg":["ES384"]"#, #""alg":384"#, #""alg":null"#, #""alg":"ES384","typ":1"#, #""alg":"ES384","typ":null"#,
    ])
    func wrongMemberType(members: String) throws {
        let token = try JOSESupport.token(header: try Self.header(members), signer: try Self.signer())
        #expect(throws: SigningError.malformedJWS) { try Self.verify(token) }
    }

    @Test("A kid that is not a string is refused")
    func kidNotAString() throws {
        let token = try JOSESupport.token(header: #"{"alg":"ES384","kid":7}"#, signer: try Self.signer())
        #expect(throws: SigningError.malformedJWS) { try Self.verify(token) }
    }

    @Test("Any crit is refused: this package understands no critical extension", arguments: [
        #""crit":["exp"],"exp":1300819380"#,
        #""crit":["b64"],"b64":false"#,
        #""crit":[]"#,
        #""crit":["alg"]"#,
        #""crit":"exp""#,
        #""crit":null"#,
    ])
    func criticalHeader(members: String) throws {
        let token = try JOSESupport.token(header: try Self.header("\"alg\":\"ES384\",\(members)"), signer: try Self.signer())
        #expect(throws: SigningError.unsupportedCriticalHeader) { try Self.verify(token) }
    }

    @Test("Header parameters this package does not know, and that are not critical, are ignored")
    func unknownParametersAreIgnored() throws {
        let members = #""alg":"ES384","cty":"json","x5t":"abc","jku":"https://attacker.example/keys","nested":{"a":[1,2]}"#
        let token = try JOSESupport.token(header: try Self.header(members), signer: try Self.signer())
        #expect(throws: Never.self) { try Self.verify(token) }
    }

    @Test("A token longer than the bound is refused before it is parsed; one at the bound verifies")
    func oversized() throws {
        let signer = try Self.signer()
        // header 152 characters, signature 128, two dots: the payload makes up the rest.
        var atBound: String?
        for count in 24_300...24_500 where atBound == nil {
            let token = try signer.compactJWS(payload: Data(repeating: 0x20, count: count))
            if token.utf8.count == JWSVerifier.maximumTokenLength { atBound = token }
        }
        let token = try #require(atBound)
        #expect(throws: Never.self) { try Self.verify(token) }

        let over = try signer.compactJWS(payload: Data(repeating: 0x20, count: 24_600))
        #expect(over.utf8.count > JWSVerifier.maximumTokenLength)
        #expect(throws: SigningError.malformedJWS) { try Self.verify(over) }
        #expect(throws: SigningError.malformedJWS) {
            try JWSVerifier.verifyWithEmbeddedKey(over, expectedType: JOSESupport.expected(over), policy: Self.policy, now: Support.now)
        }
        #expect(throws: SigningError.malformedJWS) { try Self.verify(String(repeating: "A", count: 1_000_000)) }
    }

    // MARK: A key in the header

    @Test("A token with no key in its header cannot be verified against its own key")
    func noEmbeddedKey() throws {
        let token = try Self.signer().compactJWS(payload: Data("{}".utf8))
        #expect(throws: SigningError.unknownKeyIdentifier) {
            try JWSVerifier.verifyWithEmbeddedKey(token, expectedType: JOSESupport.expected(token), policy: Self.policy, now: Support.now)
        }
    }

    @Test("An embedded key is held to the policy, to its own algorithm and to the signature")
    func embeddedKeyChecks() throws {
        let signer = try Self.signer()
        let token = try signer.compactJWS(payload: Data("{}".utf8), type: "dpop+jwt", key: .embeddedPublicKey)
        #expect(throws: SigningError.algorithmNotAllowed(.ecdsaP384SHA384)) {
            try JWSVerifier.verifyWithEmbeddedKey(token, expectedType: JOSESupport.expected(token), policy: .postQuantumOnly, now: Support.now)
        }
        #expect(throws: SigningError.interimAlgorithmExpired(.ecdsaP384SHA384)) {
            try JWSVerifier.verifyWithEmbeddedKey(token, expectedType: JOSESupport.expected(token), policy: Self.policy, now: Support.now.addingTimeInterval(Support.secondsPerDay))
        }

        // The right key, with a signature by somebody else.
        let other = try ECDSAP384Signer.generate()
        let jwk = try JSONWebKey(signer.publicKey).canonicalJSON
        let forged = try JOSESupport.token(header: "{\"alg\":\"ES384\",\"typ\":\"dpop+jwt\",\"jwk\":\(jwk)}", signer: other)
        #expect(throws: SigningError.invalidSignature) {
            try JWSVerifier.verifyWithEmbeddedKey(forged, expectedType: JOSESupport.expected(forged), policy: Self.policy, now: Support.now)
        }

        // A P-256 key under an ES384 header, and a P-384 key under an ES256 header.
        let p256 = try JOSESupport.es256Signer()
        let p256JWK = try JSONWebKey(p256.publicKey).canonicalJSON
        let policy = try JOSESupport.bothCurvesPolicy()
        let mismatched = try JOSESupport.token(header: "{\"alg\":\"ES384\",\"jwk\":\(p256JWK)}", signer: p256)
        #expect(throws: SigningError.algorithmKeyMismatch) {
            try JWSVerifier.verifyWithEmbeddedKey(mismatched, expectedType: JOSESupport.expected(mismatched), policy: policy, now: Support.now)
        }
        let reverse = try JOSESupport.token(header: "{\"alg\":\"ES256\",\"jwk\":\(jwk)}", signer: signer)
        #expect(throws: SigningError.algorithmKeyMismatch) {
            try JWSVerifier.verifyWithEmbeddedKey(reverse, expectedType: JOSESupport.expected(reverse), policy: policy, now: Support.now)
        }
    }

    @Test("An embedded key that is not a public key is refused: a private part, a string, a wrong curve")
    func embeddedKeyMaterial() throws {
        let signer = try Self.signer()
        let jwk = try JSONWebKey(signer.publicKey).canonicalJSON
        let withPrivate = String(jwk.dropLast()) + ",\"d\":\"AA\"}"
        let token = try JOSESupport.token(header: "{\"alg\":\"ES384\",\"jwk\":\(withPrivate)}", signer: signer)
        #expect(throws: SigningError.keyMaterial("the JWK carries a private key")) {
            try JWSVerifier.verifyWithEmbeddedKey(token, expectedType: JOSESupport.expected(token), policy: Self.policy, now: Support.now)
        }
        for value in ["\"key\"", "[]", "null", "{}", #"{"kty":"EC","crv":"P-521","x":"AA","y":"AA"}"#] {
            let bad = try JOSESupport.token(header: "{\"alg\":\"ES384\",\"jwk\":\(value)}", signer: signer)
            #expect(throws: SigningError.keyMaterial("not a public key in JWK form"), "jwk \(value)") {
                try JWSVerifier.verifyWithEmbeddedKey(bad, expectedType: JOSESupport.expected(bad), policy: Self.policy, now: Support.now)
            }
        }
    }
}
