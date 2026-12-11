import Foundation
import Testing
import SwiftSigning
@testable import SwiftSigningCrypto

/// A JWS has no context label: `typ` is the only thing that tells a DPoP proof from a request
/// object, and the signature covers it. Expected values here come from RFC 7515 section 4.1.9,
/// RFC 9068 section 4, RFC 9449 section 4.2 and RFC 6838 section 4.2, not from this package's output.
@Suite("Compact JWS: the type the caller expects")
struct JWSTypeTests {
    static let policy = Support.bothUntilToday

    /// A token signed for real over a header whose `typ` member is written exactly as given
    /// (`nil` writes none), under the ES384 key and its derived key ID.
    static func token(typ: String?, signer: ECDSAP384Signer? = nil) throws -> String {
        let signer = try signer ?? JOSESupport.es384Signer()
        let member = typ.map { ",\"typ\":\($0)" } ?? ""
        return try JOSESupport.token(header: "{\"alg\":\"ES384\"\(member),\"kid\":\"\(signer.keyID.rawValue)\"}", signer: signer)
    }

    static func verify(
        _ token: String,
        expecting expected: JWSTypeRequirement,
        policy: VerificationPolicy = policy
    ) throws -> VerifiedJWS {
        try JOSESupport.verifier([JOSESupport.es384Signer().publicKey])
            .verify(token, expectedType: expected, policy: policy, now: Support.now)
    }

    // MARK: 1 and 2: a wrong or missing type

    @Test("A token of another type is refused after its signature verified; the control passes")
    func wrongTypeRefused() throws {
        let token = try Self.token(typ: "\"dpop+jwt\"")
        let verified = try Self.verify(token, expecting: "dpop+jwt")
        #expect(verified.type == "dpop+jwt")
        #expect(throws: SigningError.unexpectedType) { try Self.verify(token, expecting: "oauth-authz-req+jwt") }
    }

    @Test("A token with no type is refused unless none is expected; a typed one is refused when none is")
    func missingTypeRefused() throws {
        let bare = try Self.token(typ: nil)
        let typed = try Self.token(typ: "\"dpop+jwt\"")
        #expect(throws: SigningError.unexpectedType) { try Self.verify(bare, expecting: "dpop+jwt") }
        #expect(throws: Never.self) { try Self.verify(bare, expecting: .untyped) }
        #expect(throws: SigningError.unexpectedType) { try Self.verify(typed, expecting: .untyped) }
    }

    @Test("The embedded-key entry point checks the type the same way")
    func embeddedKeyChecksType() throws {
        let signer = try JOSESupport.es384Signer()
        let typed = try signer.compactJWS(payload: Data("{}".utf8), type: "dpop+jwt", key: .embeddedPublicKey)
        let bare = try signer.compactJWS(payload: Data("{}".utf8), type: nil, key: .embeddedPublicKey)
        #expect(throws: Never.self) {
            try JWSVerifier.verifyWithEmbeddedKey(typed, expectedType: "dpop+jwt", policy: Self.policy, now: Support.now)
        }
        #expect(throws: SigningError.unexpectedType) {
            try JWSVerifier.verifyWithEmbeddedKey(typed, expectedType: "oauth-authz-req+jwt", policy: Self.policy, now: Support.now)
        }
        #expect(throws: SigningError.unexpectedType) {
            try JWSVerifier.verifyWithEmbeddedKey(bare, expectedType: "dpop+jwt", policy: Self.policy, now: Support.now)
        }
        #expect(throws: Never.self) {
            try JWSVerifier.verifyWithEmbeddedKey(bare, expectedType: .untyped, policy: Self.policy, now: Support.now)
        }
        #expect(throws: SigningError.unexpectedType) {
            try JWSVerifier.verifyWithEmbeddedKey(typed, expectedType: .untyped, policy: Self.policy, now: Support.now)
        }
    }

    // MARK: 3: every refusal is the type's, on every algorithm

    /// A header `typ` member (JSON text) and whether it is representable and equal to `dpop+jwt`.
    static let headerValues: [String] = [
        "\"oauth-authz-req+jwt\"", "\"\"", "\"dpop+jwt;a=b\"", "\"a/b/c\"", "\"dpop+jwt \"", "\"application/\"",
        "\"\u{0434}\u{0440}op+jwt\"",   // Cyrillic lookalikes of "dp"
        "\"text/dpop+jwt\"", "\"/dpop+jwt\"", "\"dpop+jwt/\"", "null", "7",
    ]

    @Test("Every wrong type is unexpectedType, never invalidSignature, on ES384", arguments: JWSTypeTests.headerValues)
    func wrongTypesES384(member: String) throws {
        // A non-string `typ` is a malformed header, which is its own earlier refusal.
        let token = try Self.token(typ: member)
        if member == "null" || member == "7" {
            #expect(throws: SigningError.malformedJWS) { try Self.verify(token, expecting: "dpop+jwt") }
        } else {
            #expect(throws: SigningError.unexpectedType) { try Self.verify(token, expecting: "dpop+jwt") }
        }
    }

    @Test("Every wrong type is unexpectedType on ES256 under a dictated kid")
    func wrongTypesES256() throws {
        let signer = try JOSESupport.es256Signer()
        let verifier = try JWSVerifier(keyRing: KeyRing([signer.publicKey]), dictatedKeyIdentifiers: ["ABC123DEFG": signer.keyID])
        let policy = try JOSESupport.es256Policy()
        for member in Self.headerValues where member != "null" && member != "7" {
            let token = try JOSESupport.token(header: "{\"alg\":\"ES256\",\"typ\":\(member),\"kid\":\"ABC123DEFG\"}", signer: signer)
            #expect(throws: SigningError.unexpectedType) {
                try verifier.verify(token, expectedType: "dpop+jwt", policy: policy, now: Support.now)
            }
        }
        let good = try signer.compactJWS(payload: Data("{}".utf8), type: "dpop+jwt", key: .dictated("ABC123DEFG"))
        #expect(throws: Never.self) { try verifier.verify(good, expectedType: "dpop+jwt", policy: policy, now: Support.now) }
        let bare = try signer.compactJWS(payload: Data("{}".utf8), type: nil, key: .dictated("ABC123DEFG"))
        #expect(throws: SigningError.unexpectedType) { try verifier.verify(bare, expectedType: "dpop+jwt", policy: policy, now: Support.now) }
        #expect(throws: Never.self) { try verifier.verify(bare, expectedType: .untyped, policy: policy, now: Support.now) }
    }

    @Test("Every wrong type is unexpectedType on ML-DSA-87, where the platform has it")
    func wrongTypesMLDSA() throws {
        guard Support.hasMLDSA else { return }
        let signer = try MLDSA87Signer(seed: Vectors.mldsaSeed)
        let verifier = try JWSVerifier(keyRing: KeyRing([signer.publicKey]))
        let token = try signer.compactJWS(payload: Data("{}".utf8), type: "dpop+jwt", key: .derivedKeyID)
        #expect(throws: Never.self) { try verifier.verify(token, expectedType: "dpop+jwt", policy: .postQuantumOnly, now: Support.now) }
        #expect(throws: SigningError.unexpectedType) {
            try verifier.verify(token, expectedType: "oauth-authz-req+jwt", policy: .postQuantumOnly, now: Support.now)
        }
        #expect(throws: SigningError.unexpectedType) { try verifier.verify(token, expectedType: .untyped, policy: .postQuantumOnly, now: Support.now) }
    }

    // MARK: 4: the order of refusals

    @Test("A token that fails two checks reports the earlier one: the type is judged after the signature")
    func orderOfRefusals() throws {
        let signer = try JOSESupport.es384Signer()
        let wrongType = try Self.token(typ: "\"other+jwt\"")

        // Bad signature and wrong type: the signature.
        let forged = JOSESupport.replacingSignature(of: wrongType, with: Data(repeating: 1, count: 96))
        #expect(throws: SigningError.invalidSignature) { try Self.verify(forged, expecting: "dpop+jwt") }

        // An algorithm the policy forbids and wrong type: the policy.
        #expect(throws: SigningError.algorithmNotAllowed(.ecdsaP384SHA384)) {
            try Self.verify(wrongType, expecting: "dpop+jwt", policy: .postQuantumOnly)
        }

        // An unknown key and wrong type: the key.
        let stranger = try ECDSAP384Signer(rawScalar: Data((2...49).map { UInt8($0) })).publicKey
        #expect(stranger.keyID != signer.keyID)
        let verifier = try JWSVerifier(keyRing: KeyRing([stranger]))
        #expect(throws: SigningError.unknownKey(signer.keyID)) {
            try verifier.verify(wrongType, expectedType: "dpop+jwt", policy: Self.policy, now: Support.now)
        }
    }

    // MARK: 5: the migration set

    static let migrating = JWSTypeRequirement([JWSType("oauth-authz-req+jwt"), .jwt], orUntyped: true)

    @Test("swift-oauth's earlier tokens, a JWT type and no type, verify under the migration set")
    func migrationAccepts() throws {
        let verifier = try JOSESupport.verifier([JOSEVectors.oauthRecord()], withoutKeyIdentifier: true)
        let typed = try verifier.verify(JOSEVectors.oauthJWS, expectedType: Self.migrating, policy: Self.policy, now: Support.now)
        #expect(typed.type == "JWT")
        let strict = JWSTypeRequirement([JWSType("oauth-authz-req+jwt"), .jwt], orUntyped: false)
        #expect(throws: Never.self) {
            try verifier.verify(JOSEVectors.oauthJWS, expectedType: strict, policy: Self.policy, now: Support.now)
        }
    }

    @Test("The migration set accepts no type only when told to, and never a proof")
    func migrationBoundaries() throws {
        let bare = try Self.token(typ: nil)
        #expect(throws: Never.self) { try Self.verify(bare, expecting: Self.migrating) }
        let closed = JWSTypeRequirement([JWSType("oauth-authz-req+jwt"), .jwt], orUntyped: false)
        #expect(throws: SigningError.unexpectedType) { try Self.verify(bare, expecting: closed) }
        let proof = try Self.token(typ: "\"dpop+jwt\"")
        #expect(throws: SigningError.unexpectedType) { try Self.verify(proof, expecting: Self.migrating) }
    }

    @Test("An empty set accepts nothing, and with orUntyped it is exactly .untyped")
    func emptySets() throws {
        let nothing = JWSTypeRequirement([], orUntyped: false)
        let onlyUntyped = JWSTypeRequirement([], orUntyped: true)
        #expect(onlyUntyped == .untyped)
        #expect(throws: SigningError.unexpectedType) { try Self.verify(try Self.token(typ: nil), expecting: nothing) }
        #expect(throws: SigningError.unexpectedType) { try Self.verify(try Self.token(typ: "\"dpop+jwt\""), expecting: nothing) }
    }

    // MARK: 6: normalisation

    @Test("dpop+jwt is accepted in every spelling RFC 7515 section 4.1.9 makes equal", arguments: [
        "\"dpop+jwt\"", "\"DPoP+JWT\"", "\"application/dpop+jwt\"", "\"Application/DPoP+JWT\"",
        #""dpop+jwt""#,   // the same text, escaped in the header's JSON
    ])
    func accepted(member: String) throws {
        #expect(throws: Never.self) { try Self.verify(try Self.token(typ: member), expecting: "dpop+jwt") }
    }

    @Test("dpop+jwt is refused for a different media type, or one it cannot compare", arguments: [
        "\"text/dpop+jwt\"", "\"dpop+jwt/\"", "\"/dpop+jwt\"", "\"a/dpop+jwt\"", "\"dpop+jwt;\"",
        "\"dpop+jwt;charset=utf-8\"", "\"\(String(repeating: "a", count: 128))\"",
    ])
    func refused(member: String) throws {
        #expect(throws: SigningError.unexpectedType) { try Self.verify(try Self.token(typ: member), expecting: "dpop+jwt") }
    }

    @Test("Spellings of one type are equal, and the normal form has application/ first")
    func equality() {
        #expect(JWSType("JWT") == JWSType("application/jwt"))
        #expect(JWSType("JWT") == .jwt)
        #expect(JWSType("dpop+jwt").mediaType == "application/dpop+jwt")
        #expect(JWSType("Text/Plain").mediaType == "text/plain")
        #expect(JWSType("dpop+jwt") != JWSType("at+jwt"))
    }

    @Test("RFC 9068's mixed-case access token type is the type at+jwt, and an ID token is not")
    func rfc9068() throws {
        // The example header in RFC 9068 section 2.2 is {"typ":"at+JWT","alg":"RS256","kid":"RjEwOwOA"}.
        // Its signature is RS256 and is not verifiable here; this signs the same type text with ES384.
        #expect(throws: Never.self) { try Self.verify(try Self.token(typ: "\"at+JWT\""), expecting: "at+jwt") }
        #expect(throws: Never.self) { try Self.verify(try Self.token(typ: "\"application/at+jwt\""), expecting: "at+jwt") }
        #expect(throws: SigningError.unexpectedType) { try Self.verify(try Self.token(typ: "\"id_token+jwt\""), expecting: "at+jwt") }
    }

    // MARK: 7: what this package writes verifies

    @Test("Each type the package is used to write verifies under the same string", arguments: ["JWT", "dpop+jwt", "example+jwt"])
    func roundTrip(type: String) throws {
        let signer = try JOSESupport.es384Signer()
        let token = try signer.compactJWS(payload: Data("{}".utf8), type: type, key: .derivedKeyID)
        #expect(throws: Never.self) { try Self.verify(token, expecting: .exactly(JWSType(type))) }
    }

    // MARK: 8: an expectation that cannot be represented fails closed

    @Test("An unrepresentable type has no media type, equals other such values, and matches no token", arguments: ["a;b", "", "\u{E9}"])
    func unrepresentable(text: String) throws {
        let value = JWSType(text)
        #expect(value.mediaType == nil)
        #expect(value == JWSType("a;b"))
        let requirement = JWSTypeRequirement.exactly(value)
        #expect(throws: SigningError.unexpectedType) { try Self.verify(try Self.token(typ: nil), expecting: requirement) }
        for member in ["\"dpop+jwt\"", "\"\"", "\"a;b\"", "\"\u{E9}\""] {
            #expect(throws: SigningError.unexpectedType) { try Self.verify(try Self.token(typ: member), expecting: requirement) }
        }
    }

    @Test("A name over 127 characters is unrepresentable, and 127 is not")
    func lengthBound() {
        #expect(JWSType(String(repeating: "a", count: 127)).mediaType == "application/" + String(repeating: "a", count: 127))
        #expect(JWSType(String(repeating: "a", count: 128)).mediaType == nil)
        #expect(JWSType("a/" + String(repeating: "b", count: 127)).mediaType == "a/" + String(repeating: "b", count: 127))
        #expect(JWSType("a/" + String(repeating: "b", count: 128)).mediaType == nil)
        #expect(JWSType("-a").mediaType == nil)   // RFC 6838: the first character is a letter or digit
        #expect(JWSType("a b").mediaType == nil)
    }
}
