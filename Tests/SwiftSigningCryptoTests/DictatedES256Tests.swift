import Foundation
import Testing
import SwiftSigning
@testable import SwiftSigningCrypto

/// ES256 is in this package for one case: a counterparty that accepts nothing else. These tests
/// are the fence round it.
@Suite("ES256: fenced, for a counterparty that dictates it")
struct DictatedES256Tests {
    static let payload = Data(#"{"iss":"DEF123GHIJ","iat":1437179036}"#.utf8)

    static func token() throws -> String {
        try JOSESupport.es256Signer().compactJWS(payload: payload, type: nil, key: .dictated("ABC123DEFG"))
    }

    static func verifier() throws -> JWSVerifier {
        let signer = try JOSESupport.es256Signer()
        return try JWSVerifier(keyRing: KeyRing([signer.publicKey]), dictatedKeyIdentifiers: ["ABC123DEFG": signer.keyID])
    }

    @Test("A key from a raw scalar has the public key an independent implementation computes, and a derived ID")
    func key() throws {
        let signer = try DictatedES256Signer(rawScalar: try Base64URL.decode(JOSEVectors.rfc7515D))
        let point = Data([0x04]) + (try Base64URL.decode(JOSEVectors.rfc7515X)) + (try Base64URL.decode(JOSEVectors.rfc7515Y))
        #expect(signer.publicKey.publicKey == point)
        #expect(signer.publicKey.algorithm == .ecdsaP256SHA256)
        #expect(signer.keyID == (try KeyID.derived(algorithm: .ecdsaP256SHA256, encodedPublicKey: point)))
        #expect(signer.keyID.rawValue.hasPrefix("es256:"))
        #expect(signer.description == "DictatedES256Signer(\(signer.keyID.shortened))")
        #expect(signer.debugDescription == signer.description)
        #expect(!signer.description.contains(JOSEVectors.rfc7515D))
    }

    @Test("Scalars that are not a P-256 private key are refused", arguments: [
        Data(), Data(repeating: 1, count: 31), Data(repeating: 1, count: 33), Data(repeating: 1, count: 48),
        Data(repeating: 0, count: 32), Data(repeating: 0xFF, count: 32),
    ])
    func badScalar(scalar: Data) {
        #expect(throws: SigningError.keyMaterial("not a P-256 private scalar")) { try DictatedES256Signer(rawScalar: scalar) }
    }

    @Test("A PEM that is not a P-256 private key is refused", arguments: [
        "", "not a key", "-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----",
    ])
    func badPEM(pem: String) {
        #expect(throws: SigningError.keyMaterial("not a P-256 private key in PEM form")) {
            try DictatedES256Signer(pemRepresentation: pem)
        }
    }

    @Test("A PKCS#8 PEM, the form a provider issues a key in, loads to the same key as the raw scalar")
    func pem() throws {
        let signer = try DictatedES256Signer(pemRepresentation: try Self.rfc7515PEM())
        #expect(signer.publicKey == (try JOSEVectors.rfc7515Record()))
    }

    /// The private key RFC 7515 Appendix A.3 publishes, in the PKCS#8 layout OpenSSL writes for a
    /// P-256 key: a fixed prefix, the scalar, and the public point. Assembled here so that no
    /// private key in PEM form is stored in the repository; OpenSSL reads the result and derives
    /// the RFC's public key from it.
    static func rfc7515PEM() throws -> String {
        let prefix = try Support.hexData("308187020100301306072a8648ce3d020106082a8648ce3d030107046d306b0201010420")
        let publicPart = try Support.hexData("a14403420004")
        let der = prefix + (try Base64URL.decode(JOSEVectors.rfc7515D)) + publicPart
            + (try Base64URL.decode(JOSEVectors.rfc7515X)) + (try Base64URL.decode(JOSEVectors.rfc7515Y))
        let label = "PRIVATE KEY"
        let body = der.base64EncodedString(options: [.lineLength64Characters, .endLineWithLineFeed])
        return "-----BEGIN \(label)-----\n" + body + "\n-----END \(label)-----\n"
    }

    // MARK: The policy

    @Test("No preset policy contains ES256, so a preset never verifies it")
    func presets() throws {
        let token = try Self.token()
        for policy in [VerificationPolicy.postQuantumOnly, .postQuantum(acceptingES384Through: Support.now)] {
            #expect(!policy.allowed.contains(.ecdsaP256SHA256))
            #expect(throws: SigningError.algorithmNotAllowed(.ecdsaP256SHA256)) {
                try Self.verifier().verify(token, expectedType: JOSESupport.expected(token), policy: policy, now: Support.now)
            }
        }
    }

    @Test("ES256 is interim: a policy cannot allow it without a date")
    func needsADate() {
        #expect(SignatureAlgorithm.ecdsaP256SHA256.isInterim)
        #expect(throws: SigningError.interimAlgorithmRequiresRemovalDate(.ecdsaP256SHA256)) {
            try VerificationPolicy(allowed: [.ecdsaP256SHA256])
        }
        #expect(throws: SigningError.interimAlgorithmRequiresRemovalDate(.ecdsaP256SHA256)) {
            try VerificationPolicy(allowed: [.mldsa87, .ecdsaP256SHA256], interimUntil: [.ecdsaP384SHA384: Support.now])
        }
    }

    @Test("ES256 verifies through its date and is refused the day after")
    func afterItsDate() throws {
        let token = try Self.token()
        let policy = try JOSESupport.es256Policy()
        let lastSecond = JOSESupport.es256ReviewDate.addingTimeInterval(86_399)
        #expect(throws: Never.self) { try Self.verifier().verify(token, expectedType: JOSESupport.expected(token), policy: policy, now: lastSecond) }
        #expect(throws: SigningError.interimAlgorithmExpired(.ecdsaP256SHA256)) {
            try Self.verifier().verify(token, expectedType: JOSESupport.expected(token), policy: policy, now: lastSecond.addingTimeInterval(1))
        }
    }

    // MARK: Not through the seam

    @Test("There is no ES256 through the seam: a SignedValue that names it has no verifier")
    func notASignedValue() throws {
        let signer = try JOSESupport.es256Signer()
        let value = SignedValue(algorithm: .ecdsaP256SHA256, keyID: signer.keyID, signature: Data(repeating: 1, count: 64))
        let verifier = try KeyRingVerifier(keyRing: KeyRing([signer.publicKey]))
        #expect(throws: SigningError.algorithmNotImplemented(.ecdsaP256SHA256)) {
            try verifier.verify(value, of: Self.payload, context: try Support.context(),
                                policy: try JOSESupport.es256Policy(), now: Support.now)
        }
        // And under a preset it does not get that far.
        #expect(throws: SigningError.algorithmNotAllowed(.ecdsaP256SHA256)) {
            try verifier.verify(value, of: Self.payload, context: try Support.context(),
                                policy: .postQuantumOnly, now: Support.now)
        }
    }

    @Test("A P-256 public key is one encoding: X9.63 uncompressed, 65 bytes")
    func publicKeyEncoding() throws {
        let point = try JOSESupport.es256Signer().publicKey.publicKey
        #expect(point.count == 65)
        #expect(point.first == 0x04)
        for bad in [Data(point.dropFirst()), Data([0x02]) + point.dropFirst().prefix(32), point + Data([0]), Data(repeating: 4, count: 65)] {
            #expect(throws: SigningError.keyMaterial("not an X9.63 uncompressed P-256 public key")) {
                try PublicKeyRecord(algorithm: .ecdsaP256SHA256, encodedPublicKey: bad)
            }
        }
    }

    // MARK: The two curves do not cross

    @Test("An ES256 token presented to an ES384 key, and an ES384 token presented to an ES256 key, are refused")
    func curvesDoNotCross() throws {
        let p256 = try JOSESupport.es256Signer()
        let p384 = try JOSESupport.es384Signer()
        let policy = try JOSESupport.bothCurvesPolicy()
        let verifier = try JWSVerifier(keyRing: KeyRing([p256.publicKey, p384.publicKey]))

        let es256NamingP384 = try JOSESupport.token(header: #"{"alg":"ES256","kid":"\#(p384.keyID.rawValue)"}"#, signer: p256)
        #expect(throws: SigningError.algorithmKeyMismatch) { try verifier.verify(es256NamingP384, expectedType: JOSESupport.expected(es256NamingP384), policy: policy, now: Support.now) }
        let es384NamingP256 = try JOSESupport.token(header: #"{"alg":"ES384","kid":"\#(p256.keyID.rawValue)"}"#, signer: p384)
        #expect(throws: SigningError.algorithmKeyMismatch) { try verifier.verify(es384NamingP256, expectedType: JOSESupport.expected(es384NamingP256), policy: policy, now: Support.now) }

        // The right kid with the other curve's signature: 96 bytes where 64 belong, and the reverse.
        let es256WithP384Signature = try JOSESupport.token(header: #"{"alg":"ES256","kid":"\#(p256.keyID.rawValue)"}"#, signer: p384)
        #expect(throws: SigningError.invalidSignature) { try verifier.verify(es256WithP384Signature, expectedType: JOSESupport.expected(es256WithP384Signature), policy: policy, now: Support.now) }
        let es384WithP256Signature = try JOSESupport.token(header: #"{"alg":"ES384","kid":"\#(p384.keyID.rawValue)"}"#, signer: p256)
        #expect(throws: SigningError.invalidSignature) { try verifier.verify(es384WithP256Signature, expectedType: JOSESupport.expected(es384WithP256Signature), policy: policy, now: Support.now) }
    }

    // MARK: The signature

    @Test("An ES256 signature is exactly 64 bytes", arguments: [0, 32, 63, 65, 96])
    func signatureLength(count: Int) throws {
        let token = try Self.token()
        let real = try JOSESupport.signature(of: token)
        let resized = count <= real.count ? Data(real.prefix(count)) : real + Data(repeating: 0, count: count - real.count)
        #expect(throws: SigningError.invalidSignature) {
            try Self.verifier().verify(JOSESupport.replacingSignature(of: token, with: resized), expectedType: JOSESupport.expected(JOSESupport.replacingSignature(of: token, with: resized)),
                                       policy: try JOSESupport.es256Policy(), now: Support.now)
        }
    }

    @Test("A DER-encoded ES256 signature, which OpenSSL writes by default, is refused")
    func derSignature() throws {
        let file = try JOSEVectors.openSSL().p256
        let record = try PublicKeyRecord(algorithm: .ecdsaP256SHA256, encodedPublicKey: try Support.hexData(file.x963Hex))
        let verifier = try JWSVerifier(keyRing: KeyRing([record]), dictatedKeyIdentifiers: [file.dictatedKeyIdentifier: record.keyID])
        #expect(try JOSESupport.signature(of: file.withDictatedKeyIDButDER).first == 0x30)
        #expect(throws: SigningError.invalidSignature) {
            try verifier.verify(file.withDictatedKeyIDButDER, expectedType: JOSESupport.expected(file.withDictatedKeyIDButDER), policy: try JOSESupport.es256Policy(), now: Support.now)
        }
    }

    @Test("An ES256 token with a changed payload does not verify")
    func altered() throws {
        let parts = JOSESupport.parts(try Self.token())
        let changed = [parts[0], JOSESupport.segment(#"{"iss":"ATTACKER00","iat":1437179036}"#), parts[2]].joined(separator: ".")
        #expect(throws: SigningError.invalidSignature) {
            try Self.verifier().verify(changed, expectedType: JOSESupport.expected(changed), policy: try JOSESupport.es256Policy(), now: Support.now)
        }
    }
}
