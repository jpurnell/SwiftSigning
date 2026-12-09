import Foundation
import Testing
import SwiftSigning
@testable import SwiftSigningCrypto

@Suite("JSON Web Keys and RFC 7638 thumbprints")
struct JSONWebKeyTests {
    @Test("A P-384 key's canonical JWK and thumbprints are the ones OpenSSL computes")
    func p384() throws {
        let file = try JOSEVectors.openSSL().p384
        let record = try PublicKeyRecord(algorithm: .ecdsaP384SHA384, encodedPublicKey: try Support.hexData(file.x963Hex))
        let key = try JSONWebKey(record)
        #expect(key.algorithm == .ecdsaP384SHA384)
        #expect(key.keyID.rawValue == file.keyID)
        #expect(key.canonicalJSON == file.jwk)
        #expect(key.thumbprint(.sha256) == file.thumbprintSHA256)
        #expect(key.thumbprint(.sha384) == file.thumbprintSHA384)
        #expect(try JSONWebKey(json: Data(file.jwk.utf8)) == key)
    }

    @Test("The P-384 key of swift-oauth's known answers has the JWK and thumbprint recorded there")
    func swiftOAuthKey() throws {
        let key = try JSONWebKey(try JOSEVectors.oauthRecord())
        #expect(key.canonicalJSON == JOSEVectors.oauthCanonicalJWK)
        #expect(key.thumbprint(.sha256) == JOSEVectors.oauthThumbprint)
    }

    @Test("A P-256 key's canonical JWK and thumbprint are the ones OpenSSL computes")
    func p256() throws {
        let file = try JOSEVectors.openSSL().p256
        let record = try PublicKeyRecord(algorithm: .ecdsaP256SHA256, encodedPublicKey: try Support.hexData(file.x963Hex))
        let key = try JSONWebKey(record)
        #expect(key.keyID.rawValue == file.keyID)
        #expect(key.canonicalJSON == file.jwk)
        #expect(key.thumbprint(.sha256) == file.thumbprintSHA256)
        #expect(try JSONWebKey(json: Data(file.jwk.utf8)) == key)
    }

    @Test("RFC 9964: an AKP key's thumbprint is over alg, kty, pub, and is the kid of the RFC's examples",
          arguments: [SignatureAlgorithm.mldsa87, .mldsa65])
    func akp(algorithm: SignatureAlgorithm) throws {
        let example = try JOSEVectors.rfc9964(algorithm)
        let record = try PublicKeyRecord(
            keyID: KeyID.derived(algorithm: algorithm, encodedPublicKey: try Base64URL.decode(example.pub)),
            publicKey: try Base64URL.decode(example.pub)
        )
        let key = try JSONWebKey(record)
        #expect(key.canonicalJSON == #"{"alg":"\#(example.alg)","kty":"AKP","pub":"\#(example.pub)"}"#)
        #expect(key.thumbprint(.sha256) == example.kid)
        #expect(try JSONWebKey(json: Data(key.canonicalJSON.utf8)) == key)
    }

    @Test("A JWK is read whatever its member order, whitespace and extra public members")
    func lenientShape() throws {
        let file = try JOSEVectors.openSSL().p384
        let canonical = try JSONWebKey(json: Data(file.jwk.utf8))
        let x = Base64URL.encode(canonical.record.publicKey.dropFirst().prefix(48))
        let y = Base64URL.encode(canonical.record.publicKey.suffix(48))
        let other = " { \"y\" : \"\(y)\", \"use\":\"sig\", \"kid\":\"anything\", \"x\":\"\(x)\",\n \"kty\":\"EC\", \"alg\":\"ES384\", \"crv\":\"P-384\" } "
        #expect(try JSONWebKey(json: Data(other.utf8)) == canonical)
    }

    @Test("JSON that is not a public key this package can use is refused", arguments: [
        #"[]"#,
        #""EC""#,
        #"{}"#,
        #"{"kty":"EC","crv":"P-521","x":"AA","y":"AA"}"#,
        #"{"kty":"RSA","n":"AA","e":"AQAB"}"#,
        #"{"kty":"oct","k":"AA"}"#,
        #"{"kty":"OKP","crv":"Ed25519","x":"AA"}"#,
        #"{"kty":"AKP","alg":"ML-DSA-44","pub":"AA"}"#,
        #"{"kty":"AKP","alg":"ML-DSA-87","pub":"AA"}"#,
        #"{"kty":"AKP","pub":"AA"}"#,
        #"{"kty":"EC","crv":"P-384","x":1,"y":2}"#,
        #"{"kty":"EC","crv":"P-384"}"#,
    ])
    func notAKey(json: String) {
        #expect(throws: SigningError.self) { try JSONWebKey(json: Data(json.utf8)) }
    }

    @Test("A JWK is refused if it carries a private part, has short coordinates, names another algorithm, or is not on the curve")
    func refusedKeys() throws {
        let file = try JOSEVectors.openSSL().p384
        let point = try Support.hexData(file.x963Hex)
        let x = Base64URL.encode(point.dropFirst().prefix(48))
        let y = Base64URL.encode(point.suffix(48))
        func jwk(_ members: String) -> Data { Data("{\"kty\":\"EC\",\(members)}".utf8) }

        #expect(throws: SigningError.keyMaterial("the JWK carries a private key")) {
            try JSONWebKey(json: jwk("\"crv\":\"P-384\",\"x\":\"\(x)\",\"y\":\"\(y)\",\"d\":\"AA\""))
        }
        #expect(throws: SigningError.keyMaterial("the JWK carries a private key")) {
            try JSONWebKey(json: Data(#"{"kty":"AKP","alg":"ML-DSA-87","pub":"AA","priv":"AA"}"#.utf8))
        }
        let short = Base64URL.encode(Data(repeating: 1, count: 32))
        #expect(throws: SigningError.keyMaterial("not a public key in JWK form")) {
            try JSONWebKey(json: jwk("\"crv\":\"P-384\",\"x\":\"\(short)\",\"y\":\"\(short)\""))
        }
        // The P-384 coordinates under the P-256 curve name, and the reverse shape.
        #expect(throws: SigningError.keyMaterial("not a public key in JWK form")) {
            try JSONWebKey(json: jwk("\"crv\":\"P-256\",\"x\":\"\(x)\",\"y\":\"\(y)\""))
        }
        #expect(throws: SigningError.keyMaterial("not a public key in JWK form")) {
            try JSONWebKey(json: jwk("\"crv\":\"P-384\",\"x\":\"\(x)\",\"y\":\"\(y)\",\"alg\":\"ES256\""))
        }
        let offCurve = Base64URL.encode(Data(repeating: 1, count: 48))
        #expect(throws: SigningError.keyMaterial("not an X9.63 uncompressed P-384 public key")) {
            try JSONWebKey(json: jwk("\"crv\":\"P-384\",\"x\":\"\(offCurve)\",\"y\":\"\(offCurve)\""))
        }
        // Coordinates in padded base64 are not base64url.
        #expect(throws: SigningError.keyMaterial("not a public key in JWK form")) {
            try JSONWebKey(json: jwk("\"crv\":\"P-384\",\"x\":\"\(x)=\",\"y\":\"\(y)\""))
        }
        // A duplicated member, however it is spelled.
        #expect(throws: SigningError.keyMaterial("not a public key in JWK form")) {
            try JSONWebKey(json: jwk("\"crv\":\"P-384\",\"x\":\"\(x)\",\"y\":\"\(y)\",\"\\u0078\":\"\(x)\""))
        }
    }

    @Test("RSA-PSS can be named and has no JWK here")
    func rsaIsNotImplemented() throws {
        let placeholder = Data(repeating: 1, count: 422)
        let record = try PublicKeyRecord(
            keyID: KeyID.derived(algorithm: .rsaPSS3072SHA384, encodedPublicKey: placeholder),
            publicKey: placeholder
        )
        #expect(throws: SigningError.algorithmNotImplemented(.rsaPSS3072SHA384)) { try JSONWebKey(record) }
    }

    @Test("A record whose ID is not the digest of its key is refused")
    func idMustBeDerived() throws {
        let record = try PublicKeyRecord(
            keyID: KeyID(algorithm: .ecdsaP384SHA384, publicKeyDigest: Data(repeating: 7, count: 48)),
            publicKey: try Vectors.data(Vectors.p384PublicKeyX963Base64)
        )
        #expect(throws: SigningError.keyMaterial("the key ID is not the digest of the public key")) { try JSONWebKey(record) }
    }
}
