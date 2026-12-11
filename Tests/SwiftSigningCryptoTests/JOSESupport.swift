import Foundation
import Testing
import SwiftSigning
@testable import SwiftSigningCrypto

/// Known answers and helpers for the JOSE tests.
///
/// Nothing here was made by this package. The sources are: the OpenSSL command line
/// (`ReferenceVectors/openssl_jose.json`, made by `make-jose-fixtures.sh`), RFC 7515 Appendix A.3,
/// RFC 9964 Appendix A.1 (`ReferenceVectors/rfc9964_jose_examples.json`), and the known-answer
/// tests of swift-oauth, whose tokens were signed with OpenSSL and are copied here as text.
enum JOSEVectors {
    struct OpenSSLFile: Decodable {
        struct P384: Decodable {
            let x963Hex: String
            let keyID: String
            let jwk: String
            let thumbprintSHA256: String
            let thumbprintSHA384: String
            let withKeyID: String
            let withKeyIDButDER: String
            let withEmbeddedKey: String
        }
        struct P256: Decodable {
            let x963Hex: String
            let keyID: String
            let jwk: String
            let thumbprintSHA256: String
            let dictatedKeyIdentifier: String
            let withDictatedKeyID: String
            let withDictatedKeyIDButDER: String
        }
        struct MLDSA87: Decodable {
            let seedHex: String
            let keyID: String
            let withKeyID: String
        }
        let p384: P384
        let p256: P256
        let mldsa87: MLDSA87
    }

    struct RFC9964File: Decodable {
        struct Example: Decodable {
            let alg: String
            let kid: String
            let pub: String
            let seedHex: String
            let jws: String
        }
        let examples: [Example]
    }

    static func openSSL() throws -> OpenSSLFile {
        try ReferenceVectorTests.bundled("openssl_jose", as: OpenSSLFile.self)
    }

    static func rfc9964(_ algorithm: SignatureAlgorithm) throws -> RFC9964File.Example {
        let file = try ReferenceVectorTests.bundled("rfc9964_jose_examples", as: RFC9964File.self)
        return try #require(file.examples.first { $0.alg == algorithm.rawValue })
    }

    // MARK: swift-oauth, Tests/SwiftOAuthCoreTests/ES384KnownAnswerTests.swift (signed with OpenSSL)

    static let oauthX = "7DpOQVtOGaRWhhgCn0J_pdqai8SukuAuBqrlKGswDGTe-PDqkFWGYGSiVFFUgLwT"
    static let oauthY = "gBXZty19VyROqO-awMYhiWcIpZNn-d-59UyoSz8cnbEoiyMcOuDU_nNE_SUzJkcg"
    static let oauthCanonicalJWK = #"{"crv":"P-384","kty":"EC","x":"\#(oauthX)","y":"\#(oauthY)"}"#
    static let oauthThumbprint = "l2tfkSzhekdOr24I18E1O_-49AlK14MTo7OxJMS7-HI"

    /// Header `{"alg":"ES384","typ":"JWT"}`: no `kid`, as swift-oauth signs today.
    static let oauthJWS =
        "eyJhbGciOiJFUzM4NCIsInR5cCI6IkpXVCJ9"
        + ".eyJpc3MiOiJqb2UiLCJleHAiOjEzMDA4MTkzODB9"
        + ".8E9lnrUEGMnlFLdT9Q9XKumyuhebtetTqP6K6tll5_IGCXz4mvxfJXTAgZG6KrUN"
        + "Tb2jOCpllYYNhYKvggBcnBmSojC5LKwNlmB8QT72VRtQihVTzZ43E8Yt1-F_nQJo"

    /// A DPoP proof: header `{"typ":"dpop+jwt","alg":"ES384","jwk":{…}}`.
    static let oauthProof =
        "eyJ0eXAiOiJkcG9wK2p3dCIsImFsZyI6IkVTMzg0IiwiandrIjp7ImNydiI6IlAtMzg0Iiwia3R5IjoiRUMi"
        + "LCJ4IjoiN0RwT1FWdE9HYVJXaGhnQ24wSl9wZHFhaThTdWt1QXVCcXJsS0dzd0RHVGUtUERxa0ZXR1lHU2lW"
        + "RkZVZ0x3VCIsInkiOiJnQlhadHkxOVZ5Uk9xTy1hd01ZaGlXY0lwWk5uLWQtNTlVeW9TejhjbmJFb2l5TWNP"
        + "dURVX25ORV9TVXpKa2NnIn19"
        + ".eyJodG0iOiJQT1NUIiwiaHR1IjoiaHR0cHM6Ly9zZXJ2ZXIuZXhhbXBsZS5jb20vdG9rZW4iLCJpYXQiOjE1"
        + "NjIyNjI2MTYsImp0aSI6Ii1Cd0MzRVNjNmFjYzJsVGMifQ"
        + ".R4SV4yMPTrhgC8embrYnBp7e8hBihDQ1aOocjTnEEvP3mntFWLS4eoIxgn761zaA"
        + "WxzJ1uH0h6YMEwtud_TSOilCKe8SDs7Quto1zselQMKn3gGY-wUTDsqTA17GSd6K"

    static func oauthRecord() throws -> PublicKeyRecord {
        let point = Data([0x04]) + (try Base64URL.decode(oauthX)) + (try Base64URL.decode(oauthY))
        return try PublicKeyRecord(algorithm: .ecdsaP384SHA384, encodedPublicKey: point)
    }

    // MARK: RFC 7515, Appendix A.3 (ES256)

    static let rfc7515X = "f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU"
    static let rfc7515Y = "x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0"
    /// The private part the RFC publishes with the example, so that the example can be re-signed.
    static let rfc7515D = "jpsQnnGQmL-YBIffH1136cspYG6-0iY7X1fCE9-E9LI"
    static let rfc7515JWS =
        "eyJhbGciOiJFUzI1NiJ9"
        + ".eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ"
        + ".DtEhU3ljbEg8L38VWAfUAqOyKAM6-Xx-F4GawxaepmXFCgfTjDxw5djxLa8ISlSApmWQxfKTUJqPP3-Kg6NU1Q"
    static let rfc7515Payload = "{\"iss\":\"joe\",\r\n \"exp\":1300819380,\r\n \"http://example.com/is_root\":true}"

    static func rfc7515Record() throws -> PublicKeyRecord {
        let point = Data([0x04]) + (try Base64URL.decode(rfc7515X)) + (try Base64URL.decode(rfc7515Y))
        return try PublicKeyRecord(algorithm: .ecdsaP256SHA256, encodedPublicKey: point)
    }
}

enum JOSESupport {
    /// 2027-06-08T00:00:00Z: the review date the ES256 exception carries.
    static let es256ReviewDate = Date(timeIntervalSince1970: 20_977 * Support.secondsPerDay)

    /// ES256 and nothing else, through its review date. No preset has it.
    static func es256Policy() throws -> VerificationPolicy {
        try VerificationPolicy(allowed: [.ecdsaP256SHA256], interimUntil: [.ecdsaP256SHA256: es256ReviewDate])
    }

    /// ES384 and ES256 together, for the tests that present one to a key of the other.
    static func bothCurvesPolicy() throws -> VerificationPolicy {
        try VerificationPolicy(
            allowed: [.ecdsaP384SHA384, .ecdsaP256SHA256],
            interimUntil: [.ecdsaP384SHA384: Support.now, .ecdsaP256SHA256: es256ReviewDate]
        )
    }

    static func es384Signer() throws -> ECDSAP384Signer { try ECDSAP384Signer(rawScalar: Vectors.p384Scalar) }

    static func es256Signer() throws -> DictatedES256Signer {
        try DictatedES256Signer(rawScalar: Data((1...32).map { UInt8($0) }))
    }

    static func verifier(_ records: [PublicKeyRecord], withoutKeyIdentifier: Bool = false) throws -> JWSVerifier {
        try JWSVerifier(keyRing: KeyRing(records), acceptingTokensWithoutKeyIdentifier: withoutKeyIdentifier)
    }

    static func segment(_ text: String) -> String { Base64URL.encode(Data(text.utf8)) }

    /// A token with exactly these header bytes, signed for real, so that a refusal is the header's doing.
    static func token(header: String, payload: String = "{}", signer: some RawJWSSigning) throws -> String {
        let input = segment(header) + "." + segment(payload)
        return input + "." + Base64URL.encode(try signer.jwsSignature(over: Data(input.utf8)))
    }

    /// The requirement that accepts exactly the `typ` this token's own header carries, and `.untyped`
    /// for one that carries none or whose header cannot be read. For tests of every other refusal,
    /// so that they keep testing what they were written to test and the type is never the cause.
    static func expected(_ token: String) -> JWSTypeRequirement {
        guard let first = parts(token).first, let bytes = try? Base64URL.decode(first),
              let header = try? JOSEHeader(bytes), let type = header.type else { return .untyped }
        return .exactly(JWSType(type))
    }

    static func parts(_ token: String) -> [String] {
        token.split(separator: ".", omittingEmptySubsequences: false).map(String.init)
    }

    /// The header of a token, as text. For golden comparisons of what this package writes.
    static func header(of token: String) throws -> String {
        String(decoding: try Base64URL.decode(try #require(parts(token).first)), as: UTF8.self)
    }

    /// The same token with another signature segment.
    static func replacingSignature(of token: String, with signature: Data) -> String {
        parts(token).prefix(2).joined(separator: ".") + "." + Base64URL.encode(signature)
    }

    static func signature(of token: String) throws -> Data {
        try Base64URL.decode(try #require(parts(token).last))
    }
}
