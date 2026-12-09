import Foundation
import Testing
import SwiftSigning

@Suite("SignedValue")
struct SignedValueTests {
    static let signature = Data([0x00, 0x01, 0x02, 0xFD, 0xFE, 0xFF])

    /// The golden encoding. If this string has to change, the wire format changed.
    static let golden =
        #"{"algorithm":"ML-DSA-87","keyID":"mldsa87:"# + Fixtures.countingHex
        + #"","signature":"AAEC/f7/","version":1}"#

    static func value() throws -> SignedValue {
        SignedValue(
            algorithm: .mldsa87,
            keyID: try KeyID(algorithm: .mldsa87, publicKeyDigest: Fixtures.countingDigest),
            signature: signature
        )
    }

    @Test("A new value carries the current version, which is 1")
    func currentVersion() throws {
        #expect(SignedValue.currentVersion == 1)
        #expect(try Self.value().version == 1)
    }

    @Test("Golden encoding: members in name order, base64 signature, no escaped slash")
    func goldenEncoding() throws {
        let encoded = try Self.value().encoded()
        #expect(String(decoding: encoded, as: UTF8.self) == Self.golden)
    }

    @Test("Golden encodings for each algorithm name", arguments: [
        (SignatureAlgorithm.mldsa65, "ML-DSA-65", "mldsa65"),
        (.ecdsaP384SHA384, "ES384", "es384"),
        (.rsaPSS3072SHA384, "PS384", "ps384"),
        (.ecdsaP256SHA256, "ES256", "es256"),
    ])
    func goldenPerAlgorithm(algorithm: SignatureAlgorithm, name: String, prefix: String) throws {
        let value = SignedValue(
            algorithm: algorithm,
            keyID: try KeyID(algorithm: algorithm, publicKeyDigest: Fixtures.digest(0xAB)),
            signature: Data([0xFF])
        )
        let expected = "{\"algorithm\":\"\(name)\",\"keyID\":\"\(prefix):\(String(repeating: "ab", count: 48))\","
            + "\"signature\":\"/w==\",\"version\":1}"
        #expect(String(decoding: value.encoded(), as: UTF8.self) == expected)
    }

    @Test("The golden encoding decodes to the value it came from")
    func goldenDecoding() throws {
        let decoded = try SignedValue(encoded: Data(Self.golden.utf8))
        #expect(decoded == (try Self.value()))
        #expect(decoded.signature == Self.signature)
        #expect(decoded.encoded() == Data(Self.golden.utf8))
    }

    @Test("Decoding accepts any member order and whitespace")
    func decodingIsOrderInsensitive() throws {
        let reordered = "{ \"version\": 1,\n \"signature\": \"AAEC/f7/\", \"keyID\": \"mldsa87:\(Fixtures.countingHex)\", \"algorithm\": \"ML-DSA-87\" }"
        #expect(try SignedValue(encoded: Data(reordered.utf8)) == Self.value())
    }

    @Test("A version other than 1 decodes, so that verification can name it")
    func foreignVersionDecodes() throws {
        let text = Self.golden.replacingOccurrences(of: #""version":1"#, with: #""version":2"#)
        let decoded = try SignedValue(encoded: Data(text.utf8))
        #expect(decoded.version == 2)
        #expect(decoded != (try Self.value()))
    }

    /// A document with the golden algorithm and key ID, and the given signature and version members.
    static func document(algorithm: String = "ML-DSA-87", signature: String = "\"AAEC\"", tail: String) -> String {
        let keyID: String = "mldsa87:" + Fixtures.countingHex
        let head: String = "{\"algorithm\":\"" + algorithm + "\",\"keyID\":\"" + keyID + "\","
        return head + "\"signature\":" + signature + tail
    }

    static let malformedDocuments: [String] = [
        "",
        "{}",
        "[]",
        "null",
        "{\"algorithm\":\"ML-DSA-87\"}",
        // unknown algorithm
        document(algorithm: "ES512", tail: ",\"version\":1}"),
        // malformed key ID
        "{\"algorithm\":\"ML-DSA-87\",\"keyID\":\"mldsa87:00\",\"signature\":\"AAEC\",\"version\":1}",
        // signature is not base64
        document(signature: "\"not base64!\"", tail: ",\"version\":1}"),
        // signature is base64url, not base64
        document(signature: "\"AAEC_f7_\"", tail: ",\"version\":1}"),
        // signature is a number
        document(signature: "7", tail: ",\"version\":1}"),
        // version out of range, negative, or a string
        document(tail: ",\"version\":256}"),
        document(tail: ",\"version\":-1}"),
        document(tail: ",\"version\":\"1\"}"),
        // version missing
        document(tail: "}"),
        // truncated document
        document(tail: ",\"version\":1"),
    ]

    @Test("The helper that builds malformed documents builds a well-formed one when asked")
    func documentHelperIsSound() throws {
        let decoded = try SignedValue(encoded: Data(Self.document(tail: ",\"version\":1}").utf8))
        #expect(decoded.signature == Data([0x00, 0x01, 0x02]))
        #expect(decoded.algorithm == .mldsa87)
    }

    @Test("Malformed encodings are refused", arguments: malformedDocuments)
    func malformed(text: String) {
        #expect(throws: SigningError.malformedEnvelope) { try SignedValue(encoded: Data(text.utf8)) }
    }

    @Test("An encoding longer than the limit is refused before it is parsed")
    func oversize() throws {
        #expect(SignedValue.maximumEncodedLength == 16_384)
        let padding = String(repeating: " ", count: SignedValue.maximumEncodedLength)
        #expect(throws: SigningError.malformedEnvelope) {
            try SignedValue(encoded: Data((Self.golden + padding).utf8))
        }
        let fits = String(repeating: " ", count: SignedValue.maximumEncodedLength - Self.golden.utf8.count)
        #expect(try SignedValue(encoded: Data((Self.golden + fits).utf8)) == Self.value())
    }

    @Test("An ML-DSA-87 signature fits within the encoding limit")
    func largestSignatureFits() throws {
        let value = SignedValue(
            algorithm: .mldsa87,
            keyID: try KeyID(algorithm: .mldsa87, publicKeyDigest: Fixtures.countingDigest),
            signature: Data(repeating: 0xA5, count: 4_627)
        )
        let encoded = value.encoded()
        #expect(encoded.count == 6_339)
        #expect(try SignedValue(encoded: encoded) == value)
    }

    @Test("Codable uses the same members, with any encoder")
    func codable() throws {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
        encoder.dataEncodingStrategy = .deferredToData
        let data = try encoder.encode(try Self.value())
        #expect(String(decoding: data, as: UTF8.self) == Self.golden)
        #expect(try JSONDecoder().decode(SignedValue.self, from: data) == Self.value())
    }
}
