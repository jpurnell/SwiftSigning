import Foundation
import Testing
import SwiftSigning

@Suite("SignatureAlgorithm")
struct SignatureAlgorithmTests {
    @Test("Raw values are the published algorithm names", arguments: [
        (SignatureAlgorithm.mldsa87, "ML-DSA-87"),
        (.mldsa65, "ML-DSA-65"),
        (.ecdsaP384SHA384, "ES384"),
        (.rsaPSS3072SHA384, "PS384"),
    ])
    func rawValues(algorithm: SignatureAlgorithm, name: String) {
        #expect(algorithm.rawValue == name)
        #expect(SignatureAlgorithm(rawValue: name) == algorithm)
    }

    @Test("There are exactly four algorithms")
    func allCases() {
        #expect(SignatureAlgorithm.allCases == [.mldsa87, .mldsa65, .ecdsaP384SHA384, .rsaPSS3072SHA384])
    }

    @Test("An unknown name is not an algorithm", arguments: ["", "ml-dsa-87", "ES256", "EdDSA", "ML-DSA-44", "none"])
    func unknownName(name: String) {
        #expect(SignatureAlgorithm(rawValue: name) == nil)
    }

    @Test("Only the pre-quantum algorithms are interim", arguments: [
        (SignatureAlgorithm.mldsa87, false),
        (.mldsa65, false),
        (.ecdsaP384SHA384, true),
        (.rsaPSS3072SHA384, true),
    ])
    func interim(algorithm: SignatureAlgorithm, expected: Bool) {
        #expect(algorithm.isInterim == expected)
    }

    @Test("Key ID prefixes are distinct lowercase tokens", arguments: [
        (SignatureAlgorithm.mldsa87, "mldsa87"),
        (.mldsa65, "mldsa65"),
        (.ecdsaP384SHA384, "es384"),
        (.rsaPSS3072SHA384, "ps384"),
    ])
    func keyIDPrefix(algorithm: SignatureAlgorithm, prefix: String) {
        #expect(algorithm.keyIDPrefix == prefix)
        #expect(SignatureAlgorithm(keyIDPrefix: prefix) == algorithm)
    }

    @Test("An unknown key ID prefix names no algorithm", arguments: ["", "MLDSA87", "ML-DSA-87", "ed25519", "es256"])
    func unknownPrefix(prefix: String) {
        #expect(SignatureAlgorithm(keyIDPrefix: prefix) == nil)
    }

    @Test("Encodes as its name")
    func codable() throws {
        let data = try JSONEncoder().encode([SignatureAlgorithm.mldsa87, .ecdsaP384SHA384])
        #expect(String(decoding: data, as: UTF8.self) == #"["ML-DSA-87","ES384"]"#)
        #expect(try JSONDecoder().decode([SignatureAlgorithm].self, from: data) == [.mldsa87, .ecdsaP384SHA384])
        #expect(throws: DecodingError.self) {
            try JSONDecoder().decode([SignatureAlgorithm].self, from: Data(#"["ES256"]"#.utf8))
        }
    }
}
