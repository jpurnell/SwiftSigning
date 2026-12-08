import Foundation
import Testing
import SwiftSigning

@Suite("KeyID")
struct KeyIDTests {
    @Test("A key ID is the algorithm prefix, a colon and the whole digest in lowercase hex")
    func fromDigest() throws {
        let id = try KeyID(algorithm: .mldsa87, publicKeyDigest: Fixtures.countingDigest)
        #expect(id.rawValue == "mldsa87:" + Fixtures.countingHex)
        #expect(id.algorithm == .mldsa87)
        #expect(id.digestHex == Fixtures.countingHex)
        #expect(id.description == id.rawValue)
        #expect(id.rawValue.utf8.count == 8 + 96)
    }

    @Test("High bytes are rendered as two lowercase hex digits")
    func highBytes() throws {
        let id = try KeyID(algorithm: .ecdsaP384SHA384, publicKeyDigest: Data(repeating: 0xAB, count: 48))
        #expect(id.rawValue == "es384:" + String(repeating: "ab", count: 48))
        let low = try KeyID(algorithm: .ecdsaP384SHA384, publicKeyDigest: Data(repeating: 0x0F, count: 48))
        #expect(low.rawValue == "es384:" + String(repeating: "0f", count: 48))
    }

    @Test("A digest that is not 48 bytes is refused", arguments: [0, 16, 32, 47, 49, 64])
    func wrongDigestLength(count: Int) {
        #expect(throws: SigningError.malformedKeyID) {
            try KeyID(algorithm: .mldsa87, publicKeyDigest: Data(repeating: 1, count: count))
        }
    }

    @Test("A well-formed string parses to the same value as the derived form", arguments: SignatureAlgorithm.allCases)
    func parses(algorithm: SignatureAlgorithm) throws {
        let derived = try KeyID(algorithm: algorithm, publicKeyDigest: Fixtures.countingDigest)
        let parsed = try KeyID(algorithm.keyIDPrefix + ":" + Fixtures.countingHex)
        #expect(parsed == derived)
        #expect(parsed.algorithm == algorithm)
        #expect(parsed.hashValue == derived.hashValue)
    }

    static let hex: String = Fixtures.countingHex

    static let malformedIDs: [String] = [
        "",
        ":",
        "mldsa87",
        "mldsa87:",
        hex,
        ":\(hex)",
        "mldsa87:\(hex.dropLast())",
        "mldsa87:\(hex)0",
        "mldsa87:\(hex.uppercased())",
        "MLDSA87:\(hex)",
        "ML-DSA-87:\(hex)",
        "ed25519:\(hex)",
        "mldsa87:\(String(repeating: "g", count: 96))",
        "mldsa87:\(String(repeating: "\u{E9}", count: 96))",
        "mldsa87:\(String(repeating: "\u{E9}", count: 48))",
        "mldsa87::\(hex.dropLast())",
        " mldsa87:\(hex)",
        "mldsa87:\(hex)\n",
        "mldsa87:\(String(repeating: "0", count: 32))",
    ]

    @Test("Malformed strings are refused", arguments: malformedIDs)
    func malformed(raw: String) {
        #expect(throws: SigningError.malformedKeyID) { try KeyID(raw) }
    }

    @Test("Different algorithms over the same digest are different IDs")
    func algorithmIsPartOfIdentity() throws {
        let a = try KeyID(algorithm: .mldsa87, publicKeyDigest: Fixtures.countingDigest)
        let b = try KeyID(algorithm: .mldsa65, publicKeyDigest: Fixtures.countingDigest)
        #expect(a != b)
    }

    @Test("The shortened form is for display and keeps the prefix")
    func shortened() throws {
        let id = try KeyID(algorithm: .mldsa87, publicKeyDigest: Fixtures.countingDigest)
        #expect(id.shortened == "mldsa87:0001020304050607…")
        #expect(throws: SigningError.malformedKeyID) { try KeyID(id.shortened) }
    }

    @Test("Encodes as a single string and validates on decode")
    func codable() throws {
        let id = try KeyID(algorithm: .mldsa87, publicKeyDigest: Fixtures.countingDigest)
        let data = try JSONEncoder().encode([id])
        #expect(String(decoding: data, as: UTF8.self) == "[\"mldsa87:\(Fixtures.countingHex)\"]")
        #expect(try JSONDecoder().decode([KeyID].self, from: data) == [id])
        #expect(throws: DecodingError.self) {
            try JSONDecoder().decode([KeyID].self, from: Data(#"["mldsa87:abcd"]"#.utf8))
        }
    }
}
