import Foundation
import Testing
import SwiftSigning
@testable import SwiftSigningCrypto

@Suite("The strict JSON reader used for JOSE headers and JWKs")
struct StrictJSONTests {
    static func parse(_ text: String) throws(SigningError) -> StrictJSON { try StrictJSON.parse(Data(text.utf8)) }

    @Test("An object's members are kept in order, with strings unescaped")
    func object() throws {
        let value = try Self.parse(#" {"alg":"ES384", "n":[1,-2.5e3,true,false,null], "o":{"a":"b"}, "s":"a\"\\\/\b\f\n\r\t\u00e9\ud83d\ude00"} "#)
        #expect(value.string("alg") == "ES384")
        #expect(value.string("s") == "a\"\\/\u{08}\u{0C}\n\r\t\u{e9}\u{1F600}")
        #expect(value.member("o")?.string("a") == "b")
        #expect(value.member("n") == .array([.number("1"), .number("-2.5e3"), .bool(true), .bool(false), .null]))
        #expect(value.member("missing") == nil)
        #expect(value.string("n") == nil)
    }

    @Test("Text that is not exactly one JSON value is refused", arguments: [
        "", " ", "{", "}", "{\"a\"}", "{\"a\":}", "{\"a\":1,}", "{,}", "[1,]", "[1 2]", "{\"a\":1}{\"b\":2}", "{\"a\":1} x",
        "{a:1}", "{'a':1}", "\"unterminated", "\"bad \\x escape\"", "\"\\u12\"", "\"\\ud83d\"", "\"\\ude00\"", "\"\\ud83d\\u0041\"",
        "\"tab\there\"", "01", "1.", "-", "+1", ".5", "1e", "tru", "nul", "NaN",
    ])
    func refused(text: String) {
        #expect(throws: SigningError.malformedJWS) { try Self.parse(text) }
    }

    @Test("Bytes that are not UTF-8 are refused")
    func notUTF8() {
        #expect(throws: SigningError.malformedJWS) { try StrictJSON.parse(Data([0x7B, 0x22, 0xFF, 0x22, 0x3A, 0x31, 0x7D])) }
    }

    @Test("A member name that appears twice is refused, however it is escaped and however deep it is", arguments: [
        #"{"alg":"ES384","alg":"ES384"}"#,
        #"{"alg":"none","alg":"ES384"}"#,
        #"{"alg":"ES384","\u0061lg":"none"}"#,
        #"{"jwk":{"x":"a","x":"b"}}"#,
        #"[{"a":1,"a":2}]"#,
    ])
    func duplicates(text: String) {
        #expect(throws: SigningError.malformedJWS) { try Self.parse(text) }
    }

    @Test("Nesting is bounded")
    func depth() throws {
        let deepest = String(repeating: "[", count: StrictJSON.maximumDepth) + String(repeating: "]", count: StrictJSON.maximumDepth)
        #expect(throws: Never.self) { try Self.parse(deepest) }
        #expect(throws: SigningError.malformedJWS) { try Self.parse("[" + deepest + "]") }
    }
}
