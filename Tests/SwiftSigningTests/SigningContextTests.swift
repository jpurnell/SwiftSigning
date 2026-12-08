import Foundation
import Testing
import SwiftSigning

@Suite("SigningContext")
struct SigningContextTests {
    @Test("A label is kept with its UTF-8 bytes")
    func label() throws {
        let context = try SigningContext("signed-rules.v1")
        #expect(context.label == "signed-rules.v1")
        #expect(context.bytes == Data("signed-rules.v1".utf8))
        #expect(context.bytes.count == 15)
    }

    @Test("The empty label is refused")
    func empty() {
        #expect(throws: SigningError.invalidContext) { try SigningContext("") }
    }

    @Test("One byte and 255 bytes are the bounds", arguments: [1, 2, 254, 255])
    func bounds(count: Int) throws {
        let context = try SigningContext(String(repeating: "a", count: count))
        #expect(context.bytes.count == count)
    }

    @Test("256 bytes and more are refused", arguments: [256, 257, 1024])
    func tooLong(count: Int) {
        #expect(throws: SigningError.invalidContext) { try SigningContext(String(repeating: "a", count: count)) }
    }

    @Test("The limit counts bytes of UTF-8, not characters")
    func countsBytes() throws {
        // "é" precomposed is two bytes of UTF-8: 127 of them are 254 bytes, 128 are 256.
        let fits = try SigningContext(String(repeating: "\u{E9}", count: 127))
        #expect(fits.bytes.count == 254)
        #expect(throws: SigningError.invalidContext) { try SigningContext(String(repeating: "\u{E9}", count: 128)) }
    }

    @Test("Equality is on the bytes, so canonically equivalent spellings are different contexts")
    func equalityIsOnBytes() throws {
        let precomposed = try SigningContext("caf\u{E9}")
        let decomposed = try SigningContext("cafe\u{301}")
        #expect("caf\u{E9}" == "cafe\u{301}")
        #expect(precomposed != decomposed)
        #expect(precomposed.bytes.count == 5)
        #expect(decomposed.bytes.count == 6)
        #expect(try SigningContext("a") == SigningContext("a"))
        #expect(Set([precomposed, decomposed, precomposed]).count == 2)
    }
}
