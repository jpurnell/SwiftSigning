import Foundation
import Testing
import SwiftSigning
import SwiftSigningCrypto

/// Known answers for the one framing rule that is this package's own:
/// `len(label) || label || message`, with the length in one byte.
@Suite("ES384 context framing")
struct FramingTests {
    @Test("One-byte label, one-byte message")
    func smallest() throws {
        let framed = ES384Framing.framedMessage(Data("b".utf8), context: try SigningContext("a"))
        #expect(framed == Data([0x01, 0x61, 0x62]))
    }

    @Test("The length is one byte and counts the label only")
    func knownAnswer() throws {
        let framed = ES384Framing.framedMessage(Vectors.message, context: try Support.context())
        #expect(Support.hex(framed) == Vectors.framedMessageHex)
        #expect(framed.first == 0x0F)
        #expect(framed.count == 1 + 15 + 43)
    }

    @Test("An empty message frames to the length and the label")
    func emptyMessage() throws {
        let framed = ES384Framing.framedMessage(Data(), context: try SigningContext("ctx"))
        #expect(framed == Data([0x03, 0x63, 0x74, 0x78]))
    }

    @Test("The longest label has length byte 0xff")
    func longestLabel() throws {
        let label = String(repeating: "z", count: 255)
        let framed = ES384Framing.framedMessage(Data([0xAA]), context: try SigningContext(label))
        #expect(framed.count == 257)
        #expect(framed.first == 0xFF)
        #expect(framed.dropFirst().prefix(255) == Data(repeating: 0x7A, count: 255))
        #expect(framed.last == 0xAA)
    }

    @Test("The length counts bytes of UTF-8")
    func multiByteLabel() throws {
        let framed = ES384Framing.framedMessage(Data([0x00]), context: try SigningContext("\u{E9}"))
        #expect(framed == Data([0x02, 0xC3, 0xA9, 0x00]))
    }

    @Test("Moving a byte between label and message changes the framing")
    func boundaryIsUnambiguous() throws {
        let first = ES384Framing.framedMessage(Data("c".utf8), context: try SigningContext("ab"))
        let second = ES384Framing.framedMessage(Data("bc".utf8), context: try SigningContext("a"))
        #expect(first == Data([0x02, 0x61, 0x62, 0x63]))
        #expect(second == Data([0x01, 0x61, 0x62, 0x63]))
        #expect(first != second)
    }

    @Test("A slice of a larger buffer frames like its own bytes")
    func sliceInput() throws {
        let buffer = Data([0xFF, 0x62, 0xFF])
        let framed = ES384Framing.framedMessage(buffer.dropFirst().dropLast(), context: try SigningContext("a"))
        #expect(framed == Data([0x01, 0x61, 0x62]))
    }
}
