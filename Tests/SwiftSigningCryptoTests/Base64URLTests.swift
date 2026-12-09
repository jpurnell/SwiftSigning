import Foundation
import Testing
import SwiftSigning
@testable import SwiftSigningCrypto

@Suite("Base64URL (RFC 4648 section 5, without padding)")
struct Base64URLTests {
    @Test("The RFC 4648 section 10 test vectors, with the padding left off", arguments: [
        ("", ""), ("f", "Zg"), ("fo", "Zm8"), ("foo", "Zm9v"), ("foob", "Zm9vYg"), ("fooba", "Zm9vYmE"), ("foobar", "Zm9vYmFy"),
    ])
    func rfc4648(text: String, encoded: String) throws {
        #expect(Base64URL.encode(Data(text.utf8)) == encoded)
        #expect(try Base64URL.decode(encoded) == Data(text.utf8))
    }

    @Test("The URL-safe alphabet: 62 is '-' and 63 is '_'")
    func alphabet() throws {
        #expect(Base64URL.encode(Data([0xFB, 0xFF])) == "-_8")
        #expect(try Base64URL.decode("-_8") == Data([0xFB, 0xFF]))
        #expect(Base64URL.encode([0xFB, 0xFF] as [UInt8]) == "-_8")
    }

    @Test("RFC 7515 Appendix A.3: the header octets and their encoding")
    func rfc7515Header() throws {
        let octets: [UInt8] = [123, 34, 97, 108, 103, 34, 58, 34, 69, 83, 50, 53, 54, 34, 125]
        #expect(Base64URL.encode(octets) == "eyJhbGciOiJFUzI1NiJ9")
        #expect(try Base64URL.decode("eyJhbGciOiJFUzI1NiJ9") == Data(octets))
    }

    @Test("Every length from 0 to 64 bytes survives a round trip")
    func roundTrip() throws {
        for count in 0...64 {
            let data = Data((0..<count).map { UInt8(truncatingIfNeeded: $0 &* 37 &+ 11) })
            let text = Base64URL.encode(data)
            #expect(!text.contains("="))
            #expect(try Base64URL.decode(text) == data)
        }
    }

    @Test("Text that is not canonical base64url is refused", arguments: [
        "Zg==",        // padding
        "Zg=",
        "Zm9v=",
        "+_8",         // the standard alphabet's 62
        "-/8",         // the standard alphabet's 63
        "Zm9v Yg",     // whitespace
        "Zm9v\nYg",
        "Z",           // a length no byte string encodes to
        "Zm9vY",
        "Zh",          // trailing bits that are not zero: 'Zg' is the one encoding of "f"
        "Zm9",         // likewise for two bytes: 'Zm8' is the one encoding of "fo"
        "Zm9vé",       // not ASCII
    ])
    func refused(text: String) {
        #expect(throws: SigningError.malformedJWS) { try Base64URL.decode(text) }
    }
}
