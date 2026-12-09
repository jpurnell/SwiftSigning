public import Foundation
public import SwiftSigning

/// Base64url without padding: the encoding every part of a compact JWS and every binary member of
/// a JWK uses (RFC 7515, section 2; RFC 4648, section 5).
///
/// ``decode(_:)`` accepts exactly what ``encode(_:)`` writes, so a byte string has one spelling:
/// no `=`, no `+` or `/`, no whitespace, and no bits left set after the last whole byte. A
/// decoder that tolerates other spellings lets two different tokens carry the same bytes, which
/// is how a signature check and a cache or a deny-list come to disagree.
///
/// ```swift
/// import Foundation
/// import SwiftSigning
///
/// let text = Base64URL.encode(Data([0xFB, 0xFF]))       // "-_8"
/// let bytes = try Base64URL.decode(text)                // 0xFB 0xFF
/// let refused = (try? Base64URL.decode("-_8=")) == nil  // true: padding is not canonical
/// print(text, bytes.count, refused)
/// ```
public enum Base64URL {
    /// Encodes bytes as base64url with no padding.
    ///
    /// - Parameter bytes: The bytes to encode. No bytes encode to the empty string.
    /// - Returns: Text in the alphabet `A-Z a-z 0-9 - _`.
    public static func encode(_ bytes: some DataProtocol) -> String {
        var text = ""
        text.reserveCapacity((bytes.count * bitsPerByte + bitsPerCharacter - 1) / bitsPerCharacter)
        var buffer: UInt32 = 0
        var bits = 0
        for byte in bytes {
            buffer = (buffer << UInt32(bitsPerByte)) | UInt32(byte)
            bits += bitsPerByte
            while bits >= bitsPerCharacter {
                bits -= bitsPerCharacter
                text.unicodeScalars.append(alphabet[Int((buffer >> UInt32(bits)) & characterMask)])
            }
            buffer &= (1 << UInt32(bits)) - 1
        }
        if bits > 0 {
            text.unicodeScalars.append(alphabet[Int((buffer << UInt32(bitsPerCharacter - bits)) & characterMask)])
        }
        return text
    }

    /// Decodes canonical base64url.
    ///
    /// - Parameter text: Text in the alphabet `A-Z a-z 0-9 - _`, with no padding.
    /// - Returns: The bytes.
    /// - Throws: `SigningError.malformedJWS` if the text has any other character, a length no
    ///   byte string encodes to, or unused bits that are not zero.
    public static func decode(_ text: some StringProtocol) throws(SigningError) -> Data {
        var bytes = Data(capacity: text.utf8.count * bitsPerCharacter / bitsPerByte)
        var buffer: UInt32 = 0
        var bits = 0
        for character in text.utf8 {
            guard let value = value(of: character) else { throw SigningError.malformedJWS }
            buffer = (buffer << UInt32(bitsPerCharacter)) | value
            bits += bitsPerCharacter
            if bits >= bitsPerByte {
                bits -= bitsPerByte
                bytes.append(UInt8(truncatingIfNeeded: buffer >> UInt32(bits)))
                buffer &= (1 << UInt32(bits)) - 1
            }
        }
        // What is left is less than a byte. Six bits left over is a lone character, which encodes
        // nothing; two or four must be the zero bits the encoder filled the last character with.
        guard bits < bitsPerCharacter, buffer == 0 else { throw SigningError.malformedJWS }
        return bytes
    }

    private static let bitsPerByte = 8
    private static let bitsPerCharacter = 6
    private static let characterMask: UInt32 = 0x3F

    private static let alphabet = Array("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_".unicodeScalars)

    private static func value(of character: UInt8) -> UInt32? {
        switch character {
        case UInt8(ascii: "A")...UInt8(ascii: "Z"): UInt32(character - UInt8(ascii: "A"))
        case UInt8(ascii: "a")...UInt8(ascii: "z"): UInt32(character - UInt8(ascii: "a")) + 26
        case UInt8(ascii: "0")...UInt8(ascii: "9"): UInt32(character - UInt8(ascii: "0")) + 52
        case UInt8(ascii: "-"): 62
        case UInt8(ascii: "_"): 63
        default: nil
        }
    }
}
