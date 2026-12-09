import Foundation
import SwiftSigning

/// A JSON value read strictly, for JOSE headers and JWKs.
///
/// Foundation's reader is not used for these because it accepts an object with the same member
/// name twice and keeps one of them. RFC 7515, section 4, requires a parser that either refuses
/// such a header or keeps the last; refusing is the choice that cannot be turned against a
/// second reader of the same token that keeps the first. So an object here is the list of its
/// members in order, a repeated name is an error at any depth, and names are compared after
/// their escapes are resolved, byte for byte.
///
/// Input is bounded by the caller (a token has a maximum length) and nesting is bounded here.
indirect enum StrictJSON: Equatable, Sendable {
    /// One member of an object.
    struct Member: Equatable, Sendable {
        let name: String
        let value: StrictJSON
    }

    case object([Member])
    case array([StrictJSON])
    case string(String)
    /// A number, as its text. Nothing in a JOSE header this package reads is a number.
    case number(String)
    case bool(Bool)
    case null

    /// The deepest nesting accepted. A header with a JWK in it is two deep.
    static let maximumDepth = 8

    /// Reads exactly one JSON value, with nothing but whitespace round it.
    ///
    /// - Throws: `SigningError.malformedJWS` for anything else.
    static func parse(_ bytes: Data) throws(SigningError) -> StrictJSON {
        guard String(data: bytes, encoding: .utf8) != nil else { throw SigningError.malformedJWS }
        var reader = Reader(bytes: Array(bytes))
        reader.skipWhitespace()
        let value = try reader.value(depth: 1)
        reader.skipWhitespace()
        guard reader.isAtEnd else { throw SigningError.malformedJWS }
        return value
    }

    /// The members, if this is an object.
    var members: [Member]? {
        if case .object(let members) = self { return members }
        return nil
    }

    /// The value of a member of this object, or `nil` if there is none or this is not an object.
    func member(_ name: String) -> StrictJSON? {
        members?.first { Self.sameBytes($0.name, name) }?.value
    }

    /// The value of a member, if it is a string.
    func string(_ name: String) -> String? {
        if case .string(let text)? = member(name) { return text }
        return nil
    }

    /// Whether two names are the same bytes. `String` equality is by canonical equivalence, which
    /// is not what a signature is over.
    static func sameBytes(_ lhs: String, _ rhs: String) -> Bool {
        lhs.utf8.elementsEqual(rhs.utf8)
    }
}

extension StrictJSON {
    /// A cursor over the bytes of a document already known to be UTF-8.
    struct Reader {
        let bytes: [UInt8]
        var index = 0

        var isAtEnd: Bool { index >= bytes.count }

        private var current: UInt8? { index < bytes.count ? bytes[index] : nil }

        mutating func skipWhitespace() {
            while let byte = current, byte == 0x20 || byte == 0x09 || byte == 0x0A || byte == 0x0D { index += 1 }
        }

        private mutating func take(_ byte: UInt8) -> Bool {
            guard current == byte else { return false }
            index += 1
            return true
        }

        private mutating func take(literal: String) -> Bool {
            let wanted = Array(literal.utf8)
            guard index + wanted.count <= bytes.count, Array(bytes[index..<(index + wanted.count)]) == wanted else { return false }
            index += wanted.count
            return true
        }

        /// Reads one value. `depth` is the nesting level of this value, starting at 1.
        mutating func value(depth: Int) throws(SigningError) -> StrictJSON {
            guard depth <= StrictJSON.maximumDepth, let byte = current else { throw SigningError.malformedJWS }
            switch byte {
            case UInt8(ascii: "{"): return try object(depth: depth)
            case UInt8(ascii: "["): return try array(depth: depth)
            case UInt8(ascii: "\""): return .string(try string())
            case UInt8(ascii: "t"): return try literal("true", .bool(true))
            case UInt8(ascii: "f"): return try literal("false", .bool(false))
            case UInt8(ascii: "n"): return try literal("null", .null)
            default: return try number()
            }
        }

        private mutating func literal(_ text: String, _ value: StrictJSON) throws(SigningError) -> StrictJSON {
            guard take(literal: text) else { throw SigningError.malformedJWS }
            return value
        }

        private mutating func object(depth: Int) throws(SigningError) -> StrictJSON {
            index += 1
            var members: [Member] = []
            skipWhitespace()
            if take(UInt8(ascii: "}")) { return .object(members) }
            repeat {
                skipWhitespace()
                guard current == UInt8(ascii: "\"") else { throw SigningError.malformedJWS }
                let name = try string()
                guard !members.contains(where: { StrictJSON.sameBytes($0.name, name) }) else { throw SigningError.malformedJWS }
                skipWhitespace()
                guard take(UInt8(ascii: ":")) else { throw SigningError.malformedJWS }
                skipWhitespace()
                members.append(Member(name: name, value: try value(depth: depth + 1)))
                skipWhitespace()
            } while take(UInt8(ascii: ","))
            guard take(UInt8(ascii: "}")) else { throw SigningError.malformedJWS }
            return .object(members)
        }

        private mutating func array(depth: Int) throws(SigningError) -> StrictJSON {
            index += 1
            var elements: [StrictJSON] = []
            skipWhitespace()
            if take(UInt8(ascii: "]")) { return .array(elements) }
            repeat {
                skipWhitespace()
                elements.append(try value(depth: depth + 1))
                skipWhitespace()
            } while take(UInt8(ascii: ","))
            guard take(UInt8(ascii: "]")) else { throw SigningError.malformedJWS }
            return .array(elements)
        }

        /// Reads a string, resolving its escapes. The cursor is on the opening quotation mark.
        private mutating func string() throws(SigningError) -> String {
            index += 1
            var scalars = String.UnicodeScalarView()
            var raw: [UInt8] = []
            while let byte = current {
                index += 1
                switch byte {
                case UInt8(ascii: "\""):
                    scalars.append(contentsOf: String(decoding: raw, as: UTF8.self).unicodeScalars)
                    return String(scalars)
                case UInt8(ascii: "\\"):
                    scalars.append(contentsOf: String(decoding: raw, as: UTF8.self).unicodeScalars)
                    raw.removeAll(keepingCapacity: true)
                    scalars.append(try escape())
                case 0x00..<0x20:
                    throw SigningError.malformedJWS
                default:
                    raw.append(byte)
                }
            }
            throw SigningError.malformedJWS
        }

        private mutating func escape() throws(SigningError) -> Unicode.Scalar {
            guard let byte = current else { throw SigningError.malformedJWS }
            index += 1
            switch byte {
            case UInt8(ascii: "\""): return "\""
            case UInt8(ascii: "\\"): return "\\"
            case UInt8(ascii: "/"): return "/"
            case UInt8(ascii: "b"): return "\u{08}"
            case UInt8(ascii: "f"): return "\u{0C}"
            case UInt8(ascii: "n"): return "\n"
            case UInt8(ascii: "r"): return "\r"
            case UInt8(ascii: "t"): return "\t"
            case UInt8(ascii: "u"): return try unicodeEscape()
            default: throw SigningError.malformedJWS
            }
        }

        /// Reads the four digits after `\u`, and the second half of a surrogate pair if the first was a high surrogate.
        private mutating func unicodeEscape() throws(SigningError) -> Unicode.Scalar {
            let first = try hexQuad()
            var code = first
            if (0xD800...0xDBFF).contains(first) {
                guard take(UInt8(ascii: "\\")), take(UInt8(ascii: "u")) else { throw SigningError.malformedJWS }
                let second = try hexQuad()
                guard (0xDC00...0xDFFF).contains(second) else { throw SigningError.malformedJWS }
                code = 0x10000 + ((first - 0xD800) << 10) + (second - 0xDC00)
            }
            // A low surrogate on its own is not a scalar, and this initializer says so.
            guard let scalar = Unicode.Scalar(code) else { throw SigningError.malformedJWS }
            return scalar
        }

        private mutating func hexQuad() throws(SigningError) -> UInt32 {
            let digits = 4
            guard index + digits <= bytes.count else { throw SigningError.malformedJWS }
            var code: UInt32 = 0
            for byte in bytes[index..<(index + digits)] {
                guard let digit = Self.hexValue(byte) else { throw SigningError.malformedJWS }
                code = code << 4 | digit
            }
            index += digits
            return code
        }

        private static func hexValue(_ byte: UInt8) -> UInt32? {
            switch byte {
            case UInt8(ascii: "0")...UInt8(ascii: "9"): UInt32(byte - UInt8(ascii: "0"))
            case UInt8(ascii: "a")...UInt8(ascii: "f"): UInt32(byte - UInt8(ascii: "a")) + 10
            case UInt8(ascii: "A")...UInt8(ascii: "F"): UInt32(byte - UInt8(ascii: "A")) + 10
            default: nil
            }
        }

        /// Reads a number in the JSON grammar: `-? (0 | [1-9][0-9]*) (. [0-9]+)? ([eE] [+-]? [0-9]+)?`.
        private mutating func number() throws(SigningError) -> StrictJSON {
            let start = index
            _ = take(UInt8(ascii: "-"))
            if !take(UInt8(ascii: "0")) {
                guard let byte = current, (UInt8(ascii: "1")...UInt8(ascii: "9")).contains(byte) else { throw SigningError.malformedJWS }
                skipDigits()
            }
            if take(UInt8(ascii: ".")) { try requireDigits() }
            if take(UInt8(ascii: "e")) || take(UInt8(ascii: "E")) {
                if !take(UInt8(ascii: "+")) { _ = take(UInt8(ascii: "-")) }
                try requireDigits()
            }
            return .number(String(decoding: bytes[start..<index], as: UTF8.self))
        }

        private mutating func skipDigits() {
            while let byte = current, (UInt8(ascii: "0")...UInt8(ascii: "9")).contains(byte) { index += 1 }
        }

        private mutating func requireDigits() throws(SigningError) {
            let start = index
            skipDigits()
            guard index > start else { throw SigningError.malformedJWS }
        }
    }
}
