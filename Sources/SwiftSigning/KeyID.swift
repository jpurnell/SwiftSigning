public import Foundation

/// The identifier of a public key: derived from the key, never chosen.
///
/// A key ID is the algorithm's prefix, a colon, and the whole SHA-384 digest of the encoded
/// public key as 96 lowercase hex digits, for example `mldsa87:9f2c…`. Two parties holding the
/// same public key compute the same ID, and an ID cannot be reused for a different key.
///
/// This module does not hash, so it cannot derive an ID from a key. It validates the form and
/// builds an ID from a digest that was computed elsewhere; the derivation from key bytes is in
/// `SwiftSigningCrypto`.
///
/// ```swift
/// let id = try KeyID("mldsa87:" + String(repeating: "0a", count: 48))
/// print(id.algorithm)     // mldsa87
/// print(id.shortened)     // "mldsa87:0a0a0a0a0a0a0a0a…"
/// ```
public struct KeyID: Hashable, Sendable, Codable, CustomStringConvertible {
    /// The length of a SHA-384 digest in bytes. The whole digest is used; nothing is truncated.
    public static let digestByteCount = 48

    /// The number of hex digits of the digest that ``shortened`` shows.
    public static let shortenedHexDigitCount = 16

    /// The full identifier: prefix, colon, 96 lowercase hex digits.
    public let rawValue: String

    /// The algorithm the key belongs to, taken from the prefix.
    public let algorithm: SignatureAlgorithm

    /// Validates and wraps a key ID in its text form.
    ///
    /// - Parameter rawValue: The identifier, for example `"mldsa87:"` followed by 96 lowercase hex digits.
    /// - Throws: ``SigningError/malformedKeyID`` if the prefix names no algorithm, or the digest is
    ///   not exactly 96 lowercase hex digits.
    public init(_ rawValue: String) throws(SigningError) {
        let parts = rawValue.split(separator: ":", maxSplits: 1, omittingEmptySubsequences: false)
        guard parts.count == 2, let prefix = parts.first, let digest = parts.last else {
            throw SigningError.malformedKeyID
        }
        guard let algorithm = SignatureAlgorithm(keyIDPrefix: String(prefix)) else {
            throw SigningError.malformedKeyID
        }
        let digits = digest.utf8
        guard digits.count == Self.digestByteCount * 2, digits.allSatisfy(Self.isLowercaseHexDigit) else {
            throw SigningError.malformedKeyID
        }
        self.rawValue = rawValue
        self.algorithm = algorithm
    }

    /// Builds the ID of a key from the SHA-384 digest of its encoded public key.
    ///
    /// - Parameters:
    ///   - algorithm: The key's algorithm.
    ///   - publicKeyDigest: The SHA-384 digest of the encoded public key: exactly 48 bytes.
    /// - Throws: ``SigningError/malformedKeyID`` if the digest is not 48 bytes.
    public init(algorithm: SignatureAlgorithm, publicKeyDigest: some DataProtocol) throws(SigningError) {
        guard publicKeyDigest.count == Self.digestByteCount else { throw SigningError.malformedKeyID }
        let hex = publicKeyDigest.map(Self.hexPair).joined()
        self.rawValue = algorithm.keyIDPrefix + ":" + hex
        self.algorithm = algorithm
    }

    /// The digest part of the ID: 96 lowercase hex digits.
    public var digestHex: String {
        String(rawValue.dropFirst(algorithm.keyIDPrefix.count + 1))
    }

    /// A short form for logs and messages: the prefix and the first 16 hex digits.
    ///
    /// For display only. It is not a key ID, does not parse as one, and nothing matches on it.
    public var shortened: String {
        algorithm.keyIDPrefix + ":" + digestHex.prefix(Self.shortenedHexDigitCount) + "…"
    }

    /// The full identifier.
    public var description: String { rawValue }

    /// Decodes a key ID from a single string, validating it.
    ///
    /// - Parameter decoder: The decoder to read from.
    /// - Throws: `DecodingError.dataCorrupted` if the string is not a key ID.
    public init(from decoder: any Decoder) throws {
        let container = try decoder.singleValueContainer()
        let text = try container.decode(String.self)
        do {
            self = try KeyID(text)
        } catch {
            throw DecodingError.dataCorruptedError(in: container, debugDescription: "not a key ID")
        }
    }

    /// Encodes the key ID as a single string.
    ///
    /// - Parameter encoder: The encoder to write to.
    public func encode(to encoder: any Encoder) throws {
        var container = encoder.singleValueContainer()
        try container.encode(rawValue)
    }

    private static func isLowercaseHexDigit(_ byte: UInt8) -> Bool {
        (UInt8(ascii: "0")...UInt8(ascii: "9")).contains(byte) || (UInt8(ascii: "a")...UInt8(ascii: "f")).contains(byte)
    }

    private static func hexPair(_ byte: UInt8) -> String {
        let digits = String(byte, radix: 16)
        return byte < 0x10 ? "0" + digits : digits
    }
}
