public import Foundation

/// A signature with everything needed to check it: format version, algorithm, key ID.
///
/// This is the format for places where no standard fixes one (signed rules, attestations,
/// internal tokens). There is no way to build a value without an algorithm and a key ID.
///
/// The algorithm field selects a key. It never decides what is accepted: a
/// ``VerificationPolicy`` does that.
///
/// ## Encoding
///
/// ``encoded()`` produces one JSON object with exactly four members in name order, no
/// whitespace, the signature in standard base64 with padding, and no escaped characters:
///
/// ```
/// {"algorithm":"ML-DSA-87","keyID":"mldsa87:…","signature":"…","version":1}
/// ```
///
/// ``init(encoded:)`` reads that form, in any member order and with any whitespace, and ignores
/// members it does not know. The message and the context are not part of the value.
public struct SignedValue: Sendable, Codable, Equatable {
    /// The format version this package writes.
    public static let currentVersion: UInt8 = 1

    /// The longest encoding ``init(encoded:)`` will parse, in bytes.
    ///
    /// An ML-DSA-87 value encodes to 6,339 bytes; this leaves room for larger signatures and
    /// bounds what an untrusted input can make the parser read.
    public static let maximumEncodedLength = 16_384

    /// The format version. Verification refuses any version other than ``currentVersion``.
    public let version: UInt8

    /// The algorithm the signer says it used.
    public let algorithm: SignatureAlgorithm

    /// The ID of the key the signer says it used.
    public let keyID: KeyID

    /// The signature bytes, in the algorithm's own encoding.
    public let signature: Data

    /// Creates a value at the current format version.
    ///
    /// - Parameters:
    ///   - algorithm: The algorithm the signature was made with.
    ///   - keyID: The ID of the signing key.
    ///   - signature: The signature bytes.
    public init(algorithm: SignatureAlgorithm, keyID: KeyID, signature: Data) {
        self.init(version: Self.currentVersion, algorithm: algorithm, keyID: keyID, signature: signature)
    }

    /// Creates a value with an explicit format version, for a value read from storage.
    ///
    /// - Parameters:
    ///   - version: The format version that was stored.
    ///   - algorithm: The algorithm the signature was made with.
    ///   - keyID: The ID of the signing key.
    ///   - signature: The signature bytes.
    public init(version: UInt8, algorithm: SignatureAlgorithm, keyID: KeyID, signature: Data) {
        self.version = version
        self.algorithm = algorithm
        self.keyID = keyID
        self.signature = signature
    }

    /// The canonical encoding: see the type's discussion for the exact form.
    ///
    /// The same value always encodes to the same bytes, on every platform.
    ///
    /// - Returns: The JSON object as UTF-8.
    public func encoded() -> Data {
        // Written out by hand and not through an encoder, so that no encoder option or
        // platform difference can move a byte. Every member is validated ASCII that needs no
        // escaping: an algorithm name, a key ID, standard base64 and a small integer.
        let text = "{\"algorithm\":\"\(algorithm.rawValue)\",\"keyID\":\"\(keyID.rawValue)\","
            + "\"signature\":\"\(signature.base64EncodedString())\",\"version\":\(version)}"
        return Data(text.utf8)
    }

    /// Reads a value from its JSON encoding.
    ///
    /// - Parameter encoded: The bytes of one JSON object, at most ``maximumEncodedLength`` long.
    /// - Throws: ``SigningError/malformedEnvelope`` if the bytes are too long, are not such an
    ///   object, name an unknown algorithm, or carry a malformed key ID or signature.
    public init(encoded: some DataProtocol) throws(SigningError) {
        guard encoded.count <= Self.maximumEncodedLength else { throw SigningError.malformedEnvelope }
        do {
            self = try JSONDecoder().decode(SignedValue.self, from: Data(encoded))
        } catch {
            throw SigningError.malformedEnvelope
        }
    }

    private enum CodingKeys: String, CodingKey {
        case algorithm, keyID, signature, version
    }

    /// Decodes the four members; the signature is a base64 string whatever the decoder's data strategy.
    ///
    /// - Parameter decoder: The decoder to read from.
    /// - Throws: `DecodingError` if a member is missing or malformed.
    public init(from decoder: any Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        let version = try container.decode(UInt8.self, forKey: .version)
        let algorithm = try container.decode(SignatureAlgorithm.self, forKey: .algorithm)
        let keyID = try container.decode(KeyID.self, forKey: .keyID)
        let text = try container.decode(String.self, forKey: .signature)
        guard let signature = Data(base64Encoded: text) else {
            throw DecodingError.dataCorruptedError(forKey: .signature, in: container, debugDescription: "not base64")
        }
        self.init(version: version, algorithm: algorithm, keyID: keyID, signature: signature)
    }

    /// Encodes the four members; the signature is a base64 string whatever the encoder's data strategy.
    ///
    /// - Parameter encoder: The encoder to write to.
    public func encode(to encoder: any Encoder) throws {
        var container = encoder.container(keyedBy: CodingKeys.self)
        try container.encode(algorithm, forKey: .algorithm)
        try container.encode(keyID, forKey: .keyID)
        try container.encode(signature.base64EncodedString(), forKey: .signature)
        try container.encode(version, forKey: .version)
    }
}
