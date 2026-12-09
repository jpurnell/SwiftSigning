import Foundation
import SwiftSigning

/// The JOSE header of a compact JWS: what this package writes, and what it reads of one.
///
/// Written, a header is these members in this order, with no whitespace and nothing escaped:
/// `alg`, then `typ` if there is one, then `kid` or `jwk`. The bytes are pinned by golden tests,
/// because they are part of what is signed.
struct JOSEHeader: Sendable, Equatable {
    /// How the signing key is named in a header.
    enum KeyReference: Sendable, Equatable {
        case identifier(String)
        case embedded(JSONWebKey)
    }

    let algorithm: SignatureAlgorithm
    let type: String?
    let keyIdentifier: String?
    let embeddedKey: StrictJSON?

    /// The longest `kid` or `typ` this package writes, in bytes. A derived key ID is 104.
    static let maximumTextLength = 256

    /// The header's bytes.
    ///
    /// - Throws: `SigningError.malformedJWS` if the type or the key identifier is empty, too
    ///   long, or has a character that JSON would have to escape. They are refused, not escaped,
    ///   so that there is one way to write a header.
    static func encoded(algorithm: SignatureAlgorithm, type: String?, key: KeyReference) throws(SigningError) -> Data {
        var text = "{\"alg\":\"\(JOSEAlgorithm.name(of: algorithm))\""
        if let type {
            try requireWritable(type)
            text += ",\"typ\":\"\(type)\""
        }
        switch key {
        case .identifier(let identifier):
            try requireWritable(identifier)
            text += ",\"kid\":\"\(identifier)\""
        case .embedded(let jwk):
            text += ",\"jwk\":\(jwk.canonicalJSON)"
        }
        return Data((text + "}").utf8)
    }

    /// Printable ASCII without the quotation mark and the backslash: text that is its own JSON string.
    private static func requireWritable(_ text: String) throws(SigningError) {
        let bytes = text.utf8
        let writable = bytes.allSatisfy { (0x20...0x7E).contains($0) && $0 != UInt8(ascii: "\"") && $0 != UInt8(ascii: "\\") }
        guard !bytes.isEmpty, bytes.count <= maximumTextLength, writable else { throw SigningError.malformedJWS }
    }

    /// Reads a header.
    ///
    /// The `alg` is turned into an algorithm this package can name and nothing more: it selects
    /// nothing until the caller's policy has allowed it. Parameters this package does not know
    /// are ignored, as RFC 7515 says, unless `crit` is present; no critical extension is
    /// understood here, so any `crit` makes the token invalid.
    ///
    /// - Throws: `SigningError.malformedJWS`, `.unrecognizedAlgorithm` or `.unsupportedCriticalHeader`.
    init(_ bytes: Data) throws(SigningError) {
        let value = try StrictJSON.parse(bytes)
        guard value.members != nil else { throw SigningError.malformedJWS }
        guard let algorithmMember = value.member("alg") else { throw SigningError.unrecognizedAlgorithm }
        guard case .string(let name) = algorithmMember else { throw SigningError.malformedJWS }
        guard let algorithm = JOSEAlgorithm.algorithm(named: name) else { throw SigningError.unrecognizedAlgorithm }
        guard value.member("crit") == nil else { throw SigningError.unsupportedCriticalHeader }
        self.algorithm = algorithm
        self.type = try Self.optionalString("typ", of: value)
        self.keyIdentifier = try Self.optionalString("kid", of: value)
        self.embeddedKey = value.member("jwk")
    }

    private static func optionalString(_ name: String, of value: StrictJSON) throws(SigningError) -> String? {
        guard let member = value.member(name) else { return nil }
        guard case .string(let text) = member else { throw SigningError.malformedJWS }
        return text
    }
}
