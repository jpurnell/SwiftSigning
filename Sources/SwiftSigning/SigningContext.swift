public import Foundation

/// The purpose a signature is made for, as a mandatory label.
///
/// A signature made under one context does not verify under another, so a value signed as a
/// rule file cannot be replayed as a release attestation. The label is 1 to 255 bytes of UTF-8,
/// for example `"signed-rules.v1"`. It is not secret.
///
/// Two contexts are equal when their bytes are equal. Canonically equivalent spellings of the
/// same text (a precomposed and a decomposed "é") are different contexts, because the bytes are
/// what gets signed. Prefer ASCII labels.
///
/// ```swift
/// let context = try SigningContext("signed-rules.v1")
/// print(context.bytes.count)   // 15
/// ```
public struct SigningContext: Sendable, Hashable {
    /// The longest label, in bytes of UTF-8. It is the longest context string FIPS 204 allows.
    public static let maximumByteCount = 255

    /// The label as it was given.
    public let label: String

    /// The label's UTF-8 bytes: what is bound into the signature.
    public let bytes: Data

    /// Creates a context from a label.
    ///
    /// - Parameter label: 1 to 255 bytes of UTF-8.
    /// - Throws: ``SigningError/invalidContext`` if the label is empty or too long.
    public init(_ label: String) throws(SigningError) {
        let bytes = Data(label.utf8)
        guard !bytes.isEmpty, bytes.count <= Self.maximumByteCount else { throw SigningError.invalidContext }
        self.label = label
        self.bytes = bytes
    }

    /// Whether two contexts have the same bytes.
    ///
    /// - Parameters:
    ///   - lhs: A context.
    ///   - rhs: Another context.
    /// - Returns: `true` if the UTF-8 bytes of the labels are identical.
    public static func == (lhs: SigningContext, rhs: SigningContext) -> Bool {
        lhs.bytes == rhs.bytes
    }

    /// Hashes the context's bytes.
    ///
    /// - Parameter hasher: The hasher to feed.
    public func hash(into hasher: inout Hasher) {
        hasher.combine(bytes)
    }
}
