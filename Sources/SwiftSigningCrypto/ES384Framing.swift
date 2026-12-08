public import Foundation
public import SwiftSigning

/// How a signing context is bound into an ES384 signature.
///
/// ECDSA has no context parameter, so the context is put in front of the message before it is
/// signed. This is the one framing rule that belongs to this package and not to a standard.
///
/// The bytes that are signed, and hashed with SHA-384 by ECDSA, are:
///
/// ```
/// length || label || message
/// ```
///
/// - `length` is exactly one byte: the number of bytes in `label`, as an unsigned integer.
///   It is never zero and never more than 255, because a `SigningContext` is 1 to 255 bytes.
/// - `label` is the context label's UTF-8 bytes, with no terminator.
/// - `message` is the message bytes, unchanged, with no length of its own.
///
/// Because the label's length comes first, no byte can be moved between the label and the
/// message without changing what is signed. For the label `"a"` and the message `"b"` the
/// framed bytes are `01 61 62`.
///
/// ML-DSA does not use this rule: there the label is passed as the FIPS 204 context string.
public enum ES384Framing {
    /// The bytes an ES384 signature is made over.
    ///
    /// - Parameters:
    ///   - message: The message being signed or verified.
    ///   - context: The context the signature is bound to.
    /// - Returns: One length byte, the label, then the message.
    public static func framedMessage(_ message: some DataProtocol, context: SigningContext) -> Data {
        var framed = Data(capacity: 1 + context.bytes.count + message.count)
        // The initializer of SigningContext guarantees 1...255, so the conversion is exact.
        framed.append(UInt8(truncatingIfNeeded: context.bytes.count))
        framed.append(context.bytes)
        framed.append(contentsOf: message)
        return framed
    }
}
