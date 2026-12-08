public import Foundation

/// Something that signs with one key.
///
/// A signer always says which key and which algorithm it used, in the ``SignedValue`` it returns.
public protocol Signer: Sendable {
    /// The ID of the key this signer signs with.
    var keyID: KeyID { get }

    /// The algorithm this signer signs with.
    var algorithm: SignatureAlgorithm { get }

    /// Signs a message for one purpose.
    ///
    /// - Parameters:
    ///   - message: The bytes to sign.
    ///   - context: The purpose the signature is for. A signature does not verify under another context.
    /// - Returns: The signature with its version, algorithm and key ID.
    /// - Throws: ``SigningError`` if the algorithm is unavailable or the signature cannot be produced.
    func sign(_ message: some DataProtocol, context: SigningContext) throws(SigningError) -> SignedValue
}

/// Something that verifies signed values against a set of public keys.
///
/// A verifier fails closed: it returns normally only when the signature is valid for the
/// message and context, under a key the ring holds, with an algorithm the policy allows today.
public protocol Verifier: Sendable {
    /// Verifies a signed value.
    ///
    /// - Parameters:
    ///   - value: The signature and its version, algorithm and key ID.
    ///   - message: The bytes that were signed.
    ///   - context: The purpose the signature must have been made for.
    ///   - policy: The algorithms the caller accepts and their removal dates.
    ///   - now: The time at which removal dates are judged. Implementations never read a clock.
    /// - Throws: ``SigningError`` naming the first check that failed.
    func verify(
        _ value: SignedValue,
        of message: some DataProtocol,
        context: SigningContext,
        policy: VerificationPolicy,
        now: Date
    ) throws(SigningError)
}
