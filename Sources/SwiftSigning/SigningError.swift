/// Every way signing, verification or the construction of a value in this package fails.
///
/// Verification fails closed: each refusal has its own case, and there is no case that means
/// "verified with reservations". Associated values are key IDs and algorithm names, which are
/// public; no case carries key material, a signature or a message.
public enum SigningError: Error, Sendable, Equatable {
    /// The key ring holds no key with this ID.
    case unknownKey(KeyID)

    /// The verification policy does not allow this algorithm.
    case algorithmNotAllowed(SignatureAlgorithm)

    /// The policy allows this algorithm only until a removal date, and that day has passed.
    case interimAlgorithmExpired(SignatureAlgorithm)

    /// The value's algorithm field names a different algorithm from the key its key ID selects.
    case algorithmKeyMismatch

    /// The value's format version is not one this package reads.
    case unsupportedVersion(UInt8)

    /// A signing context label was empty or longer than 255 bytes of UTF-8.
    case invalidContext

    /// The signature does not verify for this message, context and key.
    case invalidSignature

    /// The algorithm has an implementation, but not on this platform or operating system version.
    ///
    /// Nothing falls back to another algorithm when this is thrown.
    case algorithmUnavailableOnThisPlatform(SignatureAlgorithm)

    /// Key bytes could not be used. The string says why and never contains key material.
    case keyMaterial(String)

    /// A string is not a key ID: an algorithm prefix, a colon and 96 lowercase hex digits.
    case malformedKeyID

    /// A key ring was given two records with the same key ID.
    case duplicateKey(KeyID)

    /// A policy allowed an interim algorithm without giving it a removal date.
    case interimAlgorithmRequiresRemovalDate(SignatureAlgorithm)

    /// Bytes offered as an encoded ``SignedValue`` are not one.
    case malformedEnvelope

    /// The algorithm can be named, but nothing in this package implements the requested operation for it.
    case algorithmNotImplemented(SignatureAlgorithm)
}
