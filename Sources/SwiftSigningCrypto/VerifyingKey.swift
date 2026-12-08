import Crypto
import Foundation
import SwiftSigning

/// A public key in the form it is verified with, or the reason it cannot be.
enum VerifyingKey: Sendable {
    /// Checks an ML-DSA signature: signature, message, context string.
    typealias MLDSACheck = @Sendable (_ signature: Data, _ message: Data, _ context: Data) -> Bool

    case ecdsaP384(P384.Signing.PublicKey)
    case mldsa(MLDSACheck)
    /// The key is well-sized for an algorithm this platform, or this build, does not have.
    case unavailable(SignatureAlgorithm)
    /// The algorithm can be named, but there is no verifier for it.
    case notImplemented(SignatureAlgorithm)

    /// Reads an encoded public key.
    ///
    /// - Throws: `SigningError.keyMaterial` if the bytes are not a key of that algorithm.
    static func parse(
        _ algorithm: SignatureAlgorithm,
        _ encoded: Data,
        support: PlatformSupport
    ) throws(SigningError) -> VerifyingKey {
        switch algorithm {
        case .ecdsaP384SHA384:
            return .ecdsaP384(try p384Key(encoded))
        case .mldsa87:
            guard encoded.count == KeySizes.mldsa87PublicKey else { throw SigningError.keyMaterial(MLDSAKeys.notAPublicKey) }
            return try MLDSAKeys.verifyingKey(algorithm, encoded, support: support)
        case .mldsa65:
            guard encoded.count == KeySizes.mldsa65PublicKey else { throw SigningError.keyMaterial(MLDSAKeys.notAPublicKey) }
            return try MLDSAKeys.verifyingKey(algorithm, encoded, support: support)
        case .rsaPSS3072SHA384:
            return .notImplemented(algorithm)
        }
    }

    private static let notAP384Key = "not an X9.63 uncompressed P-384 public key"

    private static func p384Key(_ encoded: Data) throws(SigningError) -> P384.Signing.PublicKey {
        // One key, one encoding, one ID: the compressed and raw forms are refused.
        guard encoded.count == KeySizes.p384PublicKeyX963, encoded.first == KeySizes.x963UncompressedTag else {
            throw SigningError.keyMaterial(notAP384Key)
        }
        do {
            return try P384.Signing.PublicKey(x963Representation: encoded)
        } catch {
            throw SigningError.keyMaterial(notAP384Key)
        }
    }
}
