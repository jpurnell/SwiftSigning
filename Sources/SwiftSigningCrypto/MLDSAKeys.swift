import Foundation
import SwiftSigning

/// An ML-DSA-87 private key in the form the signer keeps it, whichever implementation made it.
struct MLDSASigningKey: Sendable {
    /// Makes a signature: message, context string.
    typealias Sign = @Sendable (_ message: Data, _ context: Data) throws -> Data

    /// The 32-byte seed (FIPS 204, the input to ML-DSA.KeyGen_internal).
    let seed: Data

    /// The FIPS 204 encoding of the public key.
    let publicKey: Data

    let sign: Sign
}

/// Chooses the ML-DSA implementation. Both produce and accept the same bytes: the seed, the
/// public key encoding and the signature encoding are fixed by FIPS 204, so a key or a
/// signature from one is a key or a signature for the other.
enum MLDSAKeys {
    static let notASeed = "not a 32-byte ML-DSA seed"
    static let notAPublicKey = "not a FIPS 204 public key of this parameter set"

    /// Loads an ML-DSA-87 key from its seed, or makes a new one if `seed` is `nil`.
    ///
    /// - Throws: `SigningError.algorithmUnavailableOnThisPlatform` before the seed is looked
    ///   at, if there is no implementation; `SigningError.keyMaterial` for a bad seed.
    static func signingKey(seed: Data?, support: PlatformSupport) throws(SigningError) -> MLDSASigningKey {
        switch support.mldsa {
        case .native: try NativeMLDSA.signingKey(seed: seed)
        case .backported: try BackportedMLDSA.signingKey(seed: seed)
        case .unavailable: throw SigningError.algorithmUnavailableOnThisPlatform(.mldsa87)
        }
    }

    /// Reads an ML-DSA-87 or ML-DSA-65 public key whose length has already been checked.
    ///
    /// - Returns: A key that verifies, or `.unavailable` if there is no implementation.
    /// - Throws: `SigningError.keyMaterial` if the bytes are not a public key.
    static func verifyingKey(
        _ algorithm: SignatureAlgorithm,
        _ encoded: Data,
        support: PlatformSupport
    ) throws(SigningError) -> VerifyingKey {
        switch support.mldsa {
        case .native: try NativeMLDSA.verifyingKey(algorithm, encoded)
        case .backported: try BackportedMLDSA.verifyingKey(algorithm, encoded)
        case .unavailable: .unavailable(algorithm)
        }
    }
}
