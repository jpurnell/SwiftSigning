import Foundation
import SwiftSigning

// Two conditions, and both are needed.
//
// `BackportedMLDSA` is the package trait: the consumer asked for the backport, and
// `CryptoExtras` is linked. It cannot stand alone, because SwiftPM also sets it when it builds
// symbol graphs (`swift package dump-symbol-graph`, and so the documentation plugin), whatever
// traits were asked for; a file that named `_MLDSA87` on the trait's word alone would not
// compile there against released swift-crypto.
//
// `canImport(CryptoExtras, _version: 5.2.100)` is whether the swift-crypto that resolved can
// have the types. Released swift-crypto does not; the fork that does is tagged with Apple's
// version and a patch number of 100 or more. The check is a lower bound only, on purpose: a
// later release without the types then fails to compile here, which is noticed, where an upper
// bound would quietly leave the backport out of a build that asked for it. When that happens,
// or when the types ship upstream, this version number is the edit.
#if BackportedMLDSA && canImport(CryptoExtras, _version: 5.2.100)
import CryptoExtras

/// ML-DSA for Apple operating systems before 26, from `_MLDSA87` and `_MLDSA65` in
/// swift-crypto's `CryptoExtras`.
///
/// This is the only file in the package that names those types. It does so only when the
/// package is built with the `BackportedMLDSA` trait against a swift-crypto that has them;
/// otherwise the other definition of this type, below, reports ML-DSA as unavailable.
///
/// If the API ever ships upstream under other names, this file is the edit.
enum BackportedMLDSA {
    /// Whether the backport is compiled into this build.
    static let isBuilt = true

    static func signingKey(seed: Data?) throws(SigningError) -> MLDSASigningKey {
        if let seed, seed.count != KeySizes.mldsaSeed { throw SigningError.keyMaterial(MLDSAKeys.notASeed) }
        let key: _MLDSA87.PrivateKey
        do {
            if let seed {
                key = try _MLDSA87.PrivateKey(seedRepresentation: seed, publicKey: nil)
            } else {
                key = try _MLDSA87.PrivateKey()
            }
        } catch {
            throw SigningError.keyMaterial(MLDSAKeys.notASeed)
        }
        return MLDSASigningKey(seed: key.seedRepresentation, publicKey: key.publicKey.rawRepresentation) { message, context in
            try key.signature(for: message, context: context)
        }
    }

    static func verifyingKey(_ algorithm: SignatureAlgorithm, _ encoded: Data) throws(SigningError) -> VerifyingKey {
        do {
            if algorithm == .mldsa65 {
                let key = try _MLDSA65.PublicKey(rawRepresentation: encoded)
                return .mldsa { signature, message, context in
                    key.isValidSignature(signature, for: message, context: context)
                }
            }
            let key = try _MLDSA87.PublicKey(rawRepresentation: encoded)
            return .mldsa { signature, message, context in
                key.isValidSignature(signature, for: message, context: context)
            }
        } catch {
            throw SigningError.keyMaterial(MLDSAKeys.notAPublicKey)
        }
    }
}
#else
/// The backport, in a build that does not carry it: without the `BackportedMLDSA` trait, or
/// with it against a swift-crypto that has no `_MLDSA87`. Everything reports ML-DSA as
/// unavailable, and nothing is substituted.
enum BackportedMLDSA {
    /// Whether the backport is compiled into this build.
    static let isBuilt = false

    static func signingKey(seed: Data?) throws(SigningError) -> MLDSASigningKey {
        throw SigningError.algorithmUnavailableOnThisPlatform(.mldsa87)
    }

    static func verifyingKey(_ algorithm: SignatureAlgorithm, _ encoded: Data) throws(SigningError) -> VerifyingKey {
        .unavailable(algorithm)
    }
}
#endif
