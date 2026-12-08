import Crypto
import Foundation
import SwiftSigning

/// ML-DSA from swift-crypto's `Crypto` product: CryptoKit on Apple operating systems from
/// version 26, and swift-crypto's own implementation elsewhere.
enum NativeMLDSA {
    /// Whether `MLDSA87` and `MLDSA65` exist in this process. Always true off Apple platforms.
    static var isAvailable: Bool {
        if #available(macOS 26.0, iOS 26.0, tvOS 26.0, watchOS 26.0, visionOS 26.0, *) { return true }
        return false
    }

    static func signingKey(seed: Data?) throws(SigningError) -> MLDSASigningKey {
        guard #available(macOS 26.0, iOS 26.0, tvOS 26.0, watchOS 26.0, visionOS 26.0, *) else {
            throw SigningError.algorithmUnavailableOnThisPlatform(.mldsa87)
        }
        if let seed, seed.count != KeySizes.mldsaSeed { throw SigningError.keyMaterial(MLDSAKeys.notASeed) }
        let key: MLDSA87.PrivateKey
        do {
            if let seed {
                key = try MLDSA87.PrivateKey(seedRepresentation: seed, publicKey: nil)
            } else {
                key = try MLDSA87.PrivateKey()
            }
        } catch {
            throw SigningError.keyMaterial(MLDSAKeys.notASeed)
        }
        return MLDSASigningKey(seed: key.seedRepresentation, publicKey: key.publicKey.rawRepresentation) { message, context in
            try key.signature(for: message, context: context)
        }
    }

    static func verifyingKey(_ algorithm: SignatureAlgorithm, _ encoded: Data) throws(SigningError) -> VerifyingKey {
        guard #available(macOS 26.0, iOS 26.0, tvOS 26.0, watchOS 26.0, visionOS 26.0, *) else {
            return .unavailable(algorithm)
        }
        do {
            if algorithm == .mldsa65 {
                let key = try MLDSA65.PublicKey(rawRepresentation: encoded)
                return .mldsa { signature, message, context in
                    key.isValidSignature(signature, for: message, context: context)
                }
            }
            let key = try MLDSA87.PublicKey(rawRepresentation: encoded)
            return .mldsa { signature, message, context in
                key.isValidSignature(signature, for: message, context: context)
            }
        } catch {
            throw SigningError.keyMaterial(MLDSAKeys.notAPublicKey)
        }
    }
}
