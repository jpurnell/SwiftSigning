import Crypto
import Foundation
import SwiftSigning

/// A public key in the form it is verified with, or the reason it cannot be.
enum VerifyingKey: Sendable {
    /// Checks an ML-DSA signature: signature, message, context string.
    typealias MLDSACheck = @Sendable (_ signature: Data, _ message: Data, _ context: Data) -> Bool

    case ecdsaP384(P384.Signing.PublicKey)
    /// A key of the algorithm kept for a counterparty that dictates it. Only a compact JWS is verified with it.
    case ecdsaP256(P256.Signing.PublicKey)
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
        case .ecdsaP256SHA256:
            return .ecdsaP256(try p256Key(encoded))
        }
    }

    private static let notAP256Key = "not an X9.63 uncompressed P-256 public key"

    private static func p256Key(_ encoded: Data) throws(SigningError) -> P256.Signing.PublicKey {
        guard encoded.count == KeySizes.p256PublicKeyX963, encoded.first == KeySizes.x963UncompressedTag else {
            throw SigningError.keyMaterial(notAP256Key)
        }
        do {
            return try P256.Signing.PublicKey(x963Representation: encoded)
        } catch {
            throw SigningError.keyMaterial(notAP256Key)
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

/// The keys of a ring, each read once and each checked against its ID.
struct ParsedKeyRing: Sendable {
    let keyRing: KeyRing
    let keys: [KeyID: VerifyingKey]

    /// - Throws: `SigningError.keyMaterial(_:)` if a record's ID is not the digest of its key, or
    ///   its bytes are not a public key of its algorithm.
    init(_ keyRing: KeyRing, support: PlatformSupport) throws(SigningError) {
        var keys: [KeyID: VerifyingKey] = [:]
        for id in keyRing.keyIDs {
            guard let record = keyRing.record(for: id) else { continue }
            keys[id] = try Self.parse(record, support: support)
        }
        self.keyRing = keyRing
        self.keys = keys
    }

    /// Reads one record, refusing an ID that was not derived from the key.
    static func parse(_ record: PublicKeyRecord, support: PlatformSupport) throws(SigningError) -> VerifyingKey {
        let derived = try KeyID.derived(algorithm: record.algorithm, encodedPublicKey: record.publicKey)
        guard derived == record.keyID else {
            throw SigningError.keyMaterial("the key ID is not the digest of the public key")
        }
        return try VerifyingKey.parse(record.algorithm, record.publicKey, support: support)
    }
}
