import Crypto
public import Foundation
public import SwiftSigning

/// Signs with ECDSA over P-384 and SHA-384 (ES384). Interim: prefer ``MLDSA87Signer``.
///
/// The signature is over ``ES384Framing/framedMessage(_:context:)`` and is encoded as 96 bytes,
/// r then s. A verifier accepts it only under a policy that gives ES384 a removal date.
///
/// ```swift
/// import SwiftSigning
///
/// let signer = try ECDSAP384Signer.generate()
/// let context = try SigningContext("signed-rules.v1")
/// let value = try signer.sign(Data("rules".utf8), context: context)
/// print(value.algorithm.rawValue)   // "ES384"
/// ```
public struct ECDSAP384Signer: Signer, CustomStringConvertible, CustomDebugStringConvertible {
    /// The public half of the key, with its derived ID. Give this to verifiers.
    public let publicKey: PublicKeyRecord

    private let key: P384.Signing.PrivateKey

    /// The ID of the signing key.
    public var keyID: KeyID { publicKey.keyID }

    /// Always `SignatureAlgorithm.ecdsaP384SHA384`.
    public var algorithm: SignatureAlgorithm { .ecdsaP384SHA384 }

    /// The private scalar, 48 bytes: the form a key store keeps. This is the secret.
    public var rawScalar: Data { key.rawRepresentation }

    /// Loads a key from its raw private scalar.
    ///
    /// - Parameter rawScalar: 48 bytes, big-endian, in the range 1 to n-1.
    /// - Throws: `SigningError.keyMaterial(_:)` if the bytes are not a P-384 scalar.
    public init(rawScalar: some DataProtocol) throws(SigningError) {
        guard rawScalar.count == KeySizes.p384Scalar else { throw SigningError.keyMaterial(Self.notAScalar) }
        do {
            try self.init(key: P384.Signing.PrivateKey(rawRepresentation: Data(rawScalar)))
        } catch {
            throw SigningError.keyMaterial(Self.notAScalar)
        }
    }

    /// Creates a new random key.
    ///
    /// - Returns: A signer holding the new key.
    /// - Throws: `SigningError` if the new key's ID cannot be derived.
    public static func generate() throws(SigningError) -> ECDSAP384Signer {
        try ECDSAP384Signer(key: P384.Signing.PrivateKey())
    }

    private init(key: P384.Signing.PrivateKey) throws(SigningError) {
        self.key = key
        self.publicKey = try PublicKeyRecord(
            algorithm: .ecdsaP384SHA384,
            encodedPublicKey: key.publicKey.x963Representation
        )
    }

    private static let notAScalar = "not a P-384 private scalar"

    /// Signs a message for one context.
    ///
    /// - Parameters:
    ///   - message: The bytes to sign.
    ///   - context: The purpose the signature is for.
    /// - Returns: The signature with its version, algorithm and key ID.
    /// - Throws: `SigningError.keyMaterial(_:)` if the key cannot produce a signature.
    public func sign(_ message: some DataProtocol, context: SigningContext) throws(SigningError) -> SignedValue {
        do {
            let signature = try key.signature(for: ES384Framing.framedMessage(message, context: context))
            return SignedValue(algorithm: algorithm, keyID: keyID, signature: signature.rawRepresentation)
        } catch {
            throw SigningError.keyMaterial("the key could not produce a signature")
        }
    }

    /// The raw signature, r then s, over a digest that a standard's format has already fixed.
    /// Internal: only the JOSE mapping in this module calls it.
    func rawSignature(overDigest digest: SHA384Digest) throws -> Data {
        try key.signature(for: digest).rawRepresentation
    }

    /// The type and the shortened key ID. Never key material.
    public var description: String { "ECDSAP384Signer(\(keyID.shortened))" }

    /// The same as ``description``.
    public var debugDescription: String { description }
}
