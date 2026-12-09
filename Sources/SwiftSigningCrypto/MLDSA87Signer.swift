public import Foundation
public import SwiftSigning

/// Signs with ML-DSA-87 (FIPS 204). The default signer.
///
/// The context label is passed as the FIPS 204 context string. The signature is 4,627 bytes.
///
/// ML-DSA comes from swift-crypto: CryptoKit on Apple operating systems from version 26, and
/// swift-crypto's own implementation elsewhere. On an Apple operating system before 26 every
/// initializer throws `SigningError.algorithmUnavailableOnThisPlatform(_:)`, unless the package
/// was built with the `BackportedMLDSA` trait (see <doc:BackportedMLDSA>), in which case the key
/// comes from swift-crypto's `CryptoExtras`. The seed, the public key, the key ID and the
/// signature are the same bytes either way.
/// Nothing falls back to another algorithm; choosing one is the caller's decision.
///
/// ```swift
/// import SwiftSigning
///
/// let signer = try MLDSA87Signer.generate()
/// let context = try SigningContext("signed-rules.v1")
/// let value = try signer.sign(Data("rules".utf8), context: context)
///
/// let verifier = try KeyRingVerifier(keyRing: KeyRing([signer.publicKey]))
/// try verifier.verify(value, of: Data("rules".utf8), context: context,
///                     policy: .postQuantumOnly, now: Date(timeIntervalSince1970: 1_798_761_600))
/// ```
public struct MLDSA87Signer: Signer, CustomStringConvertible, CustomDebugStringConvertible {
    /// The public half of the key, with its derived ID. Give this to verifiers.
    public let publicKey: PublicKeyRecord

    /// The 32-byte seed the key is generated from: the form a key store keeps. This is the secret.
    public let seed: Data

    private let makeSignature: MLDSASigningKey.Sign

    /// The ID of the signing key.
    public var keyID: KeyID { publicKey.keyID }

    /// Always `SignatureAlgorithm.mldsa87`.
    public var algorithm: SignatureAlgorithm { .mldsa87 }

    /// Loads a key from its seed.
    ///
    /// - Parameter seed: The 32-byte seed (the input to ML-DSA.KeyGen_internal in FIPS 204).
    /// - Throws: `SigningError.algorithmUnavailableOnThisPlatform(_:)` where ML-DSA-87
    ///   is not available; `SigningError.keyMaterial(_:)` if the seed is not 32 bytes.
    public init(seed: some DataProtocol) throws(SigningError) {
        try self.init(seed: seed, support: .current)
    }

    /// Creates a new random key.
    ///
    /// - Returns: A signer holding the new key.
    /// - Throws: `SigningError.algorithmUnavailableOnThisPlatform(_:)` where ML-DSA-87
    ///   is not available.
    public static func generate() throws(SigningError) -> MLDSA87Signer {
        try generate(support: .current)
    }

    init(seed: some DataProtocol, support: PlatformSupport) throws(SigningError) {
        try self.init(seedOrNew: Data(seed), support: support)
    }

    static func generate(support: PlatformSupport) throws(SigningError) -> MLDSA87Signer {
        try MLDSA87Signer(seedOrNew: nil, support: support)
    }

    /// A `nil` seed asks for a new random key. `MLDSAKeys` chooses the implementation.
    private init(seedOrNew seed: Data?, support: PlatformSupport) throws(SigningError) {
        let key = try MLDSAKeys.signingKey(seed: seed, support: support)
        self.seed = key.seed
        self.publicKey = try PublicKeyRecord(
            keyID: KeyID.derived(algorithm: .mldsa87, encodedPublicKey: key.publicKey),
            publicKey: key.publicKey
        )
        self.makeSignature = key.sign
    }

    /// Signs a message for one context.
    ///
    /// - Parameters:
    ///   - message: The bytes to sign.
    ///   - context: The purpose the signature is for; passed as the FIPS 204 context string.
    /// - Returns: The signature with its version, algorithm and key ID.
    /// - Throws: `SigningError.keyMaterial(_:)` if the key cannot produce a signature.
    public func sign(_ message: some DataProtocol, context: SigningContext) throws(SigningError) -> SignedValue {
        do {
            let signature = try makeSignature(Data(message), context.bytes)
            return SignedValue(algorithm: algorithm, keyID: keyID, signature: signature)
        } catch {
            throw SigningError.keyMaterial("the key could not produce a signature")
        }
    }

    /// The raw signature under a context string that a standard's format has already fixed.
    /// Internal: only the JOSE mapping in this module calls it.
    func rawSignature(of message: Data, context: Data) throws -> Data {
        try makeSignature(message, context)
    }

    /// The type and the shortened key ID. Never key material.
    public var description: String { "MLDSA87Signer(\(keyID.shortened))" }

    /// The same as ``description``.
    public var debugDescription: String { description }
}
