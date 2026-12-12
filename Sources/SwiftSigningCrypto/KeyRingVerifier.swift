import Crypto
public import Foundation
public import SwiftSigning

/// Verifies signed values against the public keys in a key ring.
///
/// Construction reads every key once and refuses a record whose ID is not the digest of its
/// key, so an ID is never taken on trust. Verification then runs the checks of
/// `KeyRing.selectKey(for:policy:now:)` and, only if they pass, the signature check.
///
/// How the context is bound:
/// - ML-DSA-87 and ML-DSA-65: the label is the FIPS 204 context string.
/// - ES384: the signature is over ``ES384Framing/framedMessage(_:context:)``, and is 96 bytes, r then s.
///
/// Nothing falls back. An ML-DSA value on a platform without ML-DSA throws
/// `SigningError.algorithmUnavailableOnThisPlatform(_:)`, whatever else the ring holds.
/// RSA-PSS can be named and has no verifier here: it throws
/// `SigningError.algorithmNotImplemented(_:)`. So does ES256, which exists only for a compact JWS
/// that a counterparty dictates (``JWSVerifier``) and is never an algorithm of a `SignedValue`.
///
/// To rotate, build a new verifier from the new ring; rings and verifiers are values.
public struct KeyRingVerifier: Verifier {
    /// The keys this verifier accepts.
    public let keyRing: KeyRing

    private let keys: [KeyID: VerifyingKey]

    /// Creates a verifier for the keys in a ring.
    ///
    /// - Parameter keyRing: The public keys to accept.
    /// - Throws: `SigningError.keyMaterial(_:)` if a record's ID is not the digest of
    ///   its key, or its bytes are not a public key of its algorithm.
    public init(keyRing: KeyRing) throws(SigningError) {
        try self.init(keyRing: keyRing, support: .current)
    }

    init(keyRing: KeyRing, support: PlatformSupport) throws(SigningError) {
        let parsed = try ParsedKeyRing(keyRing, support: support)
        self.keyRing = parsed.keyRing
        self.keys = parsed.keys
    }

    /// Verifies a signed value. Returns normally only if every check passes.
    ///
    /// - Parameters:
    ///   - value: The signature and its version, algorithm and key ID.
    ///   - message: The bytes that were signed.
    ///   - context: The purpose the signature must have been made for.
    ///   - policy: The algorithms the caller accepts and their removal dates.
    ///   - now: The time at which removal dates are judged.
    /// - Throws: `SigningError` naming the first check that failed.
    public func verify(
        _ value: SignedValue,
        of message: some DataProtocol,
        context: SigningContext,
        policy: VerificationPolicy,
        now: Date
    ) throws(SigningError) {
        let record = try keyRing.selectKey(for: value, policy: policy, now: now)
        guard let key = keys[record.keyID] else { throw SigningError.unknownKey(record.keyID) }
        switch key {
        case .unavailable(let algorithm):
            throw SigningError.algorithmUnavailableOnThisPlatform(algorithm)
        case .notImplemented(let algorithm):
            throw SigningError.algorithmNotImplemented(algorithm)
        case .ecdsaP256:
            // Fenced: ES256 exists for a counterparty's compact JWS and is not a seam algorithm.
            throw SigningError.algorithmNotImplemented(.ecdsaP256SHA256)
        case .mldsa(let isValid):
            guard isValid(value.signature, Data(message), context.bytes) else { throw SigningError.invalidSignature }
        case .ecdsaP384(let publicKey):
            let signature = try Self.es384Signature(value.signature)
            guard publicKey.isValidSignature(signature, for: ES384Framing.framedMessage(message, context: context)) else {
                throw SigningError.invalidSignature
            }
        }
    }

    /// Reads a raw ES384 signature: exactly 96 bytes, r then s.
    ///
    /// Internal, and not private, so that the tests can run the reference vectors through the same
    /// rule the verifier applies. It checks the length and that the bytes form a signature value;
    /// a zero or out-of-range r or s is refused here or by the primitive when the signature is
    /// checked, and the reference vectors pin that the two together never accept one.
    static func es384Signature(_ raw: Data) throws(SigningError) -> P384.Signing.ECDSASignature {
        guard raw.count == KeySizes.es384Signature else { throw SigningError.invalidSignature }
        do {
            return try P384.Signing.ECDSASignature(rawRepresentation: raw)
        } catch {
            throw SigningError.invalidSignature
        }
    }
}
