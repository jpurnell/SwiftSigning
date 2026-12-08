public import Foundation
public import SwiftSigning

/// A stand-in signer for tests. It is not a signature scheme and provides no security.
///
/// The "signature" is an 8-byte FNV-1a checksum of the key ID, the context and the message.
/// It involves no secret: anyone can compute it. What it gives a test is the shape of the seam
/// with deterministic output: fixed key IDs, the same bytes on every run and every platform,
/// and the same refusals as a real verifier when checked with ``InsecureTestVerifier``.
///
/// Use it to test code that signs or verifies through `Signer` and `Verifier` without linking
/// a cryptography library. Never use it outside tests. A real verifier refuses its keys,
/// because their IDs are not the digest of a public key.
///
/// ```swift
/// import SwiftSigning
///
/// let signer = try InsecureTestSigner(index: 1)
/// let context = try SigningContext("signed-rules.v1")
/// let value = try signer.sign(Data("rules".utf8), context: context)
///
/// let verifier = InsecureTestVerifier(keyRing: try KeyRing([signer.publicKey]))
/// try verifier.verify(value, of: Data("rules".utf8), context: context,
///                     policy: .postQuantumOnly, now: FixedClock.reference.now)
/// ```
public struct InsecureTestSigner: Signer {
    /// The stand-in public key record: give this to an ``InsecureTestVerifier``.
    public let publicKey: PublicKeyRecord

    /// The ID of the stand-in key: the algorithm's prefix and 48 copies of the index byte in hex.
    public var keyID: KeyID { publicKey.keyID }

    /// The algorithm this stand-in claims.
    public var algorithm: SignatureAlgorithm { publicKey.algorithm }

    /// Creates the stand-in key with a given number.
    ///
    /// - Parameters:
    ///   - algorithm: The algorithm to claim, so that policies can be tested. Defaults to ML-DSA-87.
    ///   - index: Which key. The same index is always the same key.
    /// - Throws: `SigningError` only if the key ID cannot be formed, which a valid index never causes.
    public init(algorithm: SignatureAlgorithm = .mldsa87, index: UInt8) throws(SigningError) {
        let digest = Data(repeating: index, count: KeyID.digestByteCount)
        self.publicKey = try PublicKeyRecord(
            keyID: KeyID(algorithm: algorithm, publicKeyDigest: digest),
            publicKey: Data("insecure-test-key-\(index)".utf8)
        )
    }

    /// Produces the checksum for a message and context.
    ///
    /// - Parameters:
    ///   - message: The bytes to "sign".
    ///   - context: The context to bind.
    /// - Returns: A signed value whose signature is the 8-byte checksum.
    public func sign(_ message: some DataProtocol, context: SigningContext) throws(SigningError) -> SignedValue {
        SignedValue(
            algorithm: algorithm,
            keyID: keyID,
            signature: InsecureChecksum.tag(keyID: keyID, message: message, context: context)
        )
    }
}

/// Checks values made by ``InsecureTestSigner``. For tests only; it provides no security.
///
/// It runs the same checks as a real verifier, in the same order and with the same errors
/// (`KeyRing.selectKey(for:policy:now:)`, then the checksum), so a test of the refusals a
/// consumer must handle can use it in place of the real one.
public struct InsecureTestVerifier: Verifier {
    /// The stand-in keys this verifier accepts.
    public let keyRing: KeyRing

    /// Creates a verifier for stand-in keys.
    ///
    /// - Parameter keyRing: Records taken from ``InsecureTestSigner/publicKey``.
    public init(keyRing: KeyRing) {
        self.keyRing = keyRing
    }

    /// Checks a value made by an ``InsecureTestSigner``.
    ///
    /// - Parameters:
    ///   - value: The value to check.
    ///   - message: The bytes that were "signed".
    ///   - context: The context that must have been bound.
    ///   - policy: The algorithms accepted and their removal dates.
    ///   - now: The time at which removal dates are judged.
    /// - Throws: `SigningError`, exactly as a real verifier would.
    public func verify(
        _ value: SignedValue,
        of message: some DataProtocol,
        context: SigningContext,
        policy: VerificationPolicy,
        now: Date
    ) throws(SigningError) {
        let record = try keyRing.selectKey(for: value, policy: policy, now: now)
        let expected = InsecureChecksum.tag(keyID: record.keyID, message: message, context: context)
        guard value.signature == expected else { throw SigningError.invalidSignature }
    }
}

/// FNV-1a, 64 bits: a checksum, not a hash for security and not a signature.
enum InsecureChecksum {
    private static let offsetBasis: UInt64 = 0xcbf2_9ce4_8422_2325
    private static let prime: UInt64 = 0x0000_0100_0000_01b3

    /// The checksum of the key ID's text, one length byte, the context label and the message, big-endian.
    static func tag(keyID: KeyID, message: some DataProtocol, context: SigningContext) -> Data {
        var state = offsetBasis
        absorb(keyID.rawValue.utf8, into: &state)
        absorb(CollectionOfOne(UInt8(truncatingIfNeeded: context.bytes.count)), into: &state)
        absorb(context.bytes, into: &state)
        absorb(message, into: &state)
        let shifts: [UInt64] = [56, 48, 40, 32, 24, 16, 8, 0]
        return Data(shifts.map { UInt8(truncatingIfNeeded: state >> $0) })
    }

    private static func absorb(_ bytes: some Sequence<UInt8>, into state: inout UInt64) {
        for byte in bytes {
            state ^= UInt64(byte)
            state = state &* prime
        }
    }
}
