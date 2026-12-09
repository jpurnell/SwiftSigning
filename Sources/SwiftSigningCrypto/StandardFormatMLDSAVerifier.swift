public import Foundation
public import SwiftSigning

/// Verifies an ML-DSA signature in a format that a published standard fixes, such as the
/// signature of a COSE key.
///
/// This is not the way to verify anything this package signed. A `SignedValue` carries a format
/// version, an algorithm and a key ID, is checked against a `VerificationPolicy`, and is bound to
/// a mandatory `SigningContext`; ``KeyRingVerifier`` does all of that. This type does none of it:
/// it takes a raw FIPS 204 public key, a raw signature and a message, and uses the context string
/// the named standard dictates, which for COSE is empty. Whatever separates one use of the key
/// from another has to be in the standard's own message. Use it only where the bytes on the wire
/// are somebody else's to define, and name the standard with ``Format``; a caller cannot supply a
/// context string of its own.
///
/// The parameter sets are ML-DSA-87 and ML-DSA-65. ML-DSA-44 is not verified: neither CryptoKit
/// nor swift-crypto has it.
///
/// Ask ``verifiableAlgorithms`` before offering ML-DSA to another party. On an Apple operating
/// system before 26 it is empty unless the package was built with the `BackportedMLDSA` trait
/// (see <doc:BackportedMLDSA>), and a key cannot then be read at all. Nothing is substituted.
///
/// ```swift
/// import Foundation
/// import SwiftSigning
///
/// // A relying party offers another party only what it can verify here.
/// let offered = StandardFormatMLDSAVerifier.verifiableAlgorithms   // [.mldsa87, .mldsa65], or []
///
/// // `publicKey` is the `pub` parameter of a credential's COSE key. `signed` is what the
/// // protocol says is signed: for a Web Authentication assertion, the authenticator data
/// // followed by the SHA-256 digest of the client data.
/// func verifyAssertion(signature: Data, signed: Data, publicKey: Data) throws(SigningError) {
///     let key = try StandardFormatMLDSAVerifier(algorithm: .mldsa87, publicKey: publicKey)
///     try key.verify(signature, of: signed, format: .cose)
/// }
/// ```
public struct StandardFormatMLDSAVerifier: Sendable {
    /// A standard that fixes how ML-DSA is used, and with it the FIPS 204 context string.
    ///
    /// The formats are the ones this package knows; there is no initializer, so that a context
    /// string is never a caller's choice here. A format of our own belongs in a `SignedValue`.
    public struct Format: Sendable, Hashable, CustomStringConvertible {
        /// The standard's name.
        public let description: String

        /// The FIPS 204 context string the standard dictates.
        let context: Data

        /// COSE, as RFC 9964 defines ML-DSA for it: the public key is the FIPS 204 encoding, the
        /// signature is the FIPS 204 encoding, and the context string is empty. Web
        /// Authentication credentials are COSE keys, so this is also the format of a passkey's
        /// signature.
        public static let cose = Format(description: "COSE", context: Data())

        /// JOSE, as the same RFC defines ML-DSA for it: the signature of a JWS whose `alg` is
        /// `ML-DSA-87` or `ML-DSA-65` is the FIPS 204 encoding, over the JWS signing input, and
        /// the context string is empty. ``JWSVerifier`` reads a whole compact JWS; this is the
        /// raw check for a caller that has already taken one apart.
        public static let jose = Format(description: "JOSE", context: Data())
    }

    /// The ML-DSA parameter sets, strongest first.
    private static let strongestFirst: [SignatureAlgorithm] = [.mldsa87, .mldsa65]

    /// The ML-DSA parameter sets this process can verify, strongest first.
    ///
    /// `[.mldsa87, .mldsa65]` where ML-DSA is available: an Apple operating system from version
    /// 26, or an older one in a build that carries the backport. Empty otherwise. (On Linux the
    /// design is that both are available; the package has not been built or tested there.) Offer
    /// another party only these, in this order.
    public static var verifiableAlgorithms: [SignatureAlgorithm] { verifiableAlgorithms(support: .current) }

    static func verifiableAlgorithms(support: PlatformSupport) -> [SignatureAlgorithm] {
        support.isUsable ? strongestFirst : []
    }

    /// The parameter set of the key: `.mldsa87` or `.mldsa65`.
    public let algorithm: SignatureAlgorithm

    private let isValid: VerifyingKey.MLDSACheck

    /// Reads a raw ML-DSA public key.
    ///
    /// - Parameters:
    ///   - algorithm: The parameter set the standard's own field names: `.mldsa87` or `.mldsa65`.
    ///   - publicKey: The FIPS 204 encoding of the public key: 2,592 bytes for ML-DSA-87 and
    ///     1,952 for ML-DSA-65.
    /// - Throws: `SigningError.algorithmNotImplemented(_:)` for an algorithm that is not ML-DSA;
    ///   `SigningError.algorithmUnavailableOnThisPlatform(_:)` where ML-DSA cannot be verified,
    ///   before the key is looked at; `SigningError.keyMaterial(_:)` if the bytes are not a
    ///   public key of that parameter set.
    public init(algorithm: SignatureAlgorithm, publicKey: some DataProtocol) throws(SigningError) {
        try self.init(algorithm: algorithm, publicKey: publicKey, support: .current)
    }

    init(algorithm: SignatureAlgorithm, publicKey: some DataProtocol, support: PlatformSupport) throws(SigningError) {
        guard Self.strongestFirst.contains(algorithm) else { throw SigningError.algorithmNotImplemented(algorithm) }
        guard support.isUsable else { throw SigningError.algorithmUnavailableOnThisPlatform(algorithm) }
        switch try VerifyingKey.parse(algorithm, Data(publicKey), support: support) {
        case .mldsa(let isValid):
            self.isValid = isValid
        case .unavailable(let unavailable):
            throw SigningError.algorithmUnavailableOnThisPlatform(unavailable)
        case .ecdsaP384, .ecdsaP256, .notImplemented:
            throw SigningError.algorithmNotImplemented(algorithm)
        }
        self.algorithm = algorithm
    }

    /// Verifies a raw signature over a message. Returns normally only if it is valid.
    ///
    /// - Parameters:
    ///   - signature: The FIPS 204 encoding of the signature, exactly as the standard carries it.
    ///   - message: The bytes the standard says are signed.
    ///   - format: The standard, which decides the context string.
    /// - Throws: `SigningError.invalidSignature` if the signature is not valid for this message
    ///   and key under the standard's context string.
    public func verify(
        _ signature: some DataProtocol,
        of message: some DataProtocol,
        format: Format
    ) throws(SigningError) {
        guard isValid(Data(signature), Data(message), format.context) else { throw SigningError.invalidSignature }
    }
}
