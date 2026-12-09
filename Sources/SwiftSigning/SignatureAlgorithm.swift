/// A signature algorithm this package can name.
///
/// The raw value is the algorithm's published name and is what appears in an encoded
/// ``SignedValue``. Naming an algorithm here does not mean it is accepted: a
/// ``VerificationPolicy`` decides that, and a value's own algorithm field never widens it.
///
/// ```swift
/// let algorithm = SignatureAlgorithm.mldsa87
/// print(algorithm.rawValue)      // "ML-DSA-87"
/// print(algorithm.isInterim)     // false
/// ```
public enum SignatureAlgorithm: String, Sendable, Codable, CaseIterable, Hashable {
    /// ML-DSA-87 (FIPS 204, security category 5). The default signature algorithm.
    case mldsa87 = "ML-DSA-87"

    /// ML-DSA-65 (FIPS 204, security category 3). For recorded exceptions only.
    case mldsa65 = "ML-DSA-65"

    /// ECDSA over P-384 with SHA-384. Interim: a policy that allows it must give it a removal date.
    case ecdsaP384SHA384 = "ES384"

    /// RSASSA-PSS with SHA-384 and a modulus of at least 3,072 bits.
    ///
    /// Named so that a signature from an outside party that only has RSA can be described.
    /// It is verify-only by design and interim: a policy that allows it must give it a removal date.
    case rsaPSS3072SHA384 = "PS384"

    /// ECDSA over P-256 with SHA-256. A named exception, for a counterparty that accepts nothing else.
    ///
    /// A 256-bit curve is not offered for anything this package's users control. The case exists
    /// for one situation: another party fixes both the format and the algorithm, as a push
    /// provider does for its provider tokens, and there is no stronger algorithm to choose. It is
    /// fenced accordingly. It can be signed and verified only as a compact JWS
    /// (`SwiftSigningCrypto`'s `DictatedES256Signer` and `JWSVerifier`); nothing signs or verifies
    /// a ``SignedValue`` with it. No preset ``VerificationPolicy`` contains it, and it is interim,
    /// so a policy that allows it must give it a date. It is expected to be removed when the
    /// counterparty accepts something stronger; the exception is next reviewed on 2027-06-08.
    case ecdsaP256SHA256 = "ES256"

    /// Whether the algorithm is accepted only until a removal date.
    ///
    /// The pre-quantum algorithms are interim. A ``VerificationPolicy`` that allows an interim
    /// algorithm without a removal date cannot be constructed.
    public var isInterim: Bool {
        switch self {
        case .mldsa87, .mldsa65: false
        case .ecdsaP384SHA384, .rsaPSS3072SHA384, .ecdsaP256SHA256: true
        }
    }

    /// The lowercase token that begins every ``KeyID`` for a key of this algorithm.
    public var keyIDPrefix: String {
        switch self {
        case .mldsa87: "mldsa87"
        case .mldsa65: "mldsa65"
        case .ecdsaP384SHA384: "es384"
        case .rsaPSS3072SHA384: "ps384"
        case .ecdsaP256SHA256: "es256"
        }
    }

    /// The algorithm whose key IDs begin with `keyIDPrefix`, or `nil` if there is none.
    ///
    /// - Parameter keyIDPrefix: The token before the colon in a key ID, for example `"mldsa87"`.
    public init?(keyIDPrefix: String) {
        guard let match = Self.allCases.first(where: { $0.keyIDPrefix == keyIDPrefix }) else { return nil }
        self = match
    }
}
