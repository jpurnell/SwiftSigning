import Crypto
public import Foundation
public import SwiftSigning

/// A compact JWS that verified: its payload, and what its header said.
///
/// There is no way to get a payload out of a token that did not verify.
public struct VerifiedJWS: Sendable, Equatable {
    /// The payload bytes, exactly as they were signed.
    public let payload: Data

    /// The algorithm the signature was verified with. The policy allowed it.
    public let algorithm: SignatureAlgorithm

    /// The header's `typ` as written, or `nil`. The verifier has already checked it against the
    /// type the caller expected; this is the spelling that matched, so that a caller migrating
    /// from an earlier type can see which one it was.
    public let type: String?

    /// The header's `kid`, or `nil` if it had none.
    public let keyIdentifier: String?

    /// The key the signature verified against: from the ring, or from the header for
    /// ``JWSVerifier/verifyWithEmbeddedKey(_:expectedType:policy:now:)``.
    public let key: JSONWebKey
}

/// Verifies compact JWS tokens (RFC 7515) against the public keys in a key ring.
///
/// The checks, in order; the first that fails is the error, and every one fails closed:
///
/// 1. The token is at most ``maximumTokenLength`` bytes and is three segments of canonical
///    base64url (``Base64URL``).
/// 2. The header is one JSON object with distinct member names, and its `alg` is an algorithm
///    this package can name. `none`, the MAC algorithms and anything unregistered are refused
///    here, before a key exists to misuse.
/// 3. The header has no `crit`.
/// 4. The caller's `VerificationPolicy` allows that algorithm today.
/// 5. The `kid` selects a key in the ring: a derived key ID, or an identifier the verifier was
///    told about. A key in the header (`jwk`) is never used.
/// 6. That key's algorithm is the one the header names.
/// 7. The signature is valid over `ASCII(BASE64URL(header) || '.' || BASE64URL(payload))`: for
///    ES384 exactly 96 bytes, R then S, and for ES256 exactly 64 (a DER signature is refused);
///    for ML-DSA the FIPS 204 signature under the empty context string.
/// 8. The token's `typ` is one the caller expected (``JWSTypeRequirement``). A JWS has no
///    context label, so the type is what tells a DPoP proof from a request object (RFC 8725,
///    section 3.11). It is judged after the signature, so that `SigningError.unexpectedType`
///    always means a key this caller trusts made the token, for another purpose.
///
/// So the header's `alg` selects nothing by itself: the policy decides what is accepted, and a
/// key is used only with its own algorithm (RFC 8725, section 3.1).
///
/// ```swift
/// import Foundation
/// import SwiftSigning
///
/// let old = try ECDSAP384Signer.generate()
/// let new = try ECDSAP384Signer.generate()
/// let verifier = try JWSVerifier(keyRing: KeyRing([old.publicKey, new.publicKey]))   // two live keys
///
/// let lastDay = Date(timeIntervalSince1970: 1_812_412_800)                            // 2027-06-08
/// let token = try new.compactJWS(payload: Data(#"{"iss":"client"}"#.utf8), type: "example+jwt", key: .derivedKeyID)
/// let verified = try verifier.verify(
///     token, expectedType: "example+jwt", policy: .postQuantum(acceptingES384Through: lastDay), now: lastDay)
/// print(verified.key.keyID == new.keyID)                                              // true
/// ```
public struct JWSVerifier: Sendable {
    /// The longest token that is parsed, in bytes: 32,768.
    ///
    /// The largest shape this package writes is an ML-DSA-87 token that embeds its key, about
    /// 10,900 characters before the payload, which leaves room for a payload of about 16,000
    /// bytes. Anything longer is refused before it is decoded.
    public static let maximumTokenLength = 32_768

    /// The keys this verifier accepts.
    public let keyRing: KeyRing

    private let keys: [KeyID: VerifyingKey]
    private let dictatedKeyIdentifiers: [String: KeyID]
    private let acceptsTokensWithoutKeyIdentifier: Bool

    /// Creates a verifier for the keys in a ring.
    ///
    /// - Parameters:
    ///   - keyRing: The public keys to accept. Holding two is the normal case.
    ///   - dictatedKeyIdentifiers: For keys whose `kid` somebody else assigned: that `kid`, and
    ///     the ring's key it means. A `kid` that is in this table is looked up here first.
    ///   - acceptingTokensWithoutKeyIdentifier: Whether a token with no `kid` is tried against
    ///     every key of its algorithm in the ring. Off by default, since a format should name its
    ///     key; on for tokens from signers that predate that, so that two live keys still work.
    /// - Throws: `SigningError.keyMaterial(_:)` if a record's ID is not the digest of its key or
    ///   its bytes are not a public key of its algorithm; `SigningError.unknownKey(_:)` if a
    ///   dictated identifier names a key the ring does not hold.
    public init(
        keyRing: KeyRing,
        dictatedKeyIdentifiers: [String: KeyID] = [:],
        acceptingTokensWithoutKeyIdentifier: Bool = false
    ) throws(SigningError) {
        try self.init(
            keyRing: keyRing,
            dictatedKeyIdentifiers: dictatedKeyIdentifiers,
            acceptingTokensWithoutKeyIdentifier: acceptingTokensWithoutKeyIdentifier,
            support: .current
        )
    }

    init(
        keyRing: KeyRing,
        dictatedKeyIdentifiers: [String: KeyID],
        acceptingTokensWithoutKeyIdentifier: Bool,
        support: PlatformSupport
    ) throws(SigningError) {
        let parsed = try ParsedKeyRing(keyRing, support: support)
        for id in dictatedKeyIdentifiers.values.sorted(by: { $0.rawValue < $1.rawValue }) {
            guard parsed.keys[id] != nil else { throw SigningError.unknownKey(id) }
        }
        self.keyRing = parsed.keyRing
        self.keys = parsed.keys
        self.dictatedKeyIdentifiers = dictatedKeyIdentifiers
        self.acceptsTokensWithoutKeyIdentifier = acceptingTokensWithoutKeyIdentifier
    }

    /// Verifies a token against the ring. Returns only if every check passes.
    ///
    /// - Parameters:
    ///   - token: The compact serialization.
    ///   - expectedType: The `typ` the token must carry, or ``JWSTypeRequirement/untyped``.
    ///     There is no value for "any".
    ///   - policy: The algorithms the caller accepts and their removal dates.
    ///   - now: The time at which removal dates are judged. This package never reads a clock.
    /// - Returns: The payload and what the header said.
    /// - Throws: `SigningError` naming the first check that failed; `SigningError.unexpectedType`
    ///   if everything else passed and the type is not the expected one.
    public func verify(
        _ token: String,
        expectedType: JWSTypeRequirement,
        policy: VerificationPolicy,
        now: Date
    ) throws(SigningError) -> VerifiedJWS {
        let parts = try Parts(token)
        try policy.check(parts.header.algorithm, now: now)
        let candidates = try candidateKeys(for: parts.header)
        for id in candidates {
            guard let record = keyRing.record(for: id), let key = keys[id] else { throw SigningError.unknownKey(id) }
            guard record.algorithm == parts.header.algorithm else { throw SigningError.algorithmKeyMismatch }
            if try Self.isValid(parts, key: key) {
                try parts.requireType(expectedType)
                return try parts.verified(by: record)
            }
        }
        throw SigningError.invalidSignature
    }

    /// Verifies a token against the public key in its own header (`jwk`).
    ///
    /// This is for proofs of possession, such as a DPoP proof (RFC 9449), where the token says
    /// which key signed it and the caller then decides what that key is worth, usually by
    /// comparing ``JSONWebKey/thumbprint(_:)`` with one it already holds. A token that verifies
    /// this way proves only that its sender holds the key in ``VerifiedJWS/key``. The policy
    /// still decides which algorithms are accepted.
    ///
    /// - Parameters:
    ///   - token: The compact serialization.
    ///   - expectedType: The `typ` the token must carry, such as `"dpop+jwt"`.
    ///   - policy: The algorithms the caller accepts and their removal dates.
    ///   - now: The time at which removal dates are judged.
    /// - Returns: The payload, what the header said, and the key.
    /// - Throws: `SigningError.unknownKeyIdentifier` if the header has no `jwk`;
    ///   `SigningError.keyMaterial(_:)` if it is not a public key, or carries a private one;
    ///   otherwise as ``verify(_:expectedType:policy:now:)``.
    public static func verifyWithEmbeddedKey(
        _ token: String,
        expectedType: JWSTypeRequirement,
        policy: VerificationPolicy,
        now: Date
    ) throws(SigningError) -> VerifiedJWS {
        try verifyWithEmbeddedKey(token, expectedType: expectedType, policy: policy, now: now, support: .current)
    }

    static func verifyWithEmbeddedKey(
        _ token: String,
        expectedType: JWSTypeRequirement,
        policy: VerificationPolicy,
        now: Date,
        support: PlatformSupport
    ) throws(SigningError) -> VerifiedJWS {
        let parts = try Parts(token)
        try policy.check(parts.header.algorithm, now: now)
        guard let embedded = parts.header.embeddedKey else { throw SigningError.unknownKeyIdentifier }
        let jwk = try JSONWebKey(embedded)
        guard jwk.algorithm == parts.header.algorithm else { throw SigningError.algorithmKeyMismatch }
        let key = try VerifyingKey.parse(jwk.algorithm, jwk.record.publicKey, support: support)
        guard try isValid(parts, key: key) else { throw SigningError.invalidSignature }
        try parts.requireType(expectedType)
        return try parts.verified(by: jwk.record)
    }

    // MARK: Selecting a key

    /// The IDs of the keys a token may be checked against: one, unless it has no `kid`.
    private func candidateKeys(for header: JOSEHeader) throws(SigningError) -> [KeyID] {
        guard let identifier = header.keyIdentifier else {
            guard acceptsTokensWithoutKeyIdentifier else { throw SigningError.unknownKeyIdentifier }
            let sameAlgorithm = keyRing.keyIDs.filter { $0.algorithm == header.algorithm }
            guard !sameAlgorithm.isEmpty else { throw SigningError.unknownKeyIdentifier }
            return sameAlgorithm
        }
        if let dictated = dictatedKeyIdentifiers.first(where: { StrictJSON.sameBytes($0.key, identifier) }) {
            return [dictated.value]
        }
        let derived: KeyID
        do {
            derived = try KeyID(identifier)
        } catch {
            throw SigningError.unknownKeyIdentifier
        }
        guard keys[derived] != nil else { throw SigningError.unknownKey(derived) }
        return [derived]
    }

    // MARK: The signature

    /// Checks the signature with a key whose algorithm is already known to be the header's.
    private static func isValid(_ parts: Parts, key: VerifyingKey) throws(SigningError) -> Bool {
        switch key {
        case .unavailable(let algorithm):
            throw SigningError.algorithmUnavailableOnThisPlatform(algorithm)
        case .notImplemented(let algorithm):
            throw SigningError.algorithmNotImplemented(algorithm)
        case .mldsa(let isValid):
            return isValid(parts.signature, parts.signingInput, StandardFormatMLDSAVerifier.Format.jose.context)
        case .ecdsaP384(let publicKey):
            let signature = try p384Signature(parts.signature)
            return publicKey.isValidSignature(signature, for: SHA384.hash(data: parts.signingInput))
        case .ecdsaP256(let publicKey):
            let signature = try p256Signature(parts.signature)
            return publicKey.isValidSignature(signature, for: SHA256.hash(data: parts.signingInput))
        }
    }

    /// Reads a raw ES384 signature: exactly 96 bytes, R then S (RFC 7518, section 3.4). Anything
    /// else, a DER encoding included, is not a signature.
    private static func p384Signature(_ raw: Data) throws(SigningError) -> P384.Signing.ECDSASignature {
        guard raw.count == KeySizes.es384Signature else { throw SigningError.invalidSignature }
        do {
            return try P384.Signing.ECDSASignature(rawRepresentation: raw)
        } catch {
            throw SigningError.invalidSignature
        }
    }

    /// Reads a raw ES256 signature: exactly 64 bytes, R then S.
    private static func p256Signature(_ raw: Data) throws(SigningError) -> P256.Signing.ECDSASignature {
        guard raw.count == KeySizes.es256Signature else { throw SigningError.invalidSignature }
        do {
            return try P256.Signing.ECDSASignature(rawRepresentation: raw)
        } catch {
            throw SigningError.invalidSignature
        }
    }

    // MARK: The serialization

    /// A token taken apart. Nothing in it is trusted yet.
    private struct Parts {
        let header: JOSEHeader
        let payload: Data
        let signature: Data
        /// `BASE64URL(header) || '.' || BASE64URL(payload)`, as the token spelled it.
        let signingInput: Data

        private static let segmentCount = 3

        init(_ token: String) throws(SigningError) {
            guard token.utf8.count <= JWSVerifier.maximumTokenLength else { throw SigningError.malformedJWS }
            let segments = token.split(separator: ".", omittingEmptySubsequences: false)
            guard segments.count == Self.segmentCount else { throw SigningError.malformedJWS }
            let headerBytes = try Base64URL.decode(segments[0])
            self.payload = try Base64URL.decode(segments[1])
            self.signature = try Base64URL.decode(segments[2])
            self.header = try JOSEHeader(headerBytes)
            self.signingInput = Data((segments[0] + "." + segments[1]).utf8)
        }

        func requireType(_ expected: JWSTypeRequirement) throws(SigningError) {
            guard expected.accepts(header.type) else { throw SigningError.unexpectedType }
        }

        func verified(by record: PublicKeyRecord) throws(SigningError) -> VerifiedJWS {
            VerifiedJWS(
                payload: payload,
                algorithm: header.algorithm,
                type: header.type,
                keyIdentifier: header.keyIdentifier,
                key: try JSONWebKey(record)
            )
        }
    }
}
