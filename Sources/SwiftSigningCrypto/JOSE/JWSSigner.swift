import Crypto
public import Foundation
public import SwiftSigning

/// How a compact JWS names the key that signed it.
public enum JWSKeyIdentification: Sendable, Hashable {
    /// `kid` is the signer's derived ``SwiftSigning/KeyID``. The default, and the choice for every token of our own.
    case derivedKeyID

    /// `kid` is a value somebody else assigned, written as given: the key identifier a push
    /// provider issues with a key, or a thumbprint a counterparty expects. 1 to 256 characters of
    /// printable ASCII, without `"` and `\`. A verifier is told what key it means
    /// (``JWSVerifier/init(keyRing:dictatedKeyIdentifiers:acceptingTokensWithoutKeyIdentifier:)``).
    case dictated(String)

    /// The header carries the public key itself, as `jwk`, and no `kid`: a DPoP proof (RFC 9449).
    /// Such a token proves only that its sender holds that key.
    case embeddedPublicKey
}

/// Something that signs a compact JWS (RFC 7515) with one key.
///
/// This is the mapping to JOSE, a format a standard fixes. It is not the seam: a
/// `Signer` signs under a mandatory `SigningContext`, and a JWS has no place for one, so what
/// separates one use of a key from another has to be in the token (its `typ`, its claims) and in
/// keeping one key to one purpose. A caller supplies a payload, an optional type and how the key
/// is named. It cannot supply a context string, the algorithm, or the header.
///
/// What is signed is `ASCII(BASE64URL(header) || '.' || BASE64URL(payload))`:
///
/// | Signer | `alg` | Signature |
/// |---|---|---|
/// | ``ECDSAP384Signer`` | `ES384` | 96 bytes, R then S (RFC 7518, section 3.4); not DER |
/// | ``MLDSA87Signer`` | `ML-DSA-87` | 4,627 bytes, FIPS 204, with the empty context string (RFC 9964) |
/// | ``DictatedES256Signer`` | `ES256` | 64 bytes, R then S; for a counterparty that accepts nothing else |
///
/// ```swift
/// import Foundation
/// import SwiftSigning
///
/// let signer: any JWSSigner = try ECDSAP384Signer.generate()
/// let claims = Data(#"{"iss":"client","aud":"https://server.example"}"#.utf8)
///
/// let requestObject = try signer.compactJWS(payload: claims, type: "JWT", key: .derivedKeyID)
/// let proof = try signer.compactJWS(payload: claims, type: "dpop+jwt", key: .embeddedPublicKey)
/// print(requestObject.split(separator: ".").count, proof.split(separator: ".").count)   // 3 3
/// ```
public protocol JWSSigner: Sendable {
    /// The public half of the signing key, with its derived ID.
    var publicKey: PublicKeyRecord { get }

    /// Signs a payload as a compact JWS.
    ///
    /// - Parameters:
    ///   - payload: The bytes to sign, carried as they are. Usually a JSON object of claims.
    ///   - type: The header's `typ`, or `nil` for none. 1 to 256 characters of printable ASCII, without `"` and `\`.
    ///   - key: How the header names the key.
    /// - Returns: `header.payload.signature`, each part in base64url.
    /// - Throws: `SigningError.malformedJWS` if the type or a dictated key identifier cannot be
    ///   written; `SigningError.keyMaterial(_:)` if the key cannot produce a signature.
    func compactJWS(payload: some DataProtocol, type: String?, key: JWSKeyIdentification) throws(SigningError) -> String
}

extension JWSSigner {
    /// Signs a payload as a compact JWS with no `typ`, naming the key by its derived ID.
    ///
    /// - Parameter payload: The bytes to sign.
    /// - Returns: `header.payload.signature`.
    /// - Throws: `SigningError.keyMaterial(_:)` if the key cannot produce a signature.
    public func compactJWS(payload: some DataProtocol) throws(SigningError) -> String {
        try compactJWS(payload: payload, type: nil, key: .derivedKeyID)
    }
}

/// The raw signature over a JWS signing input. Internal: a public way to sign bytes of the
/// caller's choosing with no context would be the hole the seam exists to close.
protocol RawJWSSigning: Sendable {
    var publicKey: PublicKeyRecord { get }
    func jwsSignature(over signingInput: Data) throws(SigningError) -> Data
}

extension RawJWSSigning {
    /// Builds the header, the signing input and the token.
    func makeCompactJWS(payload: some DataProtocol, type: String?, key: JWSKeyIdentification) throws(SigningError) -> String {
        let reference: JOSEHeader.KeyReference
        switch key {
        case .derivedKeyID: reference = .identifier(publicKey.keyID.rawValue)
        case .dictated(let identifier): reference = .identifier(identifier)
        case .embeddedPublicKey: reference = .embedded(try JSONWebKey(publicKey))
        }
        let header = try JOSEHeader.encoded(algorithm: publicKey.algorithm, type: type, key: reference)
        let signingInput = Base64URL.encode(header) + "." + Base64URL.encode(payload)
        return signingInput + "." + Base64URL.encode(try jwsSignature(over: Data(signingInput.utf8)))
    }
}

private let couldNotSign = "the key could not produce a signature"

extension ECDSAP384Signer: JWSSigner, RawJWSSigning {
    /// Signs a payload as a compact JWS with `alg` `ES384`: 96 bytes, R then S, over the signing
    /// input itself. The seam's context framing is not applied; RFC 7518 fixes what is signed.
    ///
    /// - Parameters:
    ///   - payload: The bytes to sign, carried as they are.
    ///   - type: The header's `typ`, or `nil` for none.
    ///   - key: How the header names the key.
    /// - Returns: `header.payload.signature`.
    /// - Throws: `SigningError.malformedJWS` or `SigningError.keyMaterial(_:)`.
    public func compactJWS(payload: some DataProtocol, type: String?, key: JWSKeyIdentification) throws(SigningError) -> String {
        try makeCompactJWS(payload: payload, type: type, key: key)
    }

    func jwsSignature(over signingInput: Data) throws(SigningError) -> Data {
        do {
            return try rawSignature(overDigest: SHA384.hash(data: signingInput))
        } catch {
            throw SigningError.keyMaterial(couldNotSign)
        }
    }
}

extension MLDSA87Signer: JWSSigner, RawJWSSigning {
    /// Signs a payload as a compact JWS with `alg` `ML-DSA-87`: the FIPS 204 signature over the
    /// signing input, with the empty context string RFC 9964 requires.
    ///
    /// - Parameters:
    ///   - payload: The bytes to sign, carried as they are.
    ///   - type: The header's `typ`, or `nil` for none.
    ///   - key: How the header names the key. An embedded ML-DSA-87 key adds about 4,600 characters.
    /// - Returns: `header.payload.signature`, about 6,300 characters longer than the payload's encoding.
    /// - Throws: `SigningError.malformedJWS` or `SigningError.keyMaterial(_:)`.
    public func compactJWS(payload: some DataProtocol, type: String?, key: JWSKeyIdentification) throws(SigningError) -> String {
        try makeCompactJWS(payload: payload, type: type, key: key)
    }

    func jwsSignature(over signingInput: Data) throws(SigningError) -> Data {
        do {
            return try rawSignature(of: signingInput, context: StandardFormatMLDSAVerifier.Format.jose.context)
        } catch {
            throw SigningError.keyMaterial(couldNotSign)
        }
    }
}

/// Signs a compact JWS with ES256, for a counterparty that accepts nothing else.
///
/// **This is an exception, and it is expected to be removed.** A 256-bit curve is not offered for
/// anything of our own: use ``MLDSA87Signer``, or ``ECDSAP384Signer`` as a dated interim. This
/// type exists for the one case where another party fixes the format and the algorithm and
/// issues the key, as a push provider does for its provider tokens ("supports only the ES256
/// algorithm"). The exception is next reviewed on 2027-06-08.
///
/// The fence:
/// - It signs a compact JWS and nothing else. It is not a `Signer`: there is no `SignedValue`
///   with ES256, and ``KeyRingVerifier`` refuses one.
/// - There is no `generate()`. The counterparty issues the key; this type loads it.
/// - No preset `VerificationPolicy` contains ES256, and a policy that allows it must give it a date.
/// - A consumer that uses this type is using a forbidden algorithm by the cryptography rule, and
///   needs an entry for it in its own key inventory, with an owner and a review date.
///
/// ```swift
/// import Foundation
/// import SwiftSigning
///
/// // `issuedKey` is the PKCS#8 PEM the provider issued; "ABC123DEFG" is the identifier it gave the key.
/// func providerToken(issuedKey: String, team: String, issuedAt: Int) throws(SigningError) -> String {
///     let signer = try DictatedES256Signer(pemRepresentation: issuedKey)
///     let claims = Data(#"{"iss":"\#(team)","iat":\#(issuedAt)}"#.utf8)
///     return try signer.compactJWS(payload: claims, type: nil, key: .dictated("ABC123DEFG"))
/// }
/// ```
public struct DictatedES256Signer: JWSSigner, RawJWSSigning, CustomStringConvertible, CustomDebugStringConvertible {
    /// The public half of the key, with its derived ID. A verifier of our own holds this.
    public let publicKey: PublicKeyRecord

    private let key: P256.Signing.PrivateKey

    /// The derived ID of the key. The counterparty's own identifier for it is not this; pass that
    /// as ``JWSKeyIdentification/dictated(_:)``.
    public var keyID: KeyID { publicKey.keyID }

    /// Loads a key from its raw private scalar.
    ///
    /// - Parameter rawScalar: 32 bytes, big-endian, in the range 1 to n-1.
    /// - Throws: `SigningError.keyMaterial(_:)` if the bytes are not a P-256 scalar.
    public init(rawScalar: some DataProtocol) throws(SigningError) {
        guard rawScalar.count == KeySizes.p256Scalar else { throw SigningError.keyMaterial(Self.notAScalar) }
        do {
            try self.init(key: P256.Signing.PrivateKey(rawRepresentation: Data(rawScalar)))
        } catch {
            throw SigningError.keyMaterial(Self.notAScalar)
        }
    }

    /// Loads a key from the PEM a counterparty issues it in (PKCS#8, or SEC 1).
    ///
    /// - Parameter pemRepresentation: The text of the key file.
    /// - Throws: `SigningError.keyMaterial(_:)` if the text is not a P-256 private key.
    public init(pemRepresentation: String) throws(SigningError) {
        do {
            try self.init(key: P256.Signing.PrivateKey(pemRepresentation: pemRepresentation))
        } catch {
            throw SigningError.keyMaterial("not a P-256 private key in PEM form")
        }
    }

    private init(key: P256.Signing.PrivateKey) throws(SigningError) {
        self.key = key
        self.publicKey = try PublicKeyRecord(
            algorithm: .ecdsaP256SHA256,
            encodedPublicKey: key.publicKey.x963Representation
        )
    }

    private static let notAScalar = "not a P-256 private scalar"

    /// Signs a payload as a compact JWS with `alg` `ES256`: 64 bytes, R then S.
    ///
    /// - Parameters:
    ///   - payload: The bytes to sign, carried as they are.
    ///   - type: The header's `typ`, or `nil` for none.
    ///   - key: How the header names the key; for a counterparty that issued the key,
    ///     ``JWSKeyIdentification/dictated(_:)`` with the identifier it gave.
    /// - Returns: `header.payload.signature`.
    /// - Throws: `SigningError.malformedJWS` or `SigningError.keyMaterial(_:)`.
    public func compactJWS(payload: some DataProtocol, type: String?, key: JWSKeyIdentification) throws(SigningError) -> String {
        try makeCompactJWS(payload: payload, type: type, key: key)
    }

    func jwsSignature(over signingInput: Data) throws(SigningError) -> Data {
        do {
            return try key.signature(for: SHA256.hash(data: signingInput)).rawRepresentation
        } catch {
            throw SigningError.keyMaterial(couldNotSign)
        }
    }

    /// The type and the shortened key ID. Never key material.
    public var description: String { "DictatedES256Signer(\(keyID.shortened))" }

    /// The same as ``description``.
    public var debugDescription: String { description }
}
