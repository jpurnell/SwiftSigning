import Crypto
public import Foundation
public import SwiftSigning

/// A public key in JSON Web Key form (RFC 7517), and its RFC 7638 thumbprint.
///
/// Three shapes are read and written, one per key type this package has:
///
/// | Algorithm | JWK, in the canonical form of RFC 7638 |
/// |---|---|
/// | ES384 | `{"crv":"P-384","kty":"EC","x":"…","y":"…"}`, 48-byte coordinates |
/// | ES256 | `{"crv":"P-256","kty":"EC","x":"…","y":"…"}`, 32-byte coordinates |
/// | ML-DSA-87, ML-DSA-65 | `{"alg":"ML-DSA-87","kty":"AKP","pub":"…"}` (RFC 9964), the FIPS 204 public key |
///
/// A key has one algorithm. A P-384 key is an ES384 key and a P-256 key is an ES256 key, whatever
/// else a JWK says; a JWK that carries a private member is refused, not trimmed.
///
/// ```swift
/// import Foundation
/// import SwiftSigning
///
/// let signer = try ECDSAP384Signer.generate()
/// let key = try JSONWebKey(signer.publicKey)
/// let confirmation = key.thumbprint(.sha256)   // the `jkt` of RFC 9449: SHA-256 is fixed there
/// let same = try JSONWebKey(json: Data(key.canonicalJSON.utf8)) == key
/// print(confirmation.count, same)              // 43 true
/// ```
public struct JSONWebKey: Sendable, Hashable {
    /// The hash a thumbprint is made with. RFC 7638 leaves it to the application.
    public enum ThumbprintHash: Sendable, Hashable {
        /// SHA-256. Use it where a protocol fixes it: the `jkt` confirmation of RFC 9449, and the
        /// `kid` values in the examples of RFC 9964.
        case sha256
        /// SHA-384. Use it where the choice is yours.
        case sha384
    }

    /// The key, with the ID this package derives for it.
    public let record: PublicKeyRecord

    /// The key's algorithm.
    public var algorithm: SignatureAlgorithm { record.algorithm }

    /// The key's derived ID.
    public var keyID: KeyID { record.keyID }

    /// Wraps a public key.
    ///
    /// - Parameter record: The key and its ID.
    /// - Throws: `SigningError.keyMaterial(_:)` if the ID is not the digest of the key or the
    ///   bytes are not a key of the algorithm; `SigningError.algorithmNotImplemented(_:)` for
    ///   RSA-PSS, which has no JWK here.
    public init(_ record: PublicKeyRecord) throws(SigningError) {
        if case .notImplemented(let algorithm) = try ParsedKeyRing.parse(record, support: .current) {
            throw SigningError.algorithmNotImplemented(algorithm)
        }
        self.record = record
    }

    /// Reads a public key from JSON.
    ///
    /// Members may come in any order, with whitespace and with members this package does not use
    /// (`kid`, `use`). An `alg` member, if there is one, must be the key's algorithm.
    ///
    /// - Parameter json: One JSON object.
    /// - Throws: `SigningError.keyMaterial(_:)` if the JSON is not a public key of a type in the
    ///   table above, repeats a member, or carries a private member (`d`, `priv`).
    public init(json: some DataProtocol) throws(SigningError) {
        let value: StrictJSON
        do {
            value = try StrictJSON.parse(Data(json))
        } catch {
            throw SigningError.keyMaterial(Self.notAJWK)
        }
        try self.init(value)
    }

    /// Reads a public key from a JSON value that has already been parsed, such as a header's `jwk`.
    init(_ value: StrictJSON) throws(SigningError) {
        guard value.members != nil else { throw SigningError.keyMaterial(Self.notAJWK) }
        guard value.member("d") == nil, value.member("priv") == nil else {
            throw SigningError.keyMaterial("the JWK carries a private key")
        }
        let algorithm: SignatureAlgorithm
        let encoded: Data
        switch value.string("kty") {
        case "EC":
            (algorithm, encoded) = try Self.ellipticCurveKey(value)
        case "AKP":
            (algorithm, encoded) = try Self.algorithmKeyPair(value)
        default:
            throw SigningError.keyMaterial(Self.notAJWK)
        }
        let parsed = try VerifyingKey.parse(algorithm, encoded, support: .current)
        if case .notImplemented = parsed { throw SigningError.keyMaterial(Self.notAJWK) }
        self.record = try PublicKeyRecord(
            keyID: KeyID.derived(algorithm: algorithm, encodedPublicKey: encoded),
            publicKey: encoded
        )
    }

    /// The JWK with only its required members, in lexicographic order, with no whitespace: the
    /// form RFC 7638 hashes, and the form this package writes into a header.
    public var canonicalJSON: String {
        switch algorithm {
        case .ecdsaP384SHA384: Self.ellipticCurveJSON(curve: Self.p384, point: record.publicKey)
        case .ecdsaP256SHA256: Self.ellipticCurveJSON(curve: Self.p256, point: record.publicKey)
        case .mldsa87, .mldsa65, .rsaPSS3072SHA384:
            // The initializers admit no RSA key, so this is an ML-DSA key.
            "{\"alg\":\"\(JOSEAlgorithm.name(of: algorithm))\",\"kty\":\"AKP\",\"pub\":\"\(Base64URL.encode(record.publicKey))\"}"
        }
    }

    /// The RFC 7638 thumbprint: the hash of ``canonicalJSON``, in base64url.
    ///
    /// - Parameter hash: The hash function. There is no default: say which one the protocol fixes.
    /// - Returns: 43 characters for SHA-256, 64 for SHA-384.
    public func thumbprint(_ hash: ThumbprintHash) -> String {
        let canonical = Data(canonicalJSON.utf8)
        switch hash {
        case .sha256: return Base64URL.encode(Data(SHA256.hash(data: canonical)))
        case .sha384: return Base64URL.encode(Data(SHA384.hash(data: canonical)))
        }
    }

    // MARK: Reading and writing each key type

    private static let notAJWK = "not a public key in JWK form"

    private struct Curve {
        let name: String
        let algorithm: SignatureAlgorithm
        let coordinateByteCount: Int
    }

    private static let p384 = Curve(name: "P-384", algorithm: .ecdsaP384SHA384, coordinateByteCount: KeySizes.p384Coordinate)
    private static let p256 = Curve(name: "P-256", algorithm: .ecdsaP256SHA256, coordinateByteCount: KeySizes.p256Coordinate)

    private static func ellipticCurveKey(_ value: StrictJSON) throws(SigningError) -> (SignatureAlgorithm, Data) {
        guard let name = value.string("crv"), let curve = [p384, p256].first(where: { $0.name == name }) else {
            throw SigningError.keyMaterial(notAJWK)
        }
        if value.member("alg") != nil {
            guard value.string("alg") == JOSEAlgorithm.name(of: curve.algorithm) else { throw SigningError.keyMaterial(notAJWK) }
        }
        let x = try binaryMember("x", of: value)
        let y = try binaryMember("y", of: value)
        guard x.count == curve.coordinateByteCount, y.count == curve.coordinateByteCount else {
            throw SigningError.keyMaterial(notAJWK)
        }
        return (curve.algorithm, Data([KeySizes.x963UncompressedTag]) + x + y)
    }

    private static func algorithmKeyPair(_ value: StrictJSON) throws(SigningError) -> (SignatureAlgorithm, Data) {
        guard let name = value.string("alg"), let algorithm = JOSEAlgorithm.algorithm(named: name),
              algorithm == .mldsa87 || algorithm == .mldsa65 else {
            throw SigningError.keyMaterial(notAJWK)
        }
        return (algorithm, try binaryMember("pub", of: value))
    }

    private static func binaryMember(_ name: String, of value: StrictJSON) throws(SigningError) -> Data {
        guard let text = value.string(name) else { throw SigningError.keyMaterial(notAJWK) }
        do {
            return try Base64URL.decode(text)
        } catch {
            throw SigningError.keyMaterial(notAJWK)
        }
    }

    private static func ellipticCurveJSON(curve: Curve, point: Data) -> String {
        // The point is 0x04, X, Y, checked when the record was read.
        let coordinates = point.dropFirst()
        let x = Base64URL.encode(coordinates.prefix(curve.coordinateByteCount))
        let y = Base64URL.encode(coordinates.suffix(curve.coordinateByteCount))
        return "{\"crv\":\"\(curve.name)\",\"kty\":\"EC\",\"x\":\"\(x)\",\"y\":\"\(y)\"}"
    }
}

/// The names JOSE gives the algorithms: the `alg` values of the IANA "JSON Web Signature and
/// Encryption Algorithms" registry (RFC 7518 for ES256, ES384 and PS384; RFC 9964 for ML-DSA).
enum JOSEAlgorithm {
    static func name(of algorithm: SignatureAlgorithm) -> String {
        switch algorithm {
        case .mldsa87: "ML-DSA-87"
        case .mldsa65: "ML-DSA-65"
        case .ecdsaP384SHA384: "ES384"
        case .rsaPSS3072SHA384: "PS384"
        case .ecdsaP256SHA256: "ES256"
        }
    }

    /// The algorithm a header's `alg` names, or `nil`. `none`, the MAC algorithms and ML-DSA-44 are `nil`.
    static func algorithm(named name: String) -> SignatureAlgorithm? {
        SignatureAlgorithm.allCases.first { StrictJSON.sameBytes(JOSEAlgorithm.name(of: $0), name) }
    }
}
