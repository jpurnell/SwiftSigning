import Crypto
public import Foundation
public import SwiftSigning

extension KeyID {
    /// Derives the ID of a public key: the algorithm's prefix and the whole SHA-384 digest of the encoded key.
    ///
    /// The encoding that is hashed is fixed per algorithm, so that everyone holding a key
    /// computes the same ID:
    ///
    /// | Algorithm | Encoding |
    /// |---|---|
    /// | ML-DSA-87, ML-DSA-65 | The FIPS 204 public key encoding (2,592 and 1,952 bytes) |
    /// | ES384 | X9.63 uncompressed: `0x04`, X, Y (97 bytes) |
    /// | ES256 | X9.63 uncompressed: `0x04`, X, Y (65 bytes) |
    ///
    /// This function hashes whatever bytes it is given and does not check that they are a key.
    /// `PublicKeyRecord.init(algorithm:encodedPublicKey:)` checks and derives together.
    ///
    /// - Parameters:
    ///   - algorithm: The key's algorithm.
    ///   - encodedPublicKey: The public key in the encoding the table gives.
    /// - Returns: The key's ID.
    /// - Throws: `SigningError.keyMaterial(_:)` if `encodedPublicKey` is empty.
    public static func derived(
        algorithm: SignatureAlgorithm,
        encodedPublicKey: some DataProtocol
    ) throws(SigningError) -> KeyID {
        guard !encodedPublicKey.isEmpty else { throw SigningError.keyMaterial("the public key is empty") }
        let digest = SHA384.hash(data: encodedPublicKey)
        return try KeyID(algorithm: algorithm, publicKeyDigest: Data(digest))
    }
}

extension PublicKeyRecord {
    /// Builds a record from an encoded public key, checking the key and deriving its ID.
    ///
    /// - Parameters:
    ///   - algorithm: The key's algorithm.
    ///   - encodedPublicKey: The public key, in the encoding `KeyID.derived(algorithm:encodedPublicKey:)` lists.
    /// - Throws: `SigningError.keyMaterial(_:)` if the bytes are not a public key of
    ///   that algorithm; `SigningError.algorithmNotImplemented(_:)` for RSA-PSS, which
    ///   this package can name but not use.
    public init(algorithm: SignatureAlgorithm, encodedPublicKey: Data) throws(SigningError) {
        if case .notImplemented(let algorithm) = try VerifyingKey.parse(algorithm, encodedPublicKey, support: .current) {
            throw SigningError.algorithmNotImplemented(algorithm)
        }
        try self.init(
            keyID: KeyID.derived(algorithm: algorithm, encodedPublicKey: encodedPublicKey),
            publicKey: encodedPublicKey
        )
    }
}
