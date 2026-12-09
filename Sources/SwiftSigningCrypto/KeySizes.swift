/// Sizes fixed by the standards the algorithms come from.
enum KeySizes {
    /// An ML-DSA seed (FIPS 204, the input to ML-DSA.KeyGen_internal).
    static let mldsaSeed = 32

    /// An encoded ML-DSA-87 public key (FIPS 204).
    static let mldsa87PublicKey = 2_592

    /// An encoded ML-DSA-65 public key (FIPS 204).
    static let mldsa65PublicKey = 1_952

    /// A P-384 private scalar.
    static let p384Scalar = 48

    /// An X9.63 uncompressed P-384 public key: 0x04, X, Y.
    static let p384PublicKeyX963 = 97

    /// The first byte of an X9.63 uncompressed point.
    static let x963UncompressedTag: UInt8 = 0x04

    /// A raw ES384 signature: r then s.
    static let es384Signature = 96

    /// A P-256 private scalar.
    static let p256Scalar = 32

    /// An X9.63 uncompressed P-256 public key: 0x04, X, Y.
    static let p256PublicKeyX963 = 65

    /// A raw ES256 signature: r then s.
    static let es256Signature = 64

    /// A P-384 coordinate, and so half of a raw ES384 signature.
    static let p384Coordinate = 48

    /// A P-256 coordinate, and so half of a raw ES256 signature.
    static let p256Coordinate = 32
}
