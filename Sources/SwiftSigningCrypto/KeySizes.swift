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
}
