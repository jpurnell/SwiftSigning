import Foundation

/// Known answers produced by implementations other than the one under test.
///
/// The ML-DSA keys and signatures were made with the OpenSSL 4.1 command line (`genpkey` with a
/// hex seed, `pkeyutl -sign` with `context-string` and `deterministic`). The P-384 key and
/// signatures were made with OpenSSL through Python's `cryptography` package, signing the framed
/// bytes directly. Nothing in this file was produced by this package or by swift-crypto, so a
/// test that verifies these through the seam checks the seam against an independent implementation.
///
/// These are not the NIST ACVP or Wycheproof vectors.
enum Vectors {
    /// The message every vector signs: 43 bytes of ASCII.
    static let message = Data("The quick brown fox jumps over the lazy dog".utf8)

    /// The context label every vector was signed under.
    static let contextLabel = "signed-rules.v1"

    /// The ML-DSA seed: bytes 0x00 through 0x1f.
    static let mldsaSeed = Data((0..<32).map { UInt8($0) })

    /// SHA-384 of the ML-DSA-87 public key OpenSSL derives from `mldsaSeed` (2,592 bytes).
    static let mldsa87PublicKeyDigestHex = "57a8bdb8699c4db011830200874c10c134673783ba0a2b166bd32f1e780328162b7a84e6dcb43709b1851efbf9fd34ea"

    /// SHA-384 of the ML-DSA-65 public key OpenSSL derives from `mldsaSeed` (1,952 bytes).
    static let mldsa65PublicKeyDigestHex = "3ccc1ab7c3c9b7bcb81b2266f5da286dda4a3b4436f2b2cd2d47fcdf75329d94a4fa3b1daed007c3fa3060a416432ec2"

    /// The P-384 private scalar: bytes 0x01 through 0x30.
    static let p384Scalar = Data((1...48).map { UInt8($0) })

    /// SHA-384 of the X9.63 uncompressed public key of `p384Scalar` (97 bytes).
    static let p384PublicKeyDigestHex = "a85625c423c3ef61d17eeb4ee512919375fbe492e3d918188e4ae92e4742104a70b56b7238f538c9cb579040911f5647"

    /// `0x0f || "signed-rules.v1" || message`, in hex: what an ES384 signature is made over.
    static let framedMessageHex = "0f7369676e65642d72756c65732e763154686520717569636b2062726f776e20666f78206a756d7073206f76657220746865206c617a7920646f67"

    static func data(_ base64: String) throws -> Data {
        guard let data = Data(base64Encoded: base64) else { throw VectorError.notBase64 }
        return data
    }

    enum VectorError: Error { case notBase64, notHex, missing(String) }

    /// The X9.63 uncompressed public key of `p384Scalar`.
    static let p384PublicKeyX963Base64 = """
        BMdvIoPdqVzUmw7Z5zPSkER043IW8SThPSyatM8BAhxJrZyrs9C5dJmu8vCrMT+gKCa8H4NFG1yJYqdcr/c1iNRACmKWQ2FU+zQ8\
        OT6RBIpse8utyDzYpfJv6uiDFW+SoQ==
        """

    /// ECDSA P-384/SHA-384 over `framedMessageHex`, as r || s.
    static let es384SignatureOverFramedMessageBase64 = """
        7d2fYT4GAKRIXVZE6tmUBqOdAbyCu1d+vFov15uOuz97ZNX527SbkTtbiE9MaYcc1OamUe9XE221aFU4N/Nby06JvG0rFZaJOH2B\
        74dlE3M0EzF9JZ3HCwHH2PTZQIbq
        """

    /// ECDSA P-384/SHA-384 over `message` with no framing, as r || s. Must not verify.
    static let es384SignatureOverBareMessageBase64 = """
        qG1380uptlzEpby1BhL4ELcMj37ExTPpEXpWXh+1BtPBVMuBPZcY4EiuyjJU7gU733HgJeUQtj0ks1zecKIwPT5QNSFTG6GovGTa\
        fMqFt3urImRl1bJT5KYj8kVizrP7
        """

    /// ML-DSA-87 over `message` under `contextLabel`, by the key from `mldsaSeed` (4,627 bytes).
    static let mldsa87SignatureBase64 = """
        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
        """

    /// The ML-DSA-65 public key OpenSSL derives from `mldsaSeed` (1,952 bytes).
    static let mldsa65PublicKeyBase64 = """
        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\
        RE8=
        """

    /// ML-DSA-65 over `message` under `contextLabel`, by the key from `mldsaSeed` (3,309 bytes).
    static let mldsa65SignatureBase64 = """
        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\
        AAAACA0aIiYu
        """
}
