import Crypto
import Foundation
import Testing
import SwiftSigning
@testable import SwiftSigningCrypto

/// ECDSA over P-384 against vectors this package did not make: RFC 6979 appendix A.2.6 and
/// Wycheproof's `ecdsa_secp384r1_sha384_p1363_test.json`.
///
/// ## What was verified, and how
///
/// Every RFC constant below was extracted by a script from the text of RFC 6979 (fetched from
/// https://www.rfc-editor.org/rfc/rfc6979.txt, appendix A.2.6), not typed, and then checked with
/// the OpenSSL 4.1.0 command line on 2026-12-12:
///
/// - The private key `x` was written as a SEC1 `ECPrivateKey` for `secp384r1`, and
///   `openssl ec -pubout` derived a public key that is byte for byte the RFC's `Ux`, `Uy`
///   (uncompressed point `04 || Ux || Uy`, 97 bytes).
/// - For `"sample"` and `"test"`, with no trailing newline, `(r, s)` was DER-encoded as
///   `SEQUENCE { INTEGER r, INTEGER s }` and `openssl dgst -sha384 -verify` against that public key
///   printed `Verified OK`. The same command refused each of: `r` with its last bit flipped, `s`
///   with its last bit flipped, `r` and `s` swapped, and the "sample" signature against the "test" message.
/// - The key ID digest below is `openssl dgst -sha384` over the 97-byte point, and agrees with
///   Python's `hashlib.sha384` over the same bytes.
/// - `q`, the group order, is the RFC's own value and is used only to build out-of-range scalars.
///
/// The Wycheproof subset (`ReferenceVectors/ecdsa_secp384r1_sha384_p1363_subset.json`, 37 of the
/// 270 cases, from swift-crypto's `Tests/Test Vectors`) was cut from that file by a script; it
/// changes no value, and its header says how it was selected.
///
/// ## What these vectors can and cannot prove
///
/// They pin: that the 48-byte scalar form is read as RFC 6979 reads it; that the public key
/// and the key ID are what the rules say; that the "96 bytes, r then s" encoding is the RFC's
/// `(r, s)` in that order; and that the 96-byte parser and the primitive refuse a wrong length,
/// zero and out-of-range values.
///
/// They cannot compare signature bytes: the signer is randomized, so no output equals the
/// RFC's deterministic `(r, s)`. And the seam signs a context-framed message, so an RFC
/// `(message, signature)` pair cannot be put through `KeyRingVerifier` as it stands: it is
/// checked at the key, with the same parse and the same primitive the verifier uses. What this does
/// not exercise is `KeyRingVerifier.verify` over a vector; that is covered by the OpenSSL-signed
/// framed value in `ECDSATests`.
@Suite("ES384 against RFC 6979 and Wycheproof")
struct ECDSAReferenceVectorTests {
    // RFC 6979 appendix A.2.6, curve NIST P-384. Hex, as extracted from the RFC.
    static let privateScalarHex = "6b9d3dad2e1b8c1c05b19875b6659f4de23c3b667bf297ba9aa47740787137d896d5724e4c70a825f872c9ea60d2edf5"
    static let ux = "ec3a4e415b4e19a4568618029f427fa5da9a8bc4ae92e02e06aae5286b300c64def8f0ea9055866064a254515480bc13"
    static let uy = "8015d9b72d7d57244ea8ef9ac0c621896708a59367f9dfb9f54ca84b3f1c9db1288b231c3ae0d4fe7344fd2533264720"
    static let groupOrderHex = "ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973"

    /// SHA-384 of `04 || Ux || Uy`, from `openssl dgst -sha384` over those 97 bytes.
    static let expectedDigestHex = "ebe1f3b0fed114eaf158783d8c3227f2d8e05ea982ef00c64a08460b4649011fe3da6e291a22af14445ccae1981dff5b"

    struct Signature: Sendable {
        let message: String
        let r: String
        let s: String
        var raw: Data { get throws { try Support.hexData(r + s) } }
    }

    /// SHA-384, "sample" and "test".
    static let signatures: [Signature] = [
        Signature(message: "sample", r: "94edbb92a5ecb8aad4736e56c691916b3f88140666ce9fa73d64c4ea95ad133c81a648152e44acf96e36dd1e80fabe46", s: "99ef4aeb15f178cea1fe40db2603138f130e740a19624526203b6351d0a3a94fa329c145786e679e7b82c71a38628ac8"),
        Signature(message: "test", r: "8203b63d3c853e8d77227fb377bcf7b7b772e97892a80f36ab775d509d7a5feb0542a7f0812998da8f1dd3ca3cf023db", s: "ddd0760448d42d8a43af45af836fce4de8be06b485e9b61b827c2f13173923e06a739f040649a667bf3b828246baa5a5"),
    ]

    static func signer() throws -> ECDSAP384Signer {
        try ECDSAP384Signer(rawScalar: Support.hexData(privateScalarHex))
    }

    /// The key as the verifier parses it: the same function, the same checks.
    static func publicKey() throws -> P384.Signing.PublicKey {
        guard case .ecdsaP384(let key) = try VerifyingKey.parse(.ecdsaP384SHA384, signer().publicKey.publicKey, support: .current) else {
            throw Vectors.VectorError.missing("an ES384 key")
        }
        return key
    }

    /// What this package's verification does to a raw signature and a message: the 96-byte rule,
    /// then the primitive, which hashes the message with SHA-384.
    static func accepts(_ raw: Data, of message: Data, under key: P384.Signing.PublicKey) -> Bool {
        guard let signature = try? KeyRingVerifier.es384Signature(raw) else { return false }
        return key.isValidSignature(signature, for: message)
    }

    // MARK: Key

    @Test("The RFC private scalar gives exactly the RFC public point, and the ID is the SHA-384 digest of it")
    func keyFromRFCScalar() throws {
        let signer = try Self.signer()
        let point = try Support.hexData("04" + Self.ux + Self.uy)
        #expect(point.count == 97)
        #expect(signer.publicKey.publicKey == point)
        #expect(signer.keyID.rawValue == "es384:" + Self.expectedDigestHex)
        #expect(signer.rawScalar == (try Support.hexData(Self.privateScalarHex)))
    }

    // MARK: RFC 6979 signatures

    @Test("The RFC's (r, s), as 96 bytes R then S, verifies under the derived key", arguments: signatures)
    func rfcSignatureVerifies(vector: Signature) throws {
        let raw = try vector.raw
        #expect(raw.count == 96)
        #expect(Self.accepts(raw, of: Data(vector.message.utf8), under: try Self.publicKey()))
    }

    @Test("Each way of damaging the RFC signature is refused, and the undamaged one is the control",
          arguments: signatures)
    func damagedSignatureIsRefused(vector: Signature) throws {
        let key = try Self.publicKey()
        let message = Data(vector.message.utf8)
        let raw = try vector.raw
        // The control: if this failed, every refusal below would prove nothing.
        #expect(Self.accepts(raw, of: message, under: key))

        for position in [0, 47, 48, 95] {
            var flipped = raw
            flipped[position] ^= 0x01
            #expect(!Self.accepts(flipped, of: message, under: key), "one bit flipped at byte \(position)")
        }
        let swapped = try Support.hexData(vector.s + vector.r)
        #expect(!Self.accepts(swapped, of: message, under: key), "r and s swapped")
        #expect(!Self.accepts(raw, of: Data((vector.message + "!").utf8), under: key), "message changed")
        #expect(!Self.accepts(raw, of: Data(vector.message.utf8.dropLast()), under: key), "message shortened")
        let other = try #require(Self.signatures.first { $0.message != vector.message })
        #expect(!Self.accepts(raw, of: Data(other.message.utf8), under: key), "the other message")
    }

    @Test("A signature of the wrong length is refused before the primitive sees it")
    func lengthRule() throws {
        let raw = try Self.signatures[0].raw
        for length in [0, 1, 95, 97, 98, 192] {
            let resized = length <= raw.count ? raw.prefix(length) : raw + Data(repeating: 0, count: length - raw.count)
            #expect(throws: SigningError.invalidSignature, "\(length) bytes") {
                try KeyRingVerifier.es384Signature(Data(resized))
            }
        }
        #expect(throws: Never.self) { try KeyRingVerifier.es384Signature(raw) }
    }

    @Test("r or s equal to zero, or at or above the group order, is refused")
    func rangeRule() throws {
        let key = try Self.publicKey()
        let message = Data("sample".utf8)
        let sample = Self.signatures[0]
        let zero = String(repeating: "00", count: 48)
        let one = String(repeating: "00", count: 47) + "01"
        let order = Self.groupOrderHex
        let orderPlusOne = try Self.hexData(plusOne: order)
        let allOnes = String(repeating: "ff", count: 48)
        let cases: [(String, String)] = [
            ("r = 0", zero + sample.s), ("s = 0", sample.r + zero), ("r = s = 0", zero + zero),
            ("r = n", order + sample.s), ("s = n", sample.r + order),
            ("r = n + 1", orderPlusOne + sample.s), ("s = n + 1", sample.r + orderPlusOne),
            ("r = 2^384 - 1", allOnes + sample.s), ("s = 2^384 - 1", sample.r + allOnes),
        ]
        // Control: the same shape with in-range values is what the RFC gives, and verifies.
        #expect(Self.accepts(try Support.hexData(sample.r + sample.s), of: message, under: key))
        // Control: in-range but wrong values are refused too, so a refusal above is not just "any other value".
        #expect(!Self.accepts(try Support.hexData(one + one), of: message, under: key))
        for (name, hex) in cases {
            #expect(!Self.accepts(try Support.hexData(hex), of: message, under: key), "\(name)")
        }
    }

    /// `hex` plus one, as 48 big-endian bytes in hex. The order is far below 2^384, so it cannot carry out.
    static func hexData(plusOne hex: String) throws -> String {
        var bytes = [UInt8](try Support.hexData(hex))
        var index = bytes.count - 1
        while index >= 0 {
            let (sum, overflow) = bytes[index].addingReportingOverflow(1)
            bytes[index] = sum
            if !overflow { break }
            index -= 1
        }
        return Support.hex(Data(bytes))
    }

    // MARK: Our own signatures, checked another way

    /// A minimal DER `SEQUENCE { INTEGER r, INTEGER s }`, written here and not by the library
    /// under test: strips leading zeros, adds one back when the high bit is set.
    static func der(r: Data, s: Data) -> Data {
        func integer(_ value: Data) -> Data {
            var bytes = Array(value.drop { $0 == 0 })
            if bytes.isEmpty { bytes = [0] }
            if bytes[0] & 0x80 != 0 { bytes.insert(0, at: 0) }
            return Data([0x02, UInt8(bytes.count)] + bytes)
        }
        let body = integer(r) + integer(s)
        // Two 48-byte integers with padding are at most 102 bytes: a one-byte length is enough.
        return Data([0x30, UInt8(body.count)]) + body
    }

    @Test("Our signature, split R then S, verifies as DER over the SHA-384 digest of the framed bytes built by hand")
    func ownSignatureThroughAnotherRoute() throws {
        let signer = try Self.signer()
        let label = "signed-rules.v1"
        let context = try SigningContext(label)
        let message = Data("sample".utf8)
        let value = try signer.sign(message, context: context)
        #expect(value.signature.count == 96)

        // The framing written out in the test: one length byte, the label, the message.
        let framed = Data([UInt8(label.utf8.count)]) + Data(label.utf8) + message
        #expect(framed == ES384Framing.framedMessage(message, context: context))

        let r = value.signature.prefix(48)
        let s = value.signature.suffix(48)
        let derSignature = try P384.Signing.ECDSASignature(derRepresentation: Self.der(r: Data(r), s: Data(s)))
        let key = try P384.Signing.PublicKey(x963Representation: try Support.hexData("04" + Self.ux + Self.uy))
        #expect(key.isValidSignature(derSignature, for: SHA384.hash(data: framed)))

        // And it is not a signature over the bare message, or over another context.
        #expect(!key.isValidSignature(derSignature, for: SHA384.hash(data: message)))
        let otherContext = Data([UInt8(2)]) + Data("ab".utf8) + message
        #expect(!key.isValidSignature(derSignature, for: SHA384.hash(data: otherContext)))
    }

    // MARK: Wycheproof

    struct WycheproofFile: Decodable {
        struct Group: Decodable {
            /// The uncompressed point, in hex. The bundled subset stores it as a string; the complete file
            /// stores an object that has it under `uncompressed`.
            let publicKey: String
            let tests: [Case]

            private struct KeyObject: Decodable {
                let uncompressed: String
            }

            private enum CodingKeys: String, CodingKey {
                case publicKey, tests
            }

            init(from decoder: any Decoder) throws {
                let container = try decoder.container(keyedBy: CodingKeys.self)
                tests = try container.decode([Case].self, forKey: .tests)
                if let text = try? container.decode(String.self, forKey: .publicKey) {
                    publicKey = text
                } else {
                    publicKey = try container.decode(KeyObject.self, forKey: .publicKey).uncompressed
                }
            }
        }
        struct Case: Decodable {
            let tcId: Int
            let comment: String
            let flags: [String]
            let msg: String
            let sig: String
            let result: String
        }
        let numberOfTests: Int
        let testGroups: [Group]
    }

    static let fileName = "ecdsa_secp384r1_sha384_p1363_test.json"

    /// Runs every case, and returns how many had each kind of defect, so the caller can
    /// check that the test saw the defects it claims to check.
    struct Tally {
        var checked = 0
        var wrongLength = 0
        var zero = 0
        var outOfRange = 0
        var valid = 0
    }

    static func check(_ file: WycheproofFile) throws -> Tally {
        var tally = Tally()
        let order = try Support.hexData(groupOrderHex)
        for group in file.testGroups {
            let keyBytes = try Support.hexData(group.publicKey)
            let key: P384.Signing.PublicKey
            // Every Wycheproof key is a valid P-384 point in this file, so the parse must succeed.
            guard case .ecdsaP384(let parsed) = try VerifyingKey.parse(.ecdsaP384SHA384, keyBytes, support: .current) else {
                throw Vectors.VectorError.missing("a P-384 key")
            }
            key = parsed
            for test in group.tests {
                let message = try Support.hexData(test.msg)
                let raw = try Support.hexData(test.sig)
                let expected = test.result == "valid"
                #expect(expected || test.result == "invalid", "tcId \(test.tcId) has a result this test does not know")
                #expect(accepts(raw, of: message, under: key) == expected, "tcId \(test.tcId): \(test.comment)")
                tally.checked += 1
                if expected { tally.valid += 1 }

                if raw.count != 96 {
                    tally.wrongLength += 1
                    #expect(!expected, "tcId \(test.tcId): a wrong length is never valid")
                    #expect((try? KeyRingVerifier.es384Signature(raw)) == nil, "tcId \(test.tcId) is refused by the length rule")
                    continue
                }
                let r = Data(raw.prefix(48)), s = Data(raw.suffix(48))
                let zeros = Data(repeating: 0, count: 48)
                if r == zeros || s == zeros {
                    tally.zero += 1
                    #expect(!expected, "tcId \(test.tcId): zero is never valid")
                }
                if !r.lexicographicallyPrecedes(order) || !s.lexicographicallyPrecedes(order) {
                    tally.outOfRange += 1
                    #expect(!expected, "tcId \(test.tcId): at or above the order is never valid")
                }
            }
        }
        #expect(tally.checked == file.numberOfTests)
        return tally
    }

    @Test("Wycheproof ECDSA P-384 SHA-384, IEEE P1363: bundled subset")
    func wycheproofSubset() throws {
        let file = try ReferenceVectorTests.bundled("ecdsa_secp384r1_sha384_p1363_subset", as: WycheproofFile.self)
        let tally = try Self.check(file)
        #expect(tally.checked == 37)
        // The subset must contain the defects the rules above are about, or those rules are untested.
        #expect(tally.valid > 0)
        #expect(tally.wrongLength > 0)
        #expect(tally.zero > 0)
        #expect(tally.outOfRange > 0)
    }

    /// The complete file is in swift-crypto's `Tests/Test Vectors`, next to the `CryptoExtrasVectors`
    /// directory the ML-DSA files use; either may be named by `SWIFTSIGNING_VECTOR_DIRECTORY`.
    static func fullFile() throws -> WycheproofFile {
        guard let directory = ReferenceVectorTests.fullDirectory else { throw Vectors.VectorError.missing(ReferenceVectorTests.directoryVariable) }
        let base = URL(fileURLWithPath: directory)
        let candidates = [base, base.deletingLastPathComponent().appendingPathComponent("Test Vectors")]
        for candidate in candidates {
            let url = candidate.appendingPathComponent(fileName)
            if let data = try? Data(contentsOf: url) { return try JSONDecoder().decode(WycheproofFile.self, from: data) }
        }
        throw Vectors.VectorError.missing(fileName)
    }

    @Test("The complete Wycheproof ECDSA P-384 file from the swift-crypto checkout",
          .enabled(if: ReferenceVectorTests.fullDirectory != nil))
    func wycheproofComplete() throws {
        let tally = try Self.check(try Self.fullFile())
        #expect(tally.checked == 270)
    }
}
