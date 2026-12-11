import Foundation
import Testing
import SwiftSigning
@testable import SwiftSigningCrypto

/// The NIST key-generation vectors and the Wycheproof verify vectors, through the seam, for
/// every ML-DSA implementation this process can run.
///
/// The bundled files are a subset taken from swift-crypto's `Tests/CryptoExtrasVectors`; each
/// names its source. Set `SWIFTSIGNING_VECTOR_DIRECTORY` to that directory (it is in the
/// swift-crypto checkout under `.build/checkouts`) to run the complete files as well.
@Suite("ML-DSA reference vectors", .enabled(if: Support.hasMLDSA))
struct ReferenceVectorTests {
    struct KeyGenerationFile: Decodable {
        struct Vector: Decodable {
            let seed: String
            let pub: String?
            let publicKeySHA384: String?
        }
        let testVectors: [Vector]
    }

    struct VerifyFile: Decodable {
        struct Group: Decodable {
            let publicKey: String
            let tests: [Case]
        }
        struct Case: Decodable {
            let tcId: Int
            let msg: String
            let ctx: String?
            let sig: String
            let result: String
        }
        let numberOfTests: Int
        let testGroups: [Group]
    }

    static let directoryVariable = "SWIFTSIGNING_VECTOR_DIRECTORY"
    static let fullDirectory = ProcessInfo.processInfo.environment[directoryVariable]

    static func bundled<File: Decodable>(_ name: String, as type: File.Type) throws -> File {
        guard let url = Bundle.module.url(forResource: name, withExtension: "json", subdirectory: "ReferenceVectors") else {
            throw Vectors.VectorError.missing(name)
        }
        return try JSONDecoder().decode(type, from: Data(contentsOf: url))
    }

    static func full<File: Decodable>(_ name: String, as type: File.Type) throws -> File {
        guard let fullDirectory else { throw Vectors.VectorError.missing(directoryVariable) }
        let url = URL(fileURLWithPath: fullDirectory).appendingPathComponent(name)
        return try JSONDecoder().decode(type, from: Data(contentsOf: url))
    }

    /// Every seed must give the published public key: compared whole if the file carries it, else by SHA-384.
    static func checkKeyGeneration(_ file: KeyGenerationFile, support: PlatformSupport) throws -> Int {
        for vector in file.testVectors {
            let signer = try MLDSA87Signer(seed: try Support.hexData(vector.seed), support: support)
            var comparisons = 0
            if let pub = vector.pub {
                #expect(signer.publicKey.publicKey == (try Support.hexData(pub)), "seed \(vector.seed)")
                comparisons += 1
            }
            if let digest = vector.publicKeySHA384 {
                #expect(signer.keyID.rawValue == "mldsa87:" + digest, "seed \(vector.seed)")
                comparisons += 1
            }
            #expect(comparisons == 1, "a vector carries the public key or its digest")
        }
        return file.testVectors.count
    }

    /// Runs every case through the point where a key is parsed and a signature checked, and,
    /// where the vector has a context, through `KeyRingVerifier` as a caller would.
    static func checkVerification(_ file: VerifyFile, algorithm: SignatureAlgorithm, support: PlatformSupport) throws -> Int {
        let policy = try VerificationPolicy(allowed: [.mldsa87, .mldsa65])
        var checked = 0
        for group in file.testGroups {
            let publicKey = try Support.hexData(group.publicKey)
            for test in group.tests {
                let message = try Support.hexData(test.msg)
                let signature = try Support.hexData(test.sig)
                let contextBytes = try Support.hexData(test.ctx ?? "")
                let expected = test.result == "valid"
                #expect(expected || test.result == "invalid", "tcId \(test.tcId) has a result this test does not know")

                var accepted = false
                if case .mldsa(let isValid)? = try? VerifyingKey.parse(algorithm, publicKey, support: support) {
                    accepted = isValid(signature, message, contextBytes)
                }
                #expect(accepted == expected, "tcId \(test.tcId) at the key")
                checked += 1

                guard !contextBytes.isEmpty else { continue }
                // A context this package cannot express is refused before any key is consulted.
                guard let context = try? SigningContext(String(decoding: contextBytes, as: UTF8.self)) else {
                    #expect(contextBytes.count > SigningContext.maximumByteCount, "tcId \(test.tcId)")
                    #expect(!expected, "tcId \(test.tcId)")
                    continue
                }
                let record = try PublicKeyRecord(
                    keyID: KeyID.derived(algorithm: algorithm, encodedPublicKey: publicKey),
                    publicKey: publicKey
                )
                let verifier = try KeyRingVerifier(keyRing: KeyRing([record]), support: support)
                let value = SignedValue(algorithm: algorithm, keyID: record.keyID, signature: signature)
                if expected {
                    #expect(throws: Never.self, "tcId \(test.tcId) through the verifier") {
                        try verifier.verify(value, of: message, context: context, policy: policy, now: Support.now)
                    }
                } else {
                    #expect(throws: SigningError.invalidSignature, "tcId \(test.tcId) through the verifier") {
                        try verifier.verify(value, of: message, context: context, policy: policy, now: Support.now)
                    }
                }
            }
        }
        #expect(checked == file.numberOfTests)
        return checked
    }

    @Test("NIST ML-DSA-87 key generation: every seed gives the published public key", arguments: Support.mldsaPaths)
    func nistKeyGeneration(support: PlatformSupport) throws {
        let file = try Self.bundled("mldsa_nist_keygen_87_digests", as: KeyGenerationFile.self)
        #expect(try Self.checkKeyGeneration(file, support: support) == 25)
    }

    @Test("Wycheproof ML-DSA-87 verify, bundled subset", arguments: Support.mldsaPaths)
    func wycheproof87(support: PlatformSupport) throws {
        let file = try Self.bundled("mldsa_87_verify_subset", as: VerifyFile.self)
        #expect(try Self.checkVerification(file, algorithm: .mldsa87, support: support) == 10)
    }

    @Test("Wycheproof ML-DSA-65 verify, bundled subset", arguments: Support.mldsaPaths)
    func wycheproof65(support: PlatformSupport) throws {
        let file = try Self.bundled("mldsa_65_verify_subset", as: VerifyFile.self)
        #expect(try Self.checkVerification(file, algorithm: .mldsa65, support: support) == 10)
    }

    @Test("The complete NIST and Wycheproof files from the swift-crypto checkout",
          .enabled(if: ReferenceVectorTests.fullDirectory != nil), arguments: Support.mldsaPaths)
    func completeFiles(support: PlatformSupport) throws {
        let keys = try Self.full("mldsa_nist_keygen_87_tests.json", as: KeyGenerationFile.self)
        #expect(try Self.checkKeyGeneration(keys, support: support) == 25)
        let verify87 = try Self.full("mldsa_87_verify_test.json", as: VerifyFile.self)
        #expect(try Self.checkVerification(verify87, algorithm: .mldsa87, support: support) == 76)
        let verify65 = try Self.full("mldsa_65_verify_test.json", as: VerifyFile.self)
        #expect(try Self.checkVerification(verify65, algorithm: .mldsa65, support: support) == 83)
    }

    // MARK: Values signed on another operating system

    /// Signed values made by this package on the machines their names give, committed so that
    /// each implementation checks what the other made on a different operating system.
    static let interoperabilityFixtures = ["interop_native_macos27_arm64", "interop_backported_macos15_x86_64", "interop_native_linux_x86_64"]

    static let outputVariable = "SWIFTSIGNING_INTEROP_OUTPUT"
    static let outputDirectory = ProcessInfo.processInfo.environment[outputVariable]

    @Test("A value signed on another operating system verifies here, and only for its context",
          arguments: interoperabilityFixtures, Support.mldsaPaths)
    func signedElsewhere(fixture: String, support: PlatformSupport) throws {
        guard let url = Bundle.module.url(forResource: fixture, withExtension: "json", subdirectory: "ReferenceVectors") else {
            throw Vectors.VectorError.missing(fixture)
        }
        let value = try SignedValue(encoded: Data(contentsOf: url))
        #expect(value.algorithm == .mldsa87)
        #expect(value.keyID.rawValue == "mldsa87:" + Vectors.mldsa87PublicKeyDigestHex)
        let signer = try MLDSA87Signer(seed: Vectors.mldsaSeed, support: support)
        let verifier = try KeyRingVerifier(keyRing: KeyRing([signer.publicKey]), support: support)
        #expect(throws: Never.self) {
            try verifier.verify(value, of: Vectors.message, context: try Support.context(), policy: .postQuantumOnly, now: Support.now)
        }
        #expect(throws: SigningError.invalidSignature) {
            try verifier.verify(value, of: Vectors.message, context: try SigningContext("signed-rules.v2"),
                                policy: .postQuantumOnly, now: Support.now)
        }
    }

    @Test("Write a value signed by each implementation here, for another machine to verify",
          .enabled(if: ReferenceVectorTests.outputDirectory != nil), arguments: Support.mldsaPaths)
    func writeSignedValue(support: PlatformSupport) throws {
        guard let outputDirectory = Self.outputDirectory else { throw Vectors.VectorError.missing(Self.outputVariable) }
        let signer = try MLDSA87Signer(seed: Vectors.mldsaSeed, support: support)
        let value = try signer.sign(Vectors.message, context: try Support.context())
        let url = URL(fileURLWithPath: outputDirectory).appendingPathComponent("signed_by_\(support.testDescription).json")
        try value.encoded().write(to: url)
        #expect(try SignedValue(encoded: Data(contentsOf: url)) == value)
    }
}
