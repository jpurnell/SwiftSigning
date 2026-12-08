import Foundation
import Testing
import SwiftSigning
@testable import SwiftSigningCrypto

/// ML-DSA in a format a standard fixes: a raw FIPS 204 public key, a raw signature and the
/// context string the standard dictates. For COSE (RFC 9964, and so WebAuthn) that is empty.
///
/// The known answers are the Wycheproof verify vectors and signatures made by the OpenSSL
/// command line. A vector signed under a non-empty context is a valid signature that is not a
/// COSE signature, so it must be refused here.
@Suite("ML-DSA in a standard-fixed format", .enabled(if: Support.hasMLDSA))
struct StandardFormatTests {
    typealias VerifyFile = ReferenceVectorTests.VerifyFile

    /// What a file's cases came to: accepted, refused although valid under their own context, and all.
    struct Tally: Equatable {
        var accepted = 0
        var validUnderAnotherContext = 0
        var checked = 0
    }

    /// Runs every case as a COSE signature. A case is expected to verify only if the vector is
    /// valid and was signed without a context string.
    static func checkCOSE(_ file: VerifyFile, algorithm: SignatureAlgorithm, support: PlatformSupport) throws -> Tally {
        var tally = Tally()
        for group in file.testGroups {
            let publicKey = try Support.hexData(group.publicKey)
            for test in group.tests {
                let message = try Support.hexData(test.msg)
                let signature = try Support.hexData(test.sig)
                let hasContext = !(test.ctx ?? "").isEmpty
                let expected = test.result == "valid" && !hasContext
                tally.checked += 1
                if test.result == "valid" && hasContext { tally.validUnderAnotherContext += 1 }

                let key: StandardFormatMLDSAVerifier
                do {
                    key = try StandardFormatMLDSAVerifier(algorithm: algorithm, publicKey: publicKey, support: support)
                } catch {
                    #expect(error == .keyMaterial("not a FIPS 204 public key of this parameter set"), "tcId \(test.tcId)")
                    #expect(!expected, "tcId \(test.tcId): the key of a valid vector was refused")
                    continue
                }
                if expected {
                    #expect(throws: Never.self, "tcId \(test.tcId)") {
                        try key.verify(signature, of: message, format: .cose)
                    }
                    tally.accepted += 1
                } else {
                    #expect(throws: SigningError.invalidSignature, "tcId \(test.tcId)") {
                        try key.verify(signature, of: message, format: .cose)
                    }
                }
            }
        }
        #expect(tally.checked == file.numberOfTests)
        return tally
    }

    // MARK: Known answers

    @Test("Wycheproof ML-DSA-87, bundled subset: only valid signatures made without a context verify",
          arguments: Support.mldsaPaths)
    func wycheproof87(support: PlatformSupport) throws {
        let file = try ReferenceVectorTests.bundled("mldsa_87_verify_subset", as: VerifyFile.self)
        let tally = try Self.checkCOSE(file, algorithm: .mldsa87, support: support)
        #expect(tally == Tally(accepted: 2, validUnderAnotherContext: 2, checked: 10))
    }

    @Test("Wycheproof ML-DSA-65, bundled subset: only valid signatures made without a context verify",
          arguments: Support.mldsaPaths)
    func wycheproof65(support: PlatformSupport) throws {
        let file = try ReferenceVectorTests.bundled("mldsa_65_verify_subset", as: VerifyFile.self)
        let tally = try Self.checkCOSE(file, algorithm: .mldsa65, support: support)
        #expect(tally == Tally(accepted: 2, validUnderAnotherContext: 2, checked: 10))
    }

    @Test("OpenSSL, no context string: deterministic and hedged signatures verify; one made under a context does not",
          arguments: [(SignatureAlgorithm.mldsa87, "openssl_empty_context_87"), (SignatureAlgorithm.mldsa65, "openssl_empty_context_65")],
          Support.mldsaPaths)
    func openSSL(vector: (algorithm: SignatureAlgorithm, file: String), support: PlatformSupport) throws {
        let file = try ReferenceVectorTests.bundled(vector.file, as: VerifyFile.self)
        let tally = try Self.checkCOSE(file, algorithm: vector.algorithm, support: support)
        #expect(tally == Tally(accepted: 2, validUnderAnotherContext: 1, checked: 3))
    }

    @Test("The OpenSSL ML-DSA-87 key is the key the seam derives from the same seed", arguments: Support.mldsaPaths)
    func openSSLKeyIsTheSeedsKey(support: PlatformSupport) throws {
        let file = try ReferenceVectorTests.bundled("openssl_empty_context_87", as: VerifyFile.self)
        let signer = try MLDSA87Signer(seed: Vectors.mldsaSeed, support: support)
        #expect(try file.testGroups.map { try Support.hexData($0.publicKey) } == [signer.publicKey.publicKey])
    }

    @Test("The complete Wycheproof files from the swift-crypto checkout, as COSE signatures",
          .enabled(if: ReferenceVectorTests.fullDirectory != nil), arguments: Support.mldsaPaths)
    func completeFiles(support: PlatformSupport) throws {
        let verify87 = try ReferenceVectorTests.full("mldsa_87_verify_test.json", as: VerifyFile.self)
        #expect(try Self.checkCOSE(verify87, algorithm: .mldsa87, support: support)
                == Tally(accepted: 54, validUnderAnotherContext: 2, checked: 76))
        let verify65 = try ReferenceVectorTests.full("mldsa_65_verify_test.json", as: VerifyFile.self)
        #expect(try Self.checkCOSE(verify65, algorithm: .mldsa65, support: support)
                == Tally(accepted: 63, validUnderAnotherContext: 2, checked: 83))
    }

    // MARK: The two formats do not cross

    @Test("A signature made through the seam, which always has a context, is not a COSE signature",
          arguments: Support.mldsaPaths)
    func seamSignatureIsNotStandard(support: PlatformSupport) throws {
        let signer = try MLDSA87Signer(seed: Vectors.mldsaSeed, support: support)
        let value = try signer.sign(Vectors.message, context: try Support.context())
        let key = try StandardFormatMLDSAVerifier(algorithm: .mldsa87, publicKey: signer.publicKey.publicKey, support: support)
        #expect(key.algorithm == .mldsa87)
        #expect(throws: SigningError.invalidSignature) {
            try key.verify(value.signature, of: Vectors.message, format: .cose)
        }
        // The OpenSSL signature under "signed-rules.v1" verifies through the seam (`MLDSATests`), and not here.
        #expect(throws: SigningError.invalidSignature) {
            try key.verify(try Vectors.data(Vectors.mldsa87SignatureBase64), of: Vectors.message, format: .cose)
        }
    }

    @Test("A COSE signature does not verify for a changed message, a flipped bit or another length",
          arguments: Support.mldsaPaths)
    func alteredInputs(support: PlatformSupport) throws {
        let file = try ReferenceVectorTests.bundled("openssl_empty_context_87", as: VerifyFile.self)
        let group = try #require(file.testGroups.first)
        let test = try #require(group.tests.first)
        let message = try Support.hexData(test.msg)
        let signature = try Support.hexData(test.sig)
        let key = try StandardFormatMLDSAVerifier(algorithm: .mldsa87, publicKey: try Support.hexData(group.publicKey), support: support)
        #expect(throws: Never.self) { try key.verify(signature, of: message, format: .cose) }
        // Byte sequences that are not `Data` are accepted as they are.
        #expect(throws: Never.self) { try key.verify(Array(signature), of: Array(message), format: .cose) }

        #expect(throws: SigningError.invalidSignature) { try key.verify(signature, of: Data(message.dropLast()), format: .cose) }
        #expect(throws: SigningError.invalidSignature) { try key.verify(signature, of: message + Data([0]), format: .cose) }
        var flipped = signature
        flipped[100] ^= 0x80
        #expect(throws: SigningError.invalidSignature) { try key.verify(flipped, of: message, format: .cose) }
        for count in [0, 1, 4_626, 4_628] {
            let resized = Data((signature + Data([0])).prefix(count))
            #expect(throws: SigningError.invalidSignature, "\(count) bytes") { try key.verify(resized, of: message, format: .cose) }
        }
    }

    // MARK: Keys

    @Test("A public key of another parameter set, or of no parameter set, is refused when the key is read",
          arguments: Support.mldsaPaths)
    func wrongKey(support: PlatformSupport) throws {
        let refused = SigningError.keyMaterial("not a FIPS 204 public key of this parameter set")
        let key87 = try MLDSA87Signer(seed: Vectors.mldsaSeed, support: support).publicKey.publicKey
        let key65 = try Vectors.data(Vectors.mldsa65PublicKeyBase64)
        #expect(throws: refused) { try StandardFormatMLDSAVerifier(algorithm: .mldsa87, publicKey: key65, support: support) }
        #expect(throws: refused) { try StandardFormatMLDSAVerifier(algorithm: .mldsa65, publicKey: key87, support: support) }
        for count in [0, 32, 1_312, 2_591, 2_593] {
            #expect(throws: refused, "\(count) bytes") {
                try StandardFormatMLDSAVerifier(algorithm: .mldsa87, publicKey: Data(repeating: 0x5A, count: count), support: support)
            }
        }
        #expect(throws: Never.self) { try StandardFormatMLDSAVerifier(algorithm: .mldsa65, publicKey: key65, support: support) }
    }

    @Test("One key serves concurrent callers", arguments: Support.mldsaPaths)
    func concurrentUse(support: PlatformSupport) async throws {
        let file = try ReferenceVectorTests.bundled("openssl_empty_context_65", as: VerifyFile.self)
        let group = try #require(file.testGroups.first)
        let test = try #require(group.tests.first)
        let message = try Support.hexData(test.msg)
        let signature = try Support.hexData(test.sig)
        let key = try StandardFormatMLDSAVerifier(algorithm: .mldsa65, publicKey: try Support.hexData(group.publicKey), support: support)
        let passed = await withTaskGroup(of: Bool.self) { tasks in
            for _ in 0..<16 {
                tasks.addTask {
                    do {
                        try key.verify(signature, of: message, format: .cose)
                        return true
                    } catch {
                        return false
                    }
                }
            }
            var count = 0
            for await accepted in tasks where accepted { count += 1 }
            return count
        }
        #expect(passed == 16)
    }
}

/// What a caller is told before it offers ML-DSA to anyone, and what it gets where there is none.
/// These run on every platform.
@Suite("ML-DSA in a standard-fixed format: availability")
struct StandardFormatAvailabilityTests {
    static let strongestFirst: [SignatureAlgorithm] = [.mldsa87, .mldsa65]

    @Test("The verifiable parameter sets are both, strongest first, or none: by implementation")
    func verifiableBySupport() {
        #expect(StandardFormatMLDSAVerifier.verifiableAlgorithms(support: .unavailable) == [])
        #expect(StandardFormatMLDSAVerifier.verifiableAlgorithms(support: .native) == (Support.hasNative ? Self.strongestFirst : []))
        #expect(StandardFormatMLDSAVerifier.verifiableAlgorithms(support: .backported) == (Support.hasBackport ? Self.strongestFirst : []))
    }

    @Test("The public answer is the running process's: empty exactly where ML-DSA cannot be verified")
    func verifiableHere() {
        #expect(StandardFormatMLDSAVerifier.verifiableAlgorithms == (Support.hasMLDSA ? Self.strongestFirst : []))
        #expect(StandardFormatMLDSAVerifier.verifiableAlgorithms == StandardFormatMLDSAVerifier.verifiableAlgorithms(support: .current))
    }

    @Test("Every parameter set reported as verifiable reads a key and checks a signature", .enabled(if: Support.hasMLDSA))
    func reportedMeansUsable() throws {
        for algorithm in StandardFormatMLDSAVerifier.verifiableAlgorithms {
            let name = algorithm == .mldsa87 ? "openssl_empty_context_87" : "openssl_empty_context_65"
            let file = try ReferenceVectorTests.bundled(name, as: ReferenceVectorTests.VerifyFile.self)
            let group = try #require(file.testGroups.first)
            let test = try #require(group.tests.first)
            let key = try StandardFormatMLDSAVerifier(algorithm: algorithm, publicKey: try Support.hexData(group.publicKey))
            #expect(key.algorithm == algorithm)
            #expect(throws: Never.self) {
                try key.verify(try Support.hexData(test.sig), of: try Support.hexData(test.msg), format: .cose)
            }
        }
    }

    @Test("Without ML-DSA a key cannot be read, and the error names the parameter set: nothing about the key is examined",
          arguments: [SignatureAlgorithm.mldsa87, .mldsa65])
    func unavailable(algorithm: SignatureAlgorithm) throws {
        let realKey = try Vectors.data(Vectors.mldsa65PublicKeyBase64)
        for publicKey in [realKey, Data(repeating: 0x5A, count: 2_592), Data()] {
            #expect(throws: SigningError.algorithmUnavailableOnThisPlatform(algorithm)) {
                try StandardFormatMLDSAVerifier(algorithm: algorithm, publicKey: publicKey, support: .unavailable)
            }
        }
    }

    @Test("A build that does not carry the backport, asked for it, says unavailable", .enabled(if: !Support.hasBackport))
    func backportNotBuilt() throws {
        #expect(throws: SigningError.algorithmUnavailableOnThisPlatform(.mldsa65)) {
            try StandardFormatMLDSAVerifier(algorithm: .mldsa65, publicKey: try Vectors.data(Vectors.mldsa65PublicKeyBase64),
                                            support: .backported)
        }
    }

    @Test("An operating system without ML-DSA asked for the native path says unavailable", .enabled(if: !Support.hasNative))
    func nativeNotPresent() throws {
        #expect(throws: SigningError.algorithmUnavailableOnThisPlatform(.mldsa65)) {
            try StandardFormatMLDSAVerifier(algorithm: .mldsa65, publicKey: try Vectors.data(Vectors.mldsa65PublicKeyBase64),
                                            support: .native)
        }
    }

    @Test("On a platform without ML-DSA the public initializer throws the unavailable error", .enabled(if: !Support.hasMLDSA))
    func realPlatformWithoutMLDSA() throws {
        #expect(throws: SigningError.algorithmUnavailableOnThisPlatform(.mldsa87)) {
            try StandardFormatMLDSAVerifier(algorithm: .mldsa87, publicKey: Data(repeating: 0x5A, count: 2_592))
        }
    }

    @Test("An algorithm that is not ML-DSA has no standard-format verifier here, whatever the platform",
          arguments: [SignatureAlgorithm.ecdsaP384SHA384, .rsaPSS3072SHA384],
          [PlatformSupport.native, .backported, .unavailable])
    func notMLDSA(algorithm: SignatureAlgorithm, support: PlatformSupport) throws {
        #expect(throws: SigningError.algorithmNotImplemented(algorithm)) {
            try StandardFormatMLDSAVerifier(algorithm: algorithm, publicKey: try Vectors.data(Vectors.p384PublicKeyX963Base64),
                                            support: support)
        }
    }

    @Test("The COSE format is the empty context string")
    func coseContext() {
        #expect(StandardFormatMLDSAVerifier.Format.cose.context == Data())
        #expect(StandardFormatMLDSAVerifier.Format.cose.description == "COSE")
    }
}
