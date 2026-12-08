import Foundation
import Testing
import SwiftSigning
import SwiftSigningTestKit

@Suite("FixedClock")
struct FixedClockTests {
    @Test("The reference time is 2027-01-01T00:00:00Z")
    func reference() {
        #expect(FixedClock.reference.now == Date(timeIntervalSince1970: 1_798_761_600))
    }

    @Test("A clock does not move unless told to")
    func fixed() {
        let clock = FixedClock(now: Date(timeIntervalSince1970: 1_000))
        #expect(clock.now == Date(timeIntervalSince1970: 1_000))
        #expect(clock.now == clock.now)
    }

    @Test("Advancing returns a new clock")
    func advancing() {
        let clock = FixedClock.reference
        #expect(clock.advanced(bySeconds: 86_399).now == Date(timeIntervalSince1970: 1_798_847_999))
        #expect(clock.advanced(byDays: 1).now == Date(timeIntervalSince1970: 1_798_848_000))
        #expect(clock.advanced(byDays: -1).now == Date(timeIntervalSince1970: 1_798_675_200))
        #expect(clock.advanced(byDays: 0) == clock)
        #expect(clock.now == Date(timeIntervalSince1970: 1_798_761_600))
    }

    @Test("The clock drives the interim boundary")
    func drivesPolicy() throws {
        let clock = FixedClock.reference
        let policy = VerificationPolicy.postQuantum(acceptingES384Through: clock.now)
        #expect(throws: Never.self) { try policy.check(.ecdsaP384SHA384, now: clock.advanced(bySeconds: 86_399).now) }
        #expect(throws: SigningError.interimAlgorithmExpired(.ecdsaP384SHA384)) {
            try policy.check(.ecdsaP384SHA384, now: clock.advanced(byDays: 1).now)
        }
    }
}

@Suite("InsecureTestSigner and InsecureTestVerifier")
struct InsecureTestSignerTests {
    static let message = Data("hello".utf8)

    @Test("Keys are deterministic: the same index is the same key, on every run")
    func deterministicKeys() throws {
        let signer = try InsecureTestSigner(index: 1)
        #expect(signer.algorithm == .mldsa87)
        #expect(signer.keyID.rawValue == "mldsa87:" + String(repeating: "01", count: 48))
        #expect(signer.publicKey.keyID == signer.keyID)
        #expect(signer.publicKey.publicKey == Data("insecure-test-key-1".utf8))
        #expect(try InsecureTestSigner(index: 1).publicKey == signer.publicKey)
        #expect(try InsecureTestSigner(index: 2).keyID != signer.keyID)
        #expect(try InsecureTestSigner(index: 255).keyID.rawValue == "mldsa87:" + String(repeating: "ff", count: 48))
    }

    @Test("A test key can stand in for any algorithm", arguments: SignatureAlgorithm.allCases)
    func anyAlgorithm(algorithm: SignatureAlgorithm) throws {
        let signer = try InsecureTestSigner(algorithm: algorithm, index: 7)
        #expect(signer.algorithm == algorithm)
        #expect(signer.keyID.algorithm == algorithm)
        let value = try signer.sign(Self.message, context: try SigningContext("ctx"))
        #expect(value.algorithm == algorithm)
    }

    @Test("Signatures are deterministic: a known answer")
    func knownAnswer() throws {
        let value = try InsecureTestSigner(index: 1).sign(Self.message, context: try SigningContext("ctx"))
        #expect(value.version == 1)
        #expect(value.keyID.rawValue == "mldsa87:" + String(repeating: "01", count: 48))
        // FNV-1a 64 of: key ID text, 0x03, "ctx", "hello" — big-endian.
        #expect(value.signature == Data([0x78, 0x95, 0x75, 0x00, 0xF7, 0x2D, 0xEC, 0x7D]))
        #expect(try InsecureTestSigner(index: 1).sign(Self.message, context: try SigningContext("ctx")) == value)
    }

    @Test("Sign then verify")
    func roundTrip() throws {
        let signer = try InsecureTestSigner(index: 1)
        let context = try SigningContext("ctx")
        let value = try signer.sign(Self.message, context: context)
        let verifier = InsecureTestVerifier(keyRing: try KeyRing([signer.publicKey]))
        #expect(throws: Never.self) {
            try verifier.verify(value, of: Self.message, context: context, policy: .postQuantumOnly, now: FixedClock.reference.now)
        }
    }

    @Test("The double refuses what a real verifier refuses, with the same errors")
    func negativeCases() throws {
        let signer = try InsecureTestSigner(index: 1)
        let other = try InsecureTestSigner(index: 2)
        let interim = try InsecureTestSigner(algorithm: .ecdsaP384SHA384, index: 3)
        let context = try SigningContext("ctx")
        let now = FixedClock.reference.now
        let value = try signer.sign(Self.message, context: context)
        let verifier = InsecureTestVerifier(keyRing: try KeyRing([signer.publicKey, interim.publicKey]))

        #expect(throws: SigningError.invalidSignature) {
            try verifier.verify(value, of: Self.message, context: try SigningContext("other"), policy: .postQuantumOnly, now: now)
        }
        #expect(throws: SigningError.invalidSignature) {
            try verifier.verify(value, of: Data("hellp".utf8), context: context, policy: .postQuantumOnly, now: now)
        }
        let truncated = SignedValue(algorithm: value.algorithm, keyID: value.keyID, signature: Data(value.signature.dropLast()))
        #expect(throws: SigningError.invalidSignature) {
            try verifier.verify(truncated, of: Self.message, context: context, policy: .postQuantumOnly, now: now)
        }
        let theirs = try other.sign(Self.message, context: context)
        #expect(throws: SigningError.unknownKey(other.keyID)) {
            try verifier.verify(theirs, of: Self.message, context: context, policy: .postQuantumOnly, now: now)
        }
        let forged = SignedValue(algorithm: .mldsa87, keyID: signer.keyID, signature: theirs.signature)
        #expect(throws: SigningError.invalidSignature) {
            try verifier.verify(forged, of: Self.message, context: context, policy: .postQuantumOnly, now: now)
        }
        let interimValue = try interim.sign(Self.message, context: context)
        #expect(throws: SigningError.algorithmNotAllowed(.ecdsaP384SHA384)) {
            try verifier.verify(interimValue, of: Self.message, context: context, policy: .postQuantumOnly, now: now)
        }
        let policy = VerificationPolicy.postQuantum(acceptingES384Through: now)
        #expect(throws: Never.self) {
            try verifier.verify(interimValue, of: Self.message, context: context, policy: policy, now: now)
        }
        #expect(throws: SigningError.interimAlgorithmExpired(.ecdsaP384SHA384)) {
            try verifier.verify(interimValue, of: Self.message, context: context, policy: policy,
                                now: FixedClock.reference.advanced(byDays: 1).now)
        }
        let relabelled = SignedValue(algorithm: .mldsa87, keyID: interim.keyID, signature: interimValue.signature)
        #expect(throws: SigningError.algorithmKeyMismatch) {
            try verifier.verify(relabelled, of: Self.message, context: context, policy: policy, now: now)
        }
        let versionTwo = SignedValue(version: 2, algorithm: value.algorithm, keyID: value.keyID, signature: value.signature)
        #expect(throws: SigningError.unsupportedVersion(2)) {
            try verifier.verify(versionTwo, of: Self.message, context: context, policy: .postQuantumOnly, now: now)
        }
    }

    @Test("A label byte cannot be moved into the message")
    func contextBoundary() throws {
        let signer = try InsecureTestSigner(index: 1)
        let verifier = InsecureTestVerifier(keyRing: try KeyRing([signer.publicKey]))
        let value = try signer.sign(Data("c".utf8), context: try SigningContext("ab"))
        #expect(throws: SigningError.invalidSignature) {
            try verifier.verify(value, of: Data("bc".utf8), context: try SigningContext("a"),
                                policy: .postQuantumOnly, now: FixedClock.reference.now)
        }
    }

    @Test("Rotation with test keys")
    func rotation() throws {
        let old = try InsecureTestSigner(index: 1)
        let new = try InsecureTestSigner(index: 2)
        let context = try SigningContext("ctx")
        let now = FixedClock.reference.now
        let oldValue = try old.sign(Self.message, context: context)
        let newValue = try new.sign(Self.message, context: context)
        let during = try KeyRing([old.publicKey]).adding(new.publicKey)
        for value in [oldValue, newValue] {
            #expect(throws: Never.self) {
                try InsecureTestVerifier(keyRing: during).verify(value, of: Self.message, context: context, policy: .postQuantumOnly, now: now)
            }
        }
        let after = InsecureTestVerifier(keyRing: during.removing(old.keyID))
        #expect(throws: SigningError.unknownKey(old.keyID)) {
            try after.verify(oldValue, of: Self.message, context: context, policy: .postQuantumOnly, now: now)
        }
    }
}
