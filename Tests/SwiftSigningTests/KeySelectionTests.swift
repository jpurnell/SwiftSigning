import Foundation
import Testing
import SwiftSigning

/// The part of verification that needs no cryptography: which key, if any, a value may be
/// checked against. Each refusal has its own error.
@Suite("KeyRing.selectKey")
struct KeySelectionTests {
    static let now = Fixtures.date(dayOffsetFrom2027Jan01: 0)

    static func value(_ algorithm: SignatureAlgorithm, _ keyID: KeyID, version: UInt8 = 1) -> SignedValue {
        SignedValue(version: version, algorithm: algorithm, keyID: keyID, signature: Data([1, 2, 3]))
    }

    @Test("A value under an allowed algorithm selects the key its ID names")
    func selects() throws {
        let old = try Fixtures.record(.mldsa87, 1)
        let new = try Fixtures.record(.mldsa87, 2)
        let ring = try KeyRing([old, new])
        #expect(try ring.selectKey(for: Self.value(.mldsa87, old.keyID), policy: .postQuantumOnly, now: Self.now) == old)
        #expect(try ring.selectKey(for: Self.value(.mldsa87, new.keyID), policy: .postQuantumOnly, now: Self.now) == new)
    }

    @Test("Unknown version", arguments: [UInt8(0), 2, 255])
    func unknownVersion(version: UInt8) throws {
        let record = try Fixtures.record(.mldsa87, 1)
        let ring = try KeyRing([record])
        #expect(throws: SigningError.unsupportedVersion(version)) {
            try ring.selectKey(for: Self.value(.mldsa87, record.keyID, version: version), policy: .postQuantumOnly, now: Self.now)
        }
    }

    @Test("Unknown key ID")
    func unknownKey() throws {
        let ring = try KeyRing([Fixtures.record(.mldsa87, 1)])
        let stranger = try Fixtures.keyID(.mldsa87, 9)
        #expect(throws: SigningError.unknownKey(stranger)) {
            try ring.selectKey(for: Self.value(.mldsa87, stranger), policy: .postQuantumOnly, now: Self.now)
        }
    }

    @Test("Algorithm not in the policy, even though the ring holds the key")
    func notAllowed() throws {
        let record = try Fixtures.record(.ecdsaP384SHA384, 1)
        let ring = try KeyRing([record])
        #expect(throws: SigningError.algorithmNotAllowed(.ecdsaP384SHA384)) {
            try ring.selectKey(for: Self.value(.ecdsaP384SHA384, record.keyID), policy: .postQuantumOnly, now: Self.now)
        }
    }

    @Test("Interim algorithm: verifies on its last day, refused the day after")
    func interimBoundary() throws {
        let record = try Fixtures.record(.ecdsaP384SHA384, 1)
        let ring = try KeyRing([record])
        let policy = VerificationPolicy.postQuantum(acceptingES384Through: Self.now)
        let value = Self.value(.ecdsaP384SHA384, record.keyID)
        let lastSecond = Fixtures.date(dayOffsetFrom2027Jan01: 0, secondsIntoDay: 86_399)
        let dayAfter = Fixtures.date(dayOffsetFrom2027Jan01: 1)
        #expect(try ring.selectKey(for: value, policy: policy, now: lastSecond) == record)
        #expect(throws: SigningError.interimAlgorithmExpired(.ecdsaP384SHA384)) {
            try ring.selectKey(for: value, policy: policy, now: dayAfter)
        }
    }

    @Test("The algorithm field does not match the key's algorithm")
    func mismatch() throws {
        let ecKey = try Fixtures.record(.ecdsaP384SHA384, 1)
        let pqKey = try Fixtures.record(.mldsa87, 2)
        let ring = try KeyRing([ecKey, pqKey])
        let both = VerificationPolicy.postQuantum(acceptingES384Through: Self.now)
        // Claims ML-DSA-87, names a P-384 key.
        #expect(throws: SigningError.algorithmKeyMismatch) {
            try ring.selectKey(for: Self.value(.mldsa87, ecKey.keyID), policy: both, now: Self.now)
        }
        // Claims ES384, names an ML-DSA-87 key.
        #expect(throws: SigningError.algorithmKeyMismatch) {
            try ring.selectKey(for: Self.value(.ecdsaP384SHA384, pqKey.keyID), policy: both, now: Self.now)
        }
    }

    @Test("The algorithm field never widens the policy: claiming an allowed algorithm for a disallowed key fails")
    func claimDoesNotWiden() throws {
        let ecKey = try Fixtures.record(.ecdsaP384SHA384, 1)
        let ring = try KeyRing([ecKey])
        // ES384 is not allowed. Claiming ML-DSA-87 gets past the policy and stops at the key.
        #expect(throws: SigningError.algorithmKeyMismatch) {
            try ring.selectKey(for: Self.value(.mldsa87, ecKey.keyID), policy: .postQuantumOnly, now: Self.now)
        }
        // Claiming honestly stops at the policy.
        #expect(throws: SigningError.algorithmNotAllowed(.ecdsaP384SHA384)) {
            try ring.selectKey(for: Self.value(.ecdsaP384SHA384, ecKey.keyID), policy: .postQuantumOnly, now: Self.now)
        }
    }

    @Test("Rotation: both keys select; after removing the old one it is unknown")
    func rotation() throws {
        let old = try Fixtures.record(.mldsa87, 1)
        let new = try Fixtures.record(.mldsa87, 2)
        let during = try KeyRing([old]).adding(new)
        let oldValue = Self.value(.mldsa87, old.keyID)
        let newValue = Self.value(.mldsa87, new.keyID)
        #expect(try during.selectKey(for: oldValue, policy: .postQuantumOnly, now: Self.now) == old)
        #expect(try during.selectKey(for: newValue, policy: .postQuantumOnly, now: Self.now) == new)

        let after = during.removing(old.keyID)
        #expect(throws: SigningError.unknownKey(old.keyID)) {
            try after.selectKey(for: oldValue, policy: .postQuantumOnly, now: Self.now)
        }
        #expect(try after.selectKey(for: newValue, policy: .postQuantumOnly, now: Self.now) == new)
    }

    @Test("An unsupported version is reported before anything else")
    func versionFirst() throws {
        let stranger = try Fixtures.keyID(.ecdsaP384SHA384, 9)
        #expect(throws: SigningError.unsupportedVersion(7)) {
            try KeyRing().selectKey(for: Self.value(.ecdsaP384SHA384, stranger, version: 7), policy: .postQuantumOnly, now: Self.now)
        }
    }
}
