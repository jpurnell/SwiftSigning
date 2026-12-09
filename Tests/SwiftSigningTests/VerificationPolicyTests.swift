import Foundation
import Testing
import SwiftSigning

@Suite("VerificationPolicy")
struct VerificationPolicyTests {
    static let lastDay = Fixtures.date(dayOffsetFrom2027Jan01: 0, secondsIntoDay: 12 * 3_600)

    @Test("postQuantumOnly allows ML-DSA-87 and nothing else")
    func postQuantumOnly() throws {
        let policy = VerificationPolicy.postQuantumOnly
        #expect(policy.allowed == [.mldsa87])
        #expect(policy.interimUntil.isEmpty)
        let now = Fixtures.date(dayOffsetFrom2027Jan01: 0)
        try policy.check(.mldsa87, now: now)
        for algorithm in [SignatureAlgorithm.mldsa65, .ecdsaP384SHA384, .rsaPSS3072SHA384, .ecdsaP256SHA256] {
            #expect(throws: SigningError.algorithmNotAllowed(algorithm)) { try policy.check(algorithm, now: now) }
        }
    }

    @Test("No preset contains ES256, the algorithm kept for a counterparty that dictates it")
    func presetsExcludeES256() {
        #expect(!VerificationPolicy.postQuantumOnly.allowed.contains(.ecdsaP256SHA256))
        #expect(!VerificationPolicy.postQuantum(acceptingES384Through: Self.lastDay).allowed.contains(.ecdsaP256SHA256))
        #expect(VerificationPolicy.postQuantum(acceptingES384Through: Self.lastDay).interimUntil[.ecdsaP256SHA256] == nil)
    }

    @Test("No preset contains RSA-PSS")
    func presetsExcludeRSA() {
        #expect(!VerificationPolicy.postQuantumOnly.allowed.contains(.rsaPSS3072SHA384))
        #expect(!VerificationPolicy.postQuantum(acceptingES384Through: Self.lastDay).allowed.contains(.rsaPSS3072SHA384))
    }

    @Test("An interim algorithm without a removal date cannot be allowed", arguments: [
        SignatureAlgorithm.ecdsaP384SHA384, .rsaPSS3072SHA384, .ecdsaP256SHA256,
    ])
    func interimNeedsDate(algorithm: SignatureAlgorithm) {
        #expect(throws: SigningError.interimAlgorithmRequiresRemovalDate(algorithm)) {
            try VerificationPolicy(allowed: [.mldsa87, algorithm])
        }
        #expect(throws: SigningError.interimAlgorithmRequiresRemovalDate(algorithm)) {
            try VerificationPolicy(allowed: [algorithm], interimUntil: [.mldsa87: Self.lastDay])
        }
    }

    @Test("Both interim algorithms missing dates: the error names one of them deterministically")
    func bothMissing() {
        #expect(throws: SigningError.interimAlgorithmRequiresRemovalDate(.ecdsaP384SHA384)) {
            try VerificationPolicy(allowed: [.rsaPSS3072SHA384, .ecdsaP384SHA384])
        }
    }

    @Test("An interim algorithm with a removal date can be allowed")
    func interimWithDate() throws {
        let policy = try VerificationPolicy(
            allowed: [.mldsa87, .ecdsaP384SHA384, .rsaPSS3072SHA384],
            interimUntil: [.ecdsaP384SHA384: Self.lastDay, .rsaPSS3072SHA384: Self.lastDay]
        )
        #expect(policy.allowed == [.mldsa87, .ecdsaP384SHA384, .rsaPSS3072SHA384])
        #expect(policy.interimUntil[.ecdsaP384SHA384] == Self.lastDay)
    }

    @Test("ML-DSA algorithms need no date")
    func postQuantumNeedsNoDate() throws {
        let policy = try VerificationPolicy(allowed: [.mldsa87, .mldsa65])
        #expect(policy.interimUntil.isEmpty)
        #expect(throws: Never.self) { try policy.check(.mldsa65, now: .distantFuture) }
        #expect(throws: Never.self) { try policy.check(.mldsa87, now: .distantFuture) }
    }

    @Test("A date for an algorithm that is not allowed does not allow it")
    func dateDoesNotWiden() throws {
        let policy = try VerificationPolicy(allowed: [.mldsa87], interimUntil: [.ecdsaP384SHA384: .distantFuture])
        #expect(throws: SigningError.algorithmNotAllowed(.ecdsaP384SHA384)) {
            try policy.check(.ecdsaP384SHA384, now: Self.lastDay)
        }
    }

    @Test("The removal date is the last UTC day the algorithm verifies", arguments: [
        // (day offset from the removal date's day, seconds into that day, verifies)
        (-365.0, 0.0, true),
        (-1.0, 86_399.0, true),
        (0.0, 0.0, true),
        (0.0, 43_200.0, true),
        (0.0, 86_399.0, true),
        (0.0, 86_399.999, true),
        (1.0, 0.0, false),
        (1.0, 1.0, false),
        (2.0, 0.0, false),
        (3_650.0, 0.0, false),
    ])
    func boundary(offset: Double, seconds: Double, verifies: Bool) throws {
        let policy = VerificationPolicy.postQuantum(acceptingES384Through: Self.lastDay)
        let now = Fixtures.date(dayOffsetFrom2027Jan01: offset, secondsIntoDay: seconds)
        if verifies {
            try policy.check(.ecdsaP384SHA384, now: now)
        } else {
            #expect(throws: SigningError.interimAlgorithmExpired(.ecdsaP384SHA384)) {
                try policy.check(.ecdsaP384SHA384, now: now)
            }
        }
        // ML-DSA-87 is unaffected by the interim date on either side of it.
        try policy.check(.mldsa87, now: now)
    }

    @Test("The time of day in the removal date does not matter, only its UTC day")
    func timeOfDayIgnored() throws {
        let startOfDay = Fixtures.date(dayOffsetFrom2027Jan01: 0)
        let endOfDay = Fixtures.date(dayOffsetFrom2027Jan01: 0, secondsIntoDay: 86_399)
        let lateNow = Fixtures.date(dayOffsetFrom2027Jan01: 0, secondsIntoDay: 86_000)
        let nextDay = Fixtures.date(dayOffsetFrom2027Jan01: 1)
        for until in [startOfDay, endOfDay] {
            let policy = VerificationPolicy.postQuantum(acceptingES384Through: until)
            try policy.check(.ecdsaP384SHA384, now: lateNow)
            #expect(throws: SigningError.interimAlgorithmExpired(.ecdsaP384SHA384)) {
                try policy.check(.ecdsaP384SHA384, now: nextDay)
            }
        }
    }

    @Test("Days before 1970 are ordered correctly")
    func beforeEpoch() throws {
        let until = Date(timeIntervalSince1970: -1)          // 1969-12-31T23:59:59Z
        let policy = VerificationPolicy.postQuantum(acceptingES384Through: until)
        try policy.check(.ecdsaP384SHA384, now: Date(timeIntervalSince1970: -86_400))
        #expect(throws: SigningError.interimAlgorithmExpired(.ecdsaP384SHA384)) {
            try policy.check(.ecdsaP384SHA384, now: Date(timeIntervalSince1970: 0))
        }
    }

    @Test("A time that is not a number fails closed")
    func nonFiniteFailsClosed() throws {
        let policy = VerificationPolicy.postQuantum(acceptingES384Through: Self.lastDay)
        for interval in [Double.nan, .infinity] {
            #expect(throws: SigningError.interimAlgorithmExpired(.ecdsaP384SHA384)) {
                try policy.check(.ecdsaP384SHA384, now: Date(timeIntervalSince1970: interval))
            }
        }
        let broken = VerificationPolicy.postQuantum(acceptingES384Through: Date(timeIntervalSince1970: .nan))
        #expect(throws: SigningError.interimAlgorithmExpired(.ecdsaP384SHA384)) {
            try broken.check(.ecdsaP384SHA384, now: Self.lastDay)
        }
    }

    @Test("A removal date given to a post-quantum algorithm is honoured too")
    func dateOnPostQuantum() throws {
        let policy = try VerificationPolicy(allowed: [.mldsa87, .mldsa65], interimUntil: [.mldsa65: Self.lastDay])
        try policy.check(.mldsa65, now: Self.lastDay)
        #expect(throws: SigningError.interimAlgorithmExpired(.mldsa65)) {
            try policy.check(.mldsa65, now: Fixtures.date(dayOffsetFrom2027Jan01: 1))
        }
    }
}
