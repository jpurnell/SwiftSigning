import Foundation
import SwiftSigning
@testable import SwiftSigningCrypto

/// Shared values for the cryptography tests.
enum Support {
    static let secondsPerDay: TimeInterval = 86_400

    /// 2027-01-01T00:00:00Z.
    static let now = Date(timeIntervalSince1970: 20_819 * secondsPerDay)

    static func context() throws -> SigningContext { try SigningContext(Vectors.contextLabel) }

    /// ML-DSA-87, and ES384 through the day of `now`.
    static let bothUntilToday = VerificationPolicy.postQuantum(acceptingES384Through: now)

    static func verifier(_ records: [PublicKeyRecord]) throws -> KeyRingVerifier {
        try KeyRingVerifier(keyRing: KeyRing(records))
    }

    static func hex(_ data: Data) -> String {
        data.map { byte in
            let digits = String(byte, radix: 16)
            return byte < 0x10 ? "0" + digits : digits
        }.joined()
    }

    /// Whether this platform has ML-DSA. The tests of the native path run only where it does.
    static let hasMLDSA = PlatformSupport.current.hasMLDSA
}
