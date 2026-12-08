import Foundation
import Testing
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

    /// Whether this process can sign and verify ML-DSA at all, by either implementation.
    static let hasMLDSA = PlatformSupport.current.hasMLDSA

    /// Whether the operating system's own ML-DSA is usable here (always true off Apple platforms).
    static let hasNative = PlatformSupport.nativeIsAvailable

    /// Whether this build carries the backport: the `BackportedMLDSA` trait, and a swift-crypto that has the types.
    static let hasBackport = PlatformSupport.backportIsBuilt

    /// Every ML-DSA implementation this process can run. Empty on an older Apple OS without the trait.
    static let mldsaPaths: [PlatformSupport] = (hasNative ? [.native] : []) + (hasBackport ? [.backported] : [])

    static func hexData(_ hex: String) throws -> Data {
        guard hex.utf8.count.isMultiple(of: 2) else { throw Vectors.VectorError.notHex }
        var bytes = Data(capacity: hex.utf8.count / 2)
        var index = hex.startIndex
        while index < hex.endIndex {
            let next = hex.index(index, offsetBy: 2)
            guard let byte = UInt8(hex[index..<next], radix: 16) else { throw Vectors.VectorError.notHex }
            bytes.append(byte)
            index = next
        }
        return bytes
    }
}

extension PlatformSupport: CustomTestStringConvertible {
    public var testDescription: String {
        switch mldsa {
        case .native: "native"
        case .backported: "backported"
        case .unavailable: "unavailable"
        }
    }
}
