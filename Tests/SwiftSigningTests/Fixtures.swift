import Foundation
import SwiftSigning

/// Shared values for the vocabulary tests. Nothing here is a real key: the "public keys" are
/// arbitrary bytes and the digests are counting patterns, because this target cannot hash.
enum Fixtures {
    /// 48 bytes, 0x00 through 0x2f.
    static let countingDigest = Data((0..<48).map { UInt8($0) })

    /// `countingDigest` in lowercase hex: 96 characters.
    static let countingHex = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f"

    /// A digest of 48 copies of `byte`.
    static func digest(_ byte: UInt8) -> Data { Data(repeating: byte, count: 48) }

    static func keyID(_ algorithm: SignatureAlgorithm, _ byte: UInt8) throws -> KeyID {
        try KeyID(algorithm: algorithm, publicKeyDigest: digest(byte))
    }

    static func record(_ algorithm: SignatureAlgorithm, _ byte: UInt8) throws -> PublicKeyRecord {
        try PublicKeyRecord(keyID: keyID(algorithm, byte), publicKey: Data([byte, byte, byte]))
    }

    /// Seconds since 1970 for a UTC calendar date and time, by day arithmetic and not a calendar.
    /// 2027-01-01 is day 20,819 of the Unix era.
    static let secondsPerDay: TimeInterval = 86_400
    static let day2027Jan01: TimeInterval = 20_819

    static func date(dayOffsetFrom2027Jan01 offset: Double, secondsIntoDay: TimeInterval = 0) -> Date {
        Date(timeIntervalSince1970: (day2027Jan01 + offset) * secondsPerDay + secondsIntoDay)
    }
}
