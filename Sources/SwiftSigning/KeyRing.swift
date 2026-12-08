public import Foundation

/// A public key and its ID.
///
/// The algorithm is the one the key ID names, so a record cannot disagree with itself. This
/// module cannot check that the ID was derived from these bytes; the verifier in
/// `SwiftSigningCrypto` does, and refuses a record whose ID is not the digest of its key.
public struct PublicKeyRecord: Sendable, Hashable {
    /// The key's ID.
    public let keyID: KeyID

    /// The encoded public key, in the encoding the algorithm's key ID is derived from.
    public let publicKey: Data

    /// The key's algorithm, as named by its ID.
    public var algorithm: SignatureAlgorithm { keyID.algorithm }

    /// Creates a record.
    ///
    /// - Parameters:
    ///   - keyID: The key's ID.
    ///   - publicKey: The encoded public key.
    /// - Throws: ``SigningError/keyMaterial(_:)`` if `publicKey` is empty.
    public init(keyID: KeyID, publicKey: Data) throws(SigningError) {
        guard !publicKey.isEmpty else { throw SigningError.keyMaterial("the public key is empty") }
        self.keyID = keyID
        self.publicKey = publicKey
    }
}

/// The public keys a verifier accepts, by key ID.
///
/// Holding two keys at once is the normal case, not a special one: rotation is ``adding(_:)``
/// the new key, switching the signer, and later ``removing(_:)`` the old key. A ring is a value;
/// both operations return a new ring.
///
/// ```swift
/// // Placeholder IDs and bytes. Real records are built from keys by `SwiftSigningCrypto`.
/// let oldID = try KeyID("mldsa87:" + String(repeating: "01", count: 48))
/// let newID = try KeyID("mldsa87:" + String(repeating: "02", count: 48))
/// let oldKey = try PublicKeyRecord(keyID: oldID, publicKey: Data([1]))
/// let newKey = try PublicKeyRecord(keyID: newID, publicKey: Data([2]))
///
/// let during = try KeyRing([oldKey]).adding(newKey)   // both keys are accepted
/// let after = during.removing(oldKey.keyID)           // the old key is now unknown
/// print(during.count, after.count)                    // 2 1
/// ```
public struct KeyRing: Sendable, Equatable {
    private let records: [KeyID: PublicKeyRecord]

    /// Creates a ring with no keys. Nothing verifies against it.
    public init() {
        self.records = [:]
    }

    /// Creates a ring from records.
    ///
    /// - Parameter keys: The records to hold.
    /// - Throws: ``SigningError/duplicateKey(_:)`` if two records have the same ID.
    public init(_ keys: [PublicKeyRecord]) throws(SigningError) {
        var records: [KeyID: PublicKeyRecord] = [:]
        for key in keys {
            guard records.updateValue(key, forKey: key.keyID) == nil else {
                throw SigningError.duplicateKey(key.keyID)
            }
        }
        self.records = records
    }

    private init(records: [KeyID: PublicKeyRecord]) {
        self.records = records
    }

    /// The number of keys in the ring.
    public var count: Int { records.count }

    /// Whether the ring holds no keys.
    public var isEmpty: Bool { records.isEmpty }

    /// The IDs of the keys in the ring, sorted by their text form.
    public var keyIDs: [KeyID] {
        records.keys.sorted { $0.rawValue < $1.rawValue }
    }

    /// The record with an ID, or `nil` if the ring does not hold it.
    ///
    /// - Parameter id: The key ID to look up. Only a whole ID matches.
    /// - Returns: The record, or `nil`.
    public func record(for id: KeyID) -> PublicKeyRecord? {
        records[id]
    }

    /// A ring that also holds `key`.
    ///
    /// - Parameter key: The record to add.
    /// - Returns: A new ring; this one is unchanged.
    /// - Throws: ``SigningError/duplicateKey(_:)`` if the ring already holds that ID.
    public func adding(_ key: PublicKeyRecord) throws(SigningError) -> KeyRing {
        guard records[key.keyID] == nil else { throw SigningError.duplicateKey(key.keyID) }
        var copy = records
        copy[key.keyID] = key
        return KeyRing(records: copy)
    }

    /// A ring without the key that has `id`.
    ///
    /// - Parameter id: The ID of the key to retire. An ID the ring does not hold changes nothing.
    /// - Returns: A new ring; this one is unchanged.
    public func removing(_ id: KeyID) -> KeyRing {
        var copy = records
        copy[id] = nil
        return KeyRing(records: copy)
    }

    /// Decides which key, if any, a value may be checked against. No cryptography happens here.
    ///
    /// The checks run in this order, and the first that fails is the error:
    ///
    /// 1. The format version is ``SignedValue/currentVersion``.
    /// 2. The policy allows the algorithm the value names, and its removal date has not passed.
    /// 3. The ring holds a key with the value's key ID.
    /// 4. That key's algorithm is the one the value names.
    ///
    /// Because of step 4, the key that is returned always belongs to an algorithm the policy
    /// allowed in step 2: the value's algorithm field selects a key and cannot widen the policy.
    ///
    /// - Parameters:
    ///   - value: The signed value to be verified.
    ///   - policy: What the caller accepts.
    ///   - now: The time at which removal dates are judged. This package never reads a clock.
    /// - Returns: The record to verify the signature with.
    /// - Throws: ``SigningError/unsupportedVersion(_:)``, ``SigningError/algorithmNotAllowed(_:)``,
    ///   ``SigningError/interimAlgorithmExpired(_:)``, ``SigningError/unknownKey(_:)`` or
    ///   ``SigningError/algorithmKeyMismatch``.
    public func selectKey(
        for value: SignedValue,
        policy: VerificationPolicy,
        now: Date
    ) throws(SigningError) -> PublicKeyRecord {
        guard value.version == SignedValue.currentVersion else {
            throw SigningError.unsupportedVersion(value.version)
        }
        try policy.check(value.algorithm, now: now)
        guard let record = records[value.keyID] else { throw SigningError.unknownKey(value.keyID) }
        guard record.algorithm == value.algorithm else { throw SigningError.algorithmKeyMismatch }
        return record
    }
}
