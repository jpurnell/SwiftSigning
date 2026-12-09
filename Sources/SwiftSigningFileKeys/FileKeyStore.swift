public import Foundation
import SwiftSecureFileStore
public import SwiftSigning

/// Private signing keys on disk: one owner-only file per key.
///
/// Each key is kept in the smallest form that regenerates it, in a file named after its key ID:
///
/// | Algorithm | Stored form | File |
/// |---|---|---|
/// | ML-DSA-87, ML-DSA-65 | The 32-byte seed | `mldsa87-<96 hex digits>.key` |
/// | ES384 | The 48-byte raw scalar | `es384-<96 hex digits>.key` |
///
/// The directory must already exist, belong to the current user and be closed to everyone else.
/// Files are written by atomic replace with owner-only permissions, and a file that is a
/// symbolic link, belongs to someone else, or can be read by group or others is refused, not read.
/// Writes and removals hold a cross-process lock on the directory.
///
/// This type does not encrypt, and it does not hash: it cannot check that the stored bytes are
/// the key an ID names. After loading, build the signer and compare its key ID with the one you
/// asked for.
///
/// ```swift
/// import SwiftSigning
///
/// let directory = NSTemporaryDirectory() + "keys-" + UUID().uuidString
/// try FileManager.default.createDirectory(
///     atPath: directory, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
///
/// let store = try FileKeyStore(directory: directory)
/// let id = try KeyID("mldsa87:" + String(repeating: "0a", count: 48))   // placeholder ID
/// try store.store(Data(repeating: 7, count: 32), for: id)
/// print(try store.load(id).count)   // 32
/// ```
public struct FileKeyStore: Sendable {
    /// The length of an ML-DSA seed in bytes.
    private static let seedByteCount = 32

    /// The length of a P-384 raw scalar in bytes.
    private static let p384ScalarByteCount = 48

    /// The most a key file is allowed to hold. Nothing stored here is longer than a scalar.
    private static let maximumKeyFileSize = 1_024

    /// How long a write waits for another process to finish its own.
    private static let lockTimeout: Duration = .seconds(5)

    private static let fileSuffix = ".key"
    private static let lockFileName = ".lock"

    /// The absolute path of the directory that holds the key files.
    public let directory: String

    /// Opens a key directory.
    ///
    /// - Parameter directory: An absolute path to an existing directory that belongs to the
    ///   current user and has no group or other permissions.
    /// - Throws: `SigningError.keyMaterial` if the directory is missing, relative, a link, not
    ///   the user's, or open to others.
    public init(directory: String) throws(SigningError) {
        self.directory = directory
        try requireDirectory()
    }

    /// Writes a private key.
    ///
    /// Storing the same bytes under the same ID again does nothing. A key ID is derived from
    /// the key, so different bytes under an ID that is already stored is an error, not an update.
    ///
    /// - Parameters:
    ///   - material: The seed (ML-DSA) or raw scalar (P-384).
    ///   - id: The ID of the key the material regenerates.
    /// - Throws: `SigningError.keyMaterial` if the material has the wrong length, a different key
    ///   is already stored under the ID, or the file cannot be written;
    ///   `SigningError.algorithmNotImplemented` for RSA-PSS and for ES256, which have no stored form here.
    public func store(_ material: Data, for id: KeyID) throws(SigningError) {
        try Self.requireLength(of: material, for: id.algorithm)
        try requireDirectory()
        let lock = try acquireLock()
        defer { lock.release() }

        let path = path(for: id)
        if SecureFileStore.stamp(of: path) != nil {
            guard try read(path) == material else {
                throw SigningError.keyMaterial("a different key is already stored under this ID")
            }
            return
        }
        do {
            try SecureFileStore.replace(path, with: material)
        } catch {
            throw SigningError.keyMaterial("the key file could not be written")
        }
    }

    /// Reads a private key.
    ///
    /// - Parameter id: The ID of the key to read.
    /// - Returns: The seed (ML-DSA) or raw scalar (P-384).
    /// - Throws: `SigningError.unknownKey` if no file is stored under the ID;
    ///   `SigningError.keyMaterial` if the file is not safe to read or has the wrong length.
    public func load(_ id: KeyID) throws(SigningError) -> Data {
        try requireDirectory()
        let path = path(for: id)
        guard SecureFileStore.stamp(of: path) != nil else { throw SigningError.unknownKey(id) }
        let material = try read(path)
        try Self.requireLength(of: material, for: id.algorithm)
        return material
    }

    /// Deletes a private key. An ID with no stored key is left as it is.
    ///
    /// - Parameter id: The ID of the key to delete.
    /// - Throws: `SigningError.keyMaterial` if the file exists and cannot be removed.
    public func remove(_ id: KeyID) throws(SigningError) {
        try requireDirectory()
        let lock = try acquireLock()
        defer { lock.release() }

        let path = path(for: id)
        guard SecureFileStore.stamp(of: path) != nil else { return }
        do {
            try FileManager.default.removeItem(atPath: path)
        } catch {
            throw SigningError.keyMaterial("the key file could not be removed")
        }
    }

    /// The IDs of the stored keys, sorted by their text form.
    ///
    /// Files that do not end in `.key` are ignored.
    ///
    /// - Returns: The IDs that have a key file.
    /// - Throws: `SigningError.keyMaterial` if the directory cannot be listed, or holds a `.key`
    ///   file whose name is not a key ID.
    public func keyIDs() throws(SigningError) -> [KeyID] {
        try requireDirectory()
        let names: [String]
        do {
            names = try FileManager.default.contentsOfDirectory(atPath: directory)
        } catch {
            throw SigningError.keyMaterial("the key directory could not be listed")
        }
        var ids: [KeyID] = []
        for name in names {
            if let id = try Self.keyID(fromFileName: name) { ids.append(id) }
        }
        return ids.sorted { $0.rawValue < $1.rawValue }
    }

    // MARK: - File names

    /// `mldsa87:<hex>` is stored as `mldsa87-<hex>.key`: a colon is not safe in a file name everywhere.
    private func path(for id: KeyID) -> String {
        directory + "/" + id.algorithm.keyIDPrefix + "-" + id.digestHex + Self.fileSuffix
    }

    /// The key ID a file name stands for, or `nil` for a file that is not a key file at all.
    ///
    /// - Throws: `SigningError.keyMaterial` for a `.key` file whose name is not a key ID: in a
    ///   key directory that is a sign of damage, and it is reported, not skipped.
    private static func keyID(fromFileName name: String) throws(SigningError) -> KeyID? {
        guard name.hasSuffix(fileSuffix) else { return nil }
        let stem = name.dropLast(fileSuffix.count)
        let parts = stem.split(separator: "-", maxSplits: 1, omittingEmptySubsequences: false)
        guard parts.count == 2, let prefix = parts.first, let digest = parts.last else {
            throw SigningError.keyMaterial(strayKeyFile)
        }
        do {
            return try KeyID(prefix + ":" + digest)
        } catch {
            throw SigningError.keyMaterial(strayKeyFile)
        }
    }

    private static let strayKeyFile = "the key directory holds a .key file that is not named after a key ID"

    // MARK: - Checks

    private func requireDirectory() throws(SigningError) {
        do {
            try SecureFileStore.requireDirectory(directory)
        } catch {
            throw SigningError.keyMaterial("the key directory is not an owner-only directory of this user")
        }
    }

    private func acquireLock() throws(SigningError) -> FileStoreLock {
        do {
            return try FileStoreLock(path: directory + "/" + Self.lockFileName, timeout: Self.lockTimeout)
        } catch {
            throw SigningError.keyMaterial("the key directory is locked by another process")
        }
    }

    private func read(_ path: String) throws(SigningError) -> Data {
        do {
            return try SecureFileStore.read(path, maxSize: Self.maximumKeyFileSize)
        } catch {
            throw SigningError.keyMaterial("the key file could not be read safely")
        }
    }

    private static func requireLength(of material: Data, for algorithm: SignatureAlgorithm) throws(SigningError) {
        let expected: Int
        switch algorithm {
        case .mldsa87, .mldsa65: expected = seedByteCount
        case .ecdsaP384SHA384: expected = p384ScalarByteCount
        case .rsaPSS3072SHA384, .ecdsaP256SHA256: throw SigningError.algorithmNotImplemented(algorithm)
        }
        guard material.count == expected else {
            throw SigningError.keyMaterial("the private key has the wrong length for its algorithm")
        }
    }
}
