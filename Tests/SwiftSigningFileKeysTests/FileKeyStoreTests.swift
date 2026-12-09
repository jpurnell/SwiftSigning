import Foundation
import Testing
import SwiftSecureFileStore
import SwiftSigning
import SwiftSigningCrypto
import SwiftSigningFileKeys

/// A fresh owner-only directory per test, removed afterwards.
struct Scratch {
    let path: String

    init() throws {
        path = NSTemporaryDirectory() + "signing-keys-" + UUID().uuidString
        try SecureFileStore.makeDirectory(path)
    }

    func remove() {
        do {
            try FileManager.default.removeItem(atPath: path)
        } catch {
            Issue.record("could not remove the scratch directory: \(error)")
        }
    }

    func permissions(of name: String) throws -> Int {
        let attributes = try FileManager.default.attributesOfItem(atPath: path + "/" + name)
        return try #require(attributes[.posixPermissions] as? Int)
    }
}

@Suite("FileKeyStore")
struct FileKeyStoreTests {
    static let seed = Data((0..<32).map { UInt8($0) })
    static let scalar = Data((1...48).map { UInt8($0) })

    static func id(_ algorithm: SignatureAlgorithm, _ byte: UInt8) throws -> KeyID {
        try KeyID(algorithm: algorithm, publicKeyDigest: Data(repeating: byte, count: 48))
    }

    @Test("An ML-DSA key is stored as its 32-byte seed, in one owner-only file named after its ID")
    func storeSeed() throws {
        let scratch = try Scratch()
        defer { scratch.remove() }
        let store = try FileKeyStore(directory: scratch.path)
        let id = try Self.id(.mldsa87, 0xAB)
        try store.store(Self.seed, for: id)

        let name = "mldsa87-" + String(repeating: "ab", count: 48) + ".key"
        #expect(try Data(contentsOf: URL(fileURLWithPath: scratch.path + "/" + name)) == Self.seed)
        #expect(try scratch.permissions(of: name) == 0o600)
        #expect(try store.load(id) == Self.seed)
        #expect(try store.keyIDs() == [id])
    }

    @Test("A P-384 key is stored as its 48-byte raw scalar")
    func storeScalar() throws {
        let scratch = try Scratch()
        defer { scratch.remove() }
        let store = try FileKeyStore(directory: scratch.path)
        let id = try Self.id(.ecdsaP384SHA384, 0x01)
        try store.store(Self.scalar, for: id)
        let name = "es384-" + String(repeating: "01", count: 48) + ".key"
        #expect(try Data(contentsOf: URL(fileURLWithPath: scratch.path + "/" + name)) == Self.scalar)
        #expect(try store.load(id) == Self.scalar)
    }

    @Test("Material of the wrong length for the algorithm is refused and nothing is written", arguments: [
        (SignatureAlgorithm.mldsa87, 0), (.mldsa87, 31), (.mldsa87, 33), (.mldsa87, 48),
        (.mldsa65, 48), (.ecdsaP384SHA384, 32), (.ecdsaP384SHA384, 47), (.ecdsaP384SHA384, 49),
    ])
    func wrongLength(algorithm: SignatureAlgorithm, count: Int) throws {
        let scratch = try Scratch()
        defer { scratch.remove() }
        let store = try FileKeyStore(directory: scratch.path)
        #expect(throws: SigningError.keyMaterial("the private key has the wrong length for its algorithm")) {
            try store.store(Data(repeating: 9, count: count), for: try Self.id(algorithm, 1))
        }
        #expect(try store.keyIDs().isEmpty)
    }

    @Test("There is no stored form for an RSA private key")
    func rsaRefused() throws {
        let scratch = try Scratch()
        defer { scratch.remove() }
        let store = try FileKeyStore(directory: scratch.path)
        #expect(throws: SigningError.algorithmNotImplemented(.rsaPSS3072SHA384)) {
            try store.store(Data(repeating: 9, count: 48), for: try Self.id(.rsaPSS3072SHA384, 1))
        }
    }

    @Test("There is no stored form for an ES256 private key: its counterparty issues it, and it is not a seam key")
    func es256Refused() throws {
        let scratch = try Scratch()
        defer { scratch.remove() }
        let store = try FileKeyStore(directory: scratch.path)
        #expect(throws: SigningError.algorithmNotImplemented(.ecdsaP256SHA256)) {
            try store.store(Data(repeating: 9, count: 32), for: try Self.id(.ecdsaP256SHA256, 1))
        }
    }

    @Test("A key that was never stored is unknown")
    func loadMissing() throws {
        let scratch = try Scratch()
        defer { scratch.remove() }
        let store = try FileKeyStore(directory: scratch.path)
        let id = try Self.id(.mldsa87, 3)
        #expect(throws: SigningError.unknownKey(id)) { try store.load(id) }
    }

    @Test("Storing the same key again is harmless; different material under the same ID is refused")
    func noOverwrite() throws {
        let scratch = try Scratch()
        defer { scratch.remove() }
        let store = try FileKeyStore(directory: scratch.path)
        let id = try Self.id(.mldsa87, 4)
        try store.store(Self.seed, for: id)
        #expect(throws: Never.self) { try store.store(Self.seed, for: id) }
        #expect(throws: SigningError.keyMaterial("a different key is already stored under this ID")) {
            try store.store(Data(repeating: 0xEE, count: 32), for: id)
        }
        #expect(try store.load(id) == Self.seed)
    }

    @Test("Removing a key makes it unknown; removing an absent key does nothing")
    func remove() throws {
        let scratch = try Scratch()
        defer { scratch.remove() }
        let store = try FileKeyStore(directory: scratch.path)
        let id = try Self.id(.mldsa87, 5)
        try store.store(Self.seed, for: id)
        try store.remove(id)
        #expect(throws: SigningError.unknownKey(id)) { try store.load(id) }
        #expect(throws: Never.self) { try store.remove(id) }
        #expect(try store.keyIDs().isEmpty)
    }

    @Test("Key IDs are listed in order, and files that are not key files are ignored")
    func listing() throws {
        let scratch = try Scratch()
        defer { scratch.remove() }
        let store = try FileKeyStore(directory: scratch.path)
        let pq2 = try Self.id(.mldsa87, 2)
        let pq1 = try Self.id(.mldsa87, 1)
        let ec = try Self.id(.ecdsaP384SHA384, 9)
        try store.store(Self.seed, for: pq2)
        try store.store(Self.scalar, for: ec)
        try store.store(Self.seed, for: pq1)
        try Data("x".utf8).write(to: URL(fileURLWithPath: scratch.path + "/notes.txt"))
        #expect(try store.keyIDs() == [ec, pq1, pq2])
    }

    @Test("A .key file that is not named after a key ID is reported, not skipped", arguments: [
        "mldsa87-abcd.key", "stray.key", ".key", "ed25519-00.key",
    ])
    func strayKeyFile(name: String) throws {
        let scratch = try Scratch()
        defer { scratch.remove() }
        let store = try FileKeyStore(directory: scratch.path)
        try store.store(Self.seed, for: try Self.id(.mldsa87, 1))
        try Data("x".utf8).write(to: URL(fileURLWithPath: scratch.path + "/" + name))
        #expect(throws: SigningError.keyMaterial("the key directory holds a .key file that is not named after a key ID")) {
            try store.keyIDs()
        }
        // The stray file does not stop a key that is there from being loaded.
        #expect(try store.load(try Self.id(.mldsa87, 1)) == Self.seed)
    }

    @Test("The directory must exist, be absolute, and be owner-only")
    func directoryRules() throws {
        let scratch = try Scratch()
        defer { scratch.remove() }
        let refusal = SigningError.keyMaterial("the key directory is not an owner-only directory of this user")
        #expect(throws: refusal) { try FileKeyStore(directory: scratch.path + "/missing") }
        #expect(throws: refusal) { try FileKeyStore(directory: "relative/keys") }
        try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: scratch.path)
        #expect(throws: refusal) { try FileKeyStore(directory: scratch.path) }
        try FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: scratch.path)
        #expect(throws: Never.self) { try FileKeyStore(directory: scratch.path) }
    }

    @Test("A key file that others can read is refused, not read")
    func permissiveFile() throws {
        let scratch = try Scratch()
        defer { scratch.remove() }
        let store = try FileKeyStore(directory: scratch.path)
        let id = try Self.id(.mldsa87, 6)
        try store.store(Self.seed, for: id)
        let name = "mldsa87-" + String(repeating: "06", count: 48) + ".key"
        try FileManager.default.setAttributes([.posixPermissions: 0o644], ofItemAtPath: scratch.path + "/" + name)
        #expect(throws: SigningError.keyMaterial("the key file could not be read safely")) { try store.load(id) }
    }

    @Test("A symbolic link where a key file should be is refused")
    func symbolicLink() throws {
        let scratch = try Scratch()
        defer { scratch.remove() }
        let store = try FileKeyStore(directory: scratch.path)
        let id = try Self.id(.mldsa87, 7)
        let target = scratch.path + "/elsewhere"
        try Self.seed.write(to: URL(fileURLWithPath: target))
        let name = "mldsa87-" + String(repeating: "07", count: 48) + ".key"
        try FileManager.default.createSymbolicLink(atPath: scratch.path + "/" + name, withDestinationPath: target)
        #expect(throws: SigningError.keyMaterial("the key file could not be read safely")) { try store.load(id) }
    }

    @Test("A stored file of the wrong length is refused on load")
    func corruptedFile() throws {
        let scratch = try Scratch()
        defer { scratch.remove() }
        let store = try FileKeyStore(directory: scratch.path)
        let id = try Self.id(.mldsa87, 8)
        try store.store(Self.seed, for: id)
        let name = "mldsa87-" + String(repeating: "08", count: 48) + ".key"
        try SecureFileStore.replace(scratch.path + "/" + name, with: Data(repeating: 1, count: 31))
        #expect(throws: SigningError.keyMaterial("the private key has the wrong length for its algorithm")) {
            try store.load(id)
        }
    }

    @Test("A P-384 signer survives the store: same key ID, and its signatures verify")
    func signerRoundTrip() throws {
        let scratch = try Scratch()
        defer { scratch.remove() }
        let store = try FileKeyStore(directory: scratch.path)
        let original = try ECDSAP384Signer(rawScalar: Self.scalar)
        try store.store(original.rawScalar, for: original.keyID)

        let reloaded = try ECDSAP384Signer(rawScalar: try store.load(original.keyID))
        #expect(reloaded.keyID == original.keyID)
        let context = try SigningContext("signed-rules.v1")
        let now = Date(timeIntervalSince1970: 1_798_761_600)
        let value = try reloaded.sign(Data("rules".utf8), context: context)
        let verifier = try KeyRingVerifier(keyRing: KeyRing([original.publicKey]))
        #expect(throws: Never.self) {
            try verifier.verify(value, of: Data("rules".utf8), context: context,
                                policy: .postQuantum(acceptingES384Through: now), now: now)
        }
    }

    @Test("An ML-DSA-87 signer survives the store: same key ID, and its signatures verify")
    func mldsaSignerRoundTrip() throws {
        let scratch = try Scratch()
        defer { scratch.remove() }
        let store = try FileKeyStore(directory: scratch.path)
        let original: MLDSA87Signer
        do {
            original = try MLDSA87Signer(seed: Self.seed)
        } catch SigningError.algorithmUnavailableOnThisPlatform(.mldsa87) {
            // No ML-DSA on this platform: the seed still stores and loads, which is all that can be checked.
            let id = try Self.id(.mldsa87, 0x55)
            try store.store(Self.seed, for: id)
            #expect(try store.load(id) == Self.seed)
            return
        }
        try store.store(original.seed, for: original.keyID)
        let reloaded = try MLDSA87Signer(seed: try store.load(original.keyID))
        #expect(reloaded.keyID == original.keyID)
        let context = try SigningContext("signed-rules.v1")
        let value = try reloaded.sign(Data("rules".utf8), context: context)
        let verifier = try KeyRingVerifier(keyRing: KeyRing([original.publicKey]))
        #expect(throws: Never.self) {
            try verifier.verify(value, of: Data("rules".utf8), context: context,
                                policy: .postQuantumOnly, now: Date(timeIntervalSince1970: 1_798_761_600))
        }
    }
}
