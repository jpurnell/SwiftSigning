import Foundation
import Testing
import SwiftSigning

@Suite("PublicKeyRecord and KeyRing")
struct KeyRingTests {
    @Test("A record's algorithm is the one its key ID names")
    func recordAlgorithm() throws {
        let record = try Fixtures.record(.ecdsaP384SHA384, 7)
        #expect(record.algorithm == .ecdsaP384SHA384)
        #expect(record.publicKey == Data([7, 7, 7]))
        #expect(record.keyID == (try Fixtures.keyID(.ecdsaP384SHA384, 7)))
    }

    @Test("A record with no key bytes is refused")
    func emptyKey() throws {
        let id = try Fixtures.keyID(.mldsa87, 1)
        #expect(throws: SigningError.keyMaterial("the public key is empty")) {
            try PublicKeyRecord(keyID: id, publicKey: Data())
        }
    }

    @Test("An empty ring holds nothing")
    func empty() throws {
        let ring = KeyRing()
        #expect(ring.isEmpty)
        #expect(ring.count == 0)
        #expect(ring.keyIDs == [])
        #expect(ring.record(for: try Fixtures.keyID(.mldsa87, 1)) == nil)
    }

    @Test("Two live keys is the normal case")
    func twoKeys() throws {
        let old = try Fixtures.record(.mldsa87, 1)
        let new = try Fixtures.record(.mldsa87, 2)
        let ring = try KeyRing([old, new])
        #expect(ring.count == 2)
        #expect(!ring.isEmpty)
        #expect(ring.record(for: old.keyID) == old)
        #expect(ring.record(for: new.keyID) == new)
        #expect(ring.keyIDs == [old.keyID, new.keyID])
    }

    @Test("Key IDs are listed in a stable order whatever the insertion order")
    func stableOrder() throws {
        let a = try Fixtures.record(.mldsa87, 1)
        let b = try Fixtures.record(.ecdsaP384SHA384, 9)
        let c = try Fixtures.record(.mldsa87, 2)
        let expected = [b.keyID, a.keyID, c.keyID]
        #expect(try KeyRing([a, b, c]).keyIDs == expected)
        #expect(try KeyRing([c, b, a]).keyIDs == expected)
        #expect(try KeyRing([c, b, a]) == KeyRing([a, b, c]))
    }

    @Test("Duplicate IDs are refused at construction")
    func duplicateAtInit() throws {
        let record = try Fixtures.record(.mldsa87, 1)
        #expect(throws: SigningError.duplicateKey(record.keyID)) { try KeyRing([record, record]) }
    }

    @Test("Adding returns a new ring and leaves the original alone")
    func adding() throws {
        let old = try Fixtures.record(.mldsa87, 1)
        let new = try Fixtures.record(.mldsa87, 2)
        let ring = try KeyRing([old])
        let both = try ring.adding(new)
        #expect(ring.count == 1)
        #expect(both.count == 2)
        #expect(both.record(for: new.keyID) == new)
        #expect(throws: SigningError.duplicateKey(new.keyID)) { try both.adding(new) }
    }

    @Test("Removing returns a new ring; removing an absent ID changes nothing")
    func removing() throws {
        let old = try Fixtures.record(.mldsa87, 1)
        let new = try Fixtures.record(.mldsa87, 2)
        let both = try KeyRing([old, new])
        let onlyNew = both.removing(old.keyID)
        #expect(both.count == 2)
        #expect(onlyNew.count == 1)
        #expect(onlyNew.record(for: old.keyID) == nil)
        #expect(onlyNew.record(for: new.keyID) == new)
        #expect(onlyNew.removing(old.keyID) == onlyNew)
    }
}
