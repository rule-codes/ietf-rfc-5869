import IETF_RFC_5869
import Testing

@Suite
struct `IETF.RFC.5869.HKDF ACVP Tests` {

    static func check(_ sample: ACVP.Derivation, with hkdf: IETF.RFC.`5869`.HKDF) throws {
        let pseudorandomKey = hkdf.extract(
            salt: hex(sample.salt),
            keyingMaterial: hex(sample.sharedSecret) + hex(sample.auxiliarySecret)
        )
        let matches = try sample.expansions.map { expansion in
            let stated = hex(expansion.key)
            return try hkdf.expand(pseudorandomKey, info: hex(expansion.information), length: Cardinal(UInt(stated.count))) == stated
        }
        #expect(matches.allSatisfy { $0 } == sample.isMatch)
    }

    @Test
    func `the sample files hold every case`() {
        #expect(ACVP.SHA256.samples.count == 200)
        #expect(ACVP.SHA384.samples.count == 200)
        #expect(ACVP.SHA512.samples.count == 200)
        #expect(ACVP.casesWithOtherHashes.values.reduce(0, +) == 1400)
    }

    @Test(arguments: ACVP.SHA256.samples)
    func `HKDF-SHA-256 agrees with NIST's verdict`(sample: ACVP.Derivation) throws {
        try Self.check(sample, with: .sha256)
    }

    @Test(arguments: ACVP.SHA384.samples)
    func `HKDF-SHA-384 agrees with NIST's verdict`(sample: ACVP.Derivation) throws {
        try Self.check(sample, with: .sha384)
    }

    @Test(arguments: ACVP.SHA512.samples)
    func `HKDF-SHA-512 agrees with NIST's verdict`(sample: ACVP.Derivation) throws {
        try Self.check(sample, with: .sha512)
    }
}
