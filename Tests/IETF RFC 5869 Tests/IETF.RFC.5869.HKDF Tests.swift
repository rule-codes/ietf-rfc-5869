import IETF_RFC_5869
import Testing

enum `IETF.RFC.5869.HKDF Tests` {}

extension `IETF.RFC.5869.HKDF Tests` {
    @Suite struct Test {
        @Suite struct Unit {}
    }
}

extension `IETF.RFC.5869.HKDF Tests`.Test.Unit {

    func check(
        _ hash: IETF.RFC.`2104`.Hash,
        keyingMaterial: String,
        salt: String,
        info: String,
        length: Cardinal,
        pseudorandomKey: String,
        output: String
    ) throws {
        let hkdf = IETF.RFC.`5869`.HKDF(hash)
        let prk = hkdf.extract(salt: hex(salt), keyingMaterial: hex(keyingMaterial))
        #expect(prk == hex(pseudorandomKey))
        #expect(try hkdf.expand(prk, info: hex(info), length: length) == hex(output))
        #expect(try hkdf.key(salt: hex(salt), keyingMaterial: hex(keyingMaterial), info: hex(info), length: length) == hex(output))
    }

    @Test
    func `A.1 basic test case with SHA-256`() throws {
        try check(
            .sha256,
            keyingMaterial: "0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b",
            salt: "000102030405060708090a0b0c",
            info: "f0f1f2f3f4f5f6f7f8f9",
            length: 42,
            pseudorandomKey: "077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5",
            output: "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"
        )
    }

    @Test
    func `A.2 test with SHA-256 and longer inputs and outputs`() throws {
        try check(
            .sha256,
            keyingMaterial: "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
                + "202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f"
                + "404142434445464748494a4b4c4d4e4f",
            salt: "606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f"
                + "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f"
                + "a0a1a2a3a4a5a6a7a8a9aaabacadaeaf",
            info: "b0b1b2b3b4b5b6b7b8b9babbbcbdbebfc0c1c2c3c4c5c6c7c8c9cacbcccdcecf"
                + "d0d1d2d3d4d5d6d7d8d9dadbdcdddedfe0e1e2e3e4e5e6e7e8e9eaebecedeeef"
                + "f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff",
            length: 82,
            pseudorandomKey: "06a6b88c5853361a06104c9ceb35b45cef760014904671014a193f40c15fc244",
            output: "b11e398dc80327a1c8e7f78c596a49344f012eda2d4efad8a050cc4c19afa97c"
                + "59045a99cac7827271cb41c65e590e09da3275600c2f09b8367793a9aca3db71"
                + "cc30c58179ec3e87c14c01d5c1f3434f1d87"
        )
    }

    @Test
    func `A.3 test with SHA-256 and zero-length salt and info`() throws {
        try check(
            .sha256,
            keyingMaterial: "0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b",
            salt: "",
            info: "",
            length: 42,
            pseudorandomKey: "19ef24a32c717b167f33a91d6f648bdf96596776afdb6377ac434c1c293ccb04",
            output: "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8"
        )
    }

    @Test
    func `A.4 basic test case with SHA-1`() throws {
        try check(
            .sha1,
            keyingMaterial: "0b0b0b0b0b0b0b0b0b0b0b",
            salt: "000102030405060708090a0b0c",
            info: "f0f1f2f3f4f5f6f7f8f9",
            length: 42,
            pseudorandomKey: "9b6c18c432a7bf8f0e71c8eb88f4b30baa2ba243",
            output: "085a01ea1b10f36933068b56efa5ad81a4f14b822f5b091568a9cdd4f155fda2c22e422478d305f3f896"
        )
    }

    @Test
    func `A.5 test with SHA-1 and longer inputs and outputs`() throws {
        try check(
            .sha1,
            keyingMaterial: "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
                + "202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f"
                + "404142434445464748494a4b4c4d4e4f",
            salt: "606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f"
                + "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f"
                + "a0a1a2a3a4a5a6a7a8a9aaabacadaeaf",
            info: "b0b1b2b3b4b5b6b7b8b9babbbcbdbebfc0c1c2c3c4c5c6c7c8c9cacbcccdcecf"
                + "d0d1d2d3d4d5d6d7d8d9dadbdcdddedfe0e1e2e3e4e5e6e7e8e9eaebecedeeef"
                + "f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff",
            length: 82,
            pseudorandomKey: "8adae09a2a307059478d309b26c4115a224cfaf6",
            output: "0bd770a74d1160f7c9f12cd5912a06ebff6adcae899d92191fe4305673ba2ffe"
                + "8fa3f1a4e5ad79f3f334b3b202b2173c486ea37ce3d397ed034c7f9dfeb15c5e"
                + "927336d0441f4c4300e2cff0d0900b52d3b4"
        )
    }

    @Test
    func `A.6 test with SHA-1 and zero-length salt and info`() throws {
        try check(
            .sha1,
            keyingMaterial: "0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b",
            salt: "",
            info: "",
            length: 42,
            pseudorandomKey: "da8c8a73c7fa77288ec6f5e7c297786aa0d32d01",
            output: "0ac1af7002b3d761d1e55298da9d0506b9ae52057220a306e07b6b87e8df21d0ea00033de03984d34918"
        )
    }

    @Test
    func `A.7 test with SHA-1, salt not provided and zero-length info`() throws {
        try check(
            .sha1,
            keyingMaterial: "0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c",
            salt: "0000000000000000000000000000000000000000",
            info: "",
            length: 42,
            pseudorandomKey: "2adccada18779e7c2077ad2eb19d3f3e731385dd",
            output: "2c91117204d745f3500d636a62f64f0ab3bae548aa53d423b0d1f27ebba6f5e5673a081d70cce7acfc48"
        )
    }

    @Test
    func `expand gives the maximum length and every shorter prefix`() throws {
        let hkdf = IETF.RFC.`5869`.HKDF(.sha256)
        let prk = hkdf.extract(salt: [], keyingMaterial: [1, 2, 3])
        let longest = try hkdf.expand(prk, info: [], length: Cardinal(UInt(hkdf.maximumLength)))
        #expect(longest.count == 255 * 32)
        #expect(try hkdf.expand(prk, info: [], length: 0) == [])
        #expect(try hkdf.expand(prk, info: [], length: 33) == Array(longest.prefix(33)))
    }
}

extension `IETF.RFC.5869.HKDF Tests`.Test {
    @Suite struct `Edge Case` {}
}

extension `IETF.RFC.5869.HKDF Tests`.Test.`Edge Case` {

    @Test
    func `an output longer than 255 blocks is refused`() {
        let hkdf = IETF.RFC.`5869`.HKDF(.sha256)
        #expect(hkdf.maximumLength == 8160)
        for length in [Cardinal(UInt(8161)), .max] {
            #expect(throws: IETF.RFC.`5869`.Error.length(length)) { try hkdf.expand([1], info: [], length: length) }
            #expect(throws: IETF.RFC.`5869`.Error.length(length)) {
                try hkdf.key(salt: [], keyingMaterial: [1], info: [], length: length)
            }
        }
    }

    @Test
    func `the longest output of a hash with a very long output is the longest array`() throws {
        let longest = Cardinal(UInt(Int.max))
        let hash = try IETF.RFC.`2104`.Hash(blockLength: longest, outputLength: longest) { $0 }
        #expect(IETF.RFC.`5869`.HKDF(hash).maximumLength == .max)
    }

    @Test(arguments: [0, 16])
    func `a hash that gives fewer bytes than it states is refused`(count: Int) throws {
        let hash = try IETF.RFC.`2104`.Hash(blockLength: 64, outputLength: 32) { _ in [UInt8](repeating: 0, count: count) }
        #expect(throws: IETF.RFC.`5869`.Error.hashOutputLength(count)) {
            try IETF.RFC.`5869`.HKDF(hash).expand([1], info: [], length: 32)
        }
    }
}

extension `IETF.RFC.5869.HKDF Tests`.Test.Unit {

    static func check(_ test: Wycheproof.Test, with hkdf: IETF.RFC.`5869`.HKDF) throws {
        func derived() throws(IETF.RFC.`5869`.Error) -> [UInt8] {
            try hkdf.key(
                salt: hex(test.salt),
                keyingMaterial: hex(test.keyingMaterial),
                info: hex(test.info),
                length: Cardinal(test.size)
            )
        }
        if test.result == .valid {
            #expect(try derived() == hex(test.output))
        } else {
            #expect(throws: IETF.RFC.`5869`.Error.self) { try derived() }
        }
    }

    @Test(arguments: Wycheproof.sha1)
    func `Wycheproof HKDF-SHA-1 vectors`(_ test: Wycheproof.Test) throws {
        try Self.check(test, with: .sha1)
    }

    @Test(arguments: Wycheproof.sha256)
    func `Wycheproof HKDF-SHA-256 vectors`(_ test: Wycheproof.Test) throws {
        try Self.check(test, with: .sha256)
    }

    @Test(arguments: Wycheproof.sha384)
    func `Wycheproof HKDF-SHA-384 vectors`(_ test: Wycheproof.Test) throws {
        try Self.check(test, with: .sha384)
    }

    @Test(arguments: Wycheproof.sha512)
    func `Wycheproof HKDF-SHA-512 vectors`(_ test: Wycheproof.Test) throws {
        try Self.check(test, with: .sha512)
    }
}
