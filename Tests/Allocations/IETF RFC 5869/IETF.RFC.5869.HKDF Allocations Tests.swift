#if (os(macOS) || os(Linux)) && !DEBUG
    import Benchmark
    import IETF_RFC_5869
    import Testing

    extension Allocations {
        private static let salt: [UInt8] = Array(repeating: 0x0b, count: 13)
        private static let material: [UInt8] = Array(repeating: 0x0c, count: 22)
        private static let info: [UInt8] = Array("info".utf8)
        private static let pseudorandomKey: [UInt8] = Array(repeating: 0x0d, count: 32)

        @Test
        func `HKDF extract makes one HMAC code`() {
            Self.record("IETF.RFC.`5869`.HKDF.extract(salt:keyingMaterial:)", expected: 3) {
                Benchmark.consume(
                    IETF.RFC.`5869`.HKDF.sha256.extract(salt: Self.salt, keyingMaterial: Self.material)
                )
            }
        }

        @Test
        func `HKDF expand makes one HMAC code for a block of output`() {
            Self.record("IETF.RFC.`5869`.HKDF.expand(_:info:length:)", expected: 5) {
                do throws(IETF.RFC.`5869`.Error) {
                    Benchmark.consume(
                        try IETF.RFC.`5869`.HKDF.sha256.expand(Self.pseudorandomKey, info: Self.info, length: 32)
                    )
                } catch {}
            }
        }

        @Test
        func `HKDF key extracts then expands`() {
            Self.record("IETF.RFC.`5869`.HKDF.key(salt:keyingMaterial:info:length:)", expected: 8) {
                do throws(IETF.RFC.`5869`.Error) {
                    Benchmark.consume(
                        try IETF.RFC.`5869`.HKDF.sha256.key(
                            salt: Self.salt,
                            keyingMaterial: Self.material,
                            info: Self.info,
                            length: 32
                        )
                    )
                } catch {}
            }
        }
    }
#endif
