import Byte
import Foundation
import IETF_RFC_2104
import IETF_RFC_5869
import Test_Differential
import Testing

@Suite(.timeLimit(.minutes(120)))
struct `IETF.RFC.5869 Differential Tests` {
    static let count = ProcessInfo.processInfo.environment["DIFFERENTIAL_INPUTS"].flatMap(UInt.init) ?? 10_000

    static let seed =
        ProcessInfo.processInfo.environment["DIFFERENTIAL_SEED"].flatMap(UInt64.init)
        ?? .random(in: .min ... .max)

    static let algorithms: [Test::Test.Differential.Libcrypto.Algorithm] = [.sha1, .sha256, .sha384, .sha512]

    struct Parts {
        var rest: ArraySlice<UInt8>

        init(_ input: [Byte]) {
            rest = input.map(\.bitPattern)[...]
        }

        mutating func number() -> Int {
            let high = Int(rest.popFirst() ?? 0)
            return high << 8 | Int(rest.popFirst() ?? 0)
        }

        mutating func take(upTo limit: Int) -> [UInt8] {
            let wanted = number()
            let part = rest.prefix(wanted % (min(limit, rest.count) + 1))
            rest = rest.dropFirst(part.count)
            return Array(part)
        }
    }

    static func bytes(_ values: [UInt8]) -> [Byte] {
        values.map { Byte(bitPattern: $0) }
    }

    @Test(arguments: algorithms)
    func `HKDF is libcrypto's`(_ algorithm: Test::Test.Differential.Libcrypto.Algorithm) throws {
        let (hkdf, block): (IETF.RFC.`5869`.HKDF, Int) =
            switch algorithm {
            case .sha1: (.sha1, 64)
            case .sha256: (.sha256, 64)
            case .sha384: (.sha384, 128)
            default: (.sha512, 128)
            }
        let output = hkdf.hmac.hash.outputLength
        let reference = try Test::Test.Differential.Libcrypto.HKDF(algorithm)
        // libcrypto 3.0 takes at most 1024 bytes of info. One input in 4096 asks for the longest key.
        let split = { (input: [Byte]) -> (salt: [UInt8], material: [UInt8], info: [UInt8], length: Int) in
            var parts = Parts(input)
            let choice = parts.number()
            let length = choice % 4096 == 1 ? hkdf.maximumLength : choice % (3 * output) + 1
            let salt = parts.take(upTo: 3 * block)
            let info = parts.take(upTo: 1023)
            return (salt, Array(parts.rest), info, length)
        }
        print("HKDF \(algorithm): \(Self.count) inputs, seed \(Self.seed)")
        try Test::Test.Differential.check(Test::Test.Property(count: Cardinal(Self.count), seed: Self.seed), block: Cardinal(UInt(block))) { input in
            let (salt, material, info, length) = split(input)
            do {
                return Self.bytes(try hkdf.key(salt: salt, keyingMaterial: material, info: info, length: Cardinal(UInt(length))))
            } catch {
                return []
            }
        } against: { (input: [Byte]) throws(Test::Test.Differential.Libcrypto.Error) in
            let (salt, material, info, length) = split(input)
            return try reference(Self.bytes(material), salt: Self.bytes(salt), info: Self.bytes(info), length: Cardinal(UInt(length)))
        }
    }
}
