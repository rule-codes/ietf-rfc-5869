extension IETF.RFC.`5869` {

    @frozen public struct HKDF: Sendable {

        public let hmac: IETF.RFC.`2104`.HMAC

        public init(_ hash: IETF.RFC.`2104`.Hash) {
            self.hmac = IETF.RFC.`2104`.HMAC(hash)
        }
    }
}

extension IETF.RFC.`5869`.HKDF {

    public var maximumLength: Int {
        255 * hmac.hash.outputLength
    }

    public func extract(salt: [UInt8], keyingMaterial: [UInt8]) -> [UInt8] {
        hmac.code(for: keyingMaterial, key: salt)
    }

    public func expand(_ pseudorandomKey: [UInt8], info: [UInt8], length: Cardinal) -> [UInt8] {
        let length = Int(bitPattern: length)
        precondition(length <= maximumLength)
        var output: [UInt8] = []
        output.reserveCapacity(length + hmac.hash.outputLength)
        var block: [UInt8] = []
        var input: [UInt8] = []
        input.reserveCapacity(hmac.hash.outputLength + info.count + 1)
        var counter: UInt8 = 1
        while output.count < length {
            input.removeAll(keepingCapacity: true)
            input += block
            input += info
            input.append(counter)
            block = hmac.code(for: input, key: pseudorandomKey)
            output += block
            counter &+= 1
        }
        output.removeLast(output.count - length)
        return output
    }

    public func key(salt: [UInt8], keyingMaterial: [UInt8], info: [UInt8], length: Cardinal) -> [UInt8] {
        expand(extract(salt: salt, keyingMaterial: keyingMaterial), info: info, length: length)
    }
}

extension IETF.RFC.`5869`.HKDF {

    public static let sha1 = IETF.RFC.`5869`.HKDF(.sha1)
    public static let sha256 = IETF.RFC.`5869`.HKDF(.sha256)
    public static let sha384 = IETF.RFC.`5869`.HKDF(.sha384)
    public static let sha512 = IETF.RFC.`5869`.HKDF(.sha512)
}
