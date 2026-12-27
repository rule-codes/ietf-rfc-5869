internal import CPU

extension IETF.RFC.`5869` {

    @frozen public struct HKDF {

        public let hmac: IETF.RFC.`2104`.HMAC

        public init(_ hash: IETF.RFC.`2104`.Hash) {
            self.hmac = IETF.RFC.`2104`.HMAC(hash)
        }
    }
}

extension IETF.RFC.`5869`.HKDF {

    public var maximumLength: Int {
        let length = hmac.hash.outputLength.multipliedReportingOverflow(by: 255)
        return length.overflow ? .max : length.partialValue
    }

    public func extract(salt: [UInt8], keyingMaterial: [UInt8]) -> [UInt8] {
        CPU.Secret.mark(keyingMaterial.span.bytes)
        return hmac.code(for: keyingMaterial, key: salt)
    }

    public func expand(
        _ pseudorandomKey: [UInt8],
        info: [UInt8],
        length: Cardinal
    ) throws(IETF.RFC.`5869`.Error) -> [UInt8] {
        CPU.Secret.mark(pseudorandomKey.span.bytes)
        guard let wanted = Int(exactly: length), wanted <= maximumLength else { throw .length(length) }
        var output: [UInt8] = []
        output.reserveCapacity(wanted)
        var block: [UInt8] = []
        var input: [UInt8] = []
        defer {
            CPU.Secret.wipe(&block)
            CPU.Secret.wipe(&input)
        }
        input.reserveCapacity(Int(clamping: UInt(clamping: hmac.hash.outputLength) &+ UInt(info.count) &+ 1))
        var counter: UInt8 = 1
        var missing = wanted
        while missing > 0 {
            input.removeAll(keepingCapacity: true)
            input += block
            input += info
            input.append(counter)
            CPU.Secret.wipe(&block)
            block = hmac.code(for: input, key: pseudorandomKey)
            CPU.Secret.mark(block.span.bytes)
            guard block.count == hmac.hash.outputLength else { throw .hashOutputLength(block.count) }
            output += block.prefix(missing)
            missing -= min(missing, block.count)
            counter &+= 1
        }
        return output
    }

    public func key(
        salt: [UInt8],
        keyingMaterial: [UInt8],
        info: [UInt8],
        length: Cardinal
    ) throws(IETF.RFC.`5869`.Error) -> [UInt8] {
        CPU.Secret.mark(keyingMaterial.span.bytes)
        var pseudorandomKey = extract(salt: salt, keyingMaterial: keyingMaterial)
        defer { CPU.Secret.wipe(&pseudorandomKey) }
        return try expand(pseudorandomKey, info: info, length: length)
    }
}

extension IETF.RFC.`5869`.HKDF {

    public static let sha1 = IETF.RFC.`5869`.HKDF(.sha1)
    public static let sha256 = IETF.RFC.`5869`.HKDF(.sha256)
    public static let sha384 = IETF.RFC.`5869`.HKDF(.sha384)
    public static let sha512 = IETF.RFC.`5869`.HKDF(.sha512)
}
