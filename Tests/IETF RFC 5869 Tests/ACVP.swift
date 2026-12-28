import Testing

enum ACVP {

    static let repository = "https://github.com/usnistgov/ACVP-Server"
    static let commit = "3adf0837732eab0f801b387692b2db2166687208"
    static let licence = "the notice of NIST, the source, with a copy in Fixtures/ACVP LICENSE"

    static let casesWithOtherHashes: [String: Int] = [
        "SHA2-224": 200,
        "SHA2-512/224": 200,
        "SHA2-512/256": 200,
        "SHA3-224": 200,
        "SHA3-256": 200,
        "SHA3-384": 200,
        "SHA3-512": 200,
    ]

    struct Expansion: Sendable {
        let information: String
        let key: String
    }

    struct Derivation: Sendable, CustomTestStringConvertible {
        let id: Int
        let isMatch: Bool
        let salt: String
        let sharedSecret: String
        let auxiliarySecret: String
        let expansions: [Expansion]

        var testDescription: String { "\(id): \(expansions.count) keys" }
    }
}
