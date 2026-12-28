extension ACVP {
    enum SHA512 {}
}

extension ACVP.SHA512 {

    static let samples: [ACVP.Derivation] = [
        samples01,
        samples02,
        samples03,
        samples04,
        samples05,
        samples06,
        samples07,
        samples08,
    ].flatMap { $0 }
}
